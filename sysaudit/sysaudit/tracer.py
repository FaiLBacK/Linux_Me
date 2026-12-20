"""Трассировка системных вызовов через ptrace(2) (ctypes, без strace).

Режимы: запуск команды под трассировкой и подключение к работающему PID.
Отслеживаются потомки (fork/vfork/clone) и exec. Поддерживаются x86_64 и aarch64.
Все вызовы ptrace выполняются из одного потока — трассирующим считается
поток, который выполнил PTRACE_ATTACH."""

import collections
import ctypes
import ctypes.util
import os
import platform
import signal
import threading
import time

from .security import mask_secrets

_libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
_libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
_libc.ptrace.restype = ctypes.c_long

PTRACE_ATTACH, PTRACE_DETACH, PTRACE_SYSCALL, PTRACE_KILL = 16, 17, 24, 8
PTRACE_SETOPTIONS, PTRACE_GETEVENTMSG, PTRACE_GETREGSET = 0x4200, 0x4201, 0x4204
O_TRACESYSGOOD, O_TRACEFORK, O_TRACEVFORK, O_TRACECLONE, O_TRACEEXEC = 1, 2, 4, 8, 0x10
O_EXITKILL = 0x100000
EV_FORK, EV_VFORK, EV_CLONE, EV_EXEC = 1, 2, 3, 4
NT_PRSTATUS = 1
WALL = 0x40000000

ARCH = platform.machine()
if ARCH == "x86_64":
    from .syscalls_x86_64 import SYSCALLS
    NREGS = 27
    # индексы в user_regs_struct
    R_NR, R_RET, R_ARGS = 15, 10, (14, 13, 12, 7, 9, 8)   # orig_rax, rax, rdi rsi rdx r10 r8 r9
elif ARCH == "aarch64":
    SYSCALLS = {}
    try:
        import re
        with open("/usr/include/asm-generic/unistd.h") as f:
            for m in re.finditer(r"#define __NR(?:3264)?_(\w+)\s+(\d+)", f.read()):
                SYSCALLS[int(m.group(2))] = m.group(1)
    except OSError:
        pass
    NREGS = 34
    R_NR, R_RET, R_ARGS = 8, 0, (0, 1, 2, 3, 4, 5)
else:
    SYSCALLS, NREGS, R_NR, R_RET, R_ARGS = {}, 0, 0, 0, ()

# какие аргументы — строки-пути (номер аргумента)
PATH_ARGS = {"open": 0, "openat": 1, "openat2": 1, "creat": 0, "execve": 0, "execveat": 1,
             "stat": 0, "lstat": 0, "newfstatat": 1, "statx": 1, "access": 0, "faccessat": 1,
             "faccessat2": 1, "unlink": 0, "unlinkat": 1, "mkdir": 0, "mkdirat": 1, "rmdir": 0,
             "rename": 0, "renameat": 1, "renameat2": 1, "chdir": 0, "chmod": 0, "fchmodat": 1,
             "chown": 0, "fchownat": 1, "readlink": 0, "readlinkat": 1, "truncate": 0,
             "symlink": 1, "link": 0, "mount": 1, "umount2": 0}
# вызовы, которые стоит записать в общий журнал как отдельные события
SENSITIVE = {"execve", "execveat", "unlink", "unlinkat", "rename", "renameat", "renameat2",
             "chmod", "fchmodat", "chown", "fchownat", "setuid", "setgid", "setresuid",
             "setresgid", "ptrace", "mount", "umount2", "kill", "tgkill", "connect", "bind",
             "init_module", "finit_module", "delete_module", "reboot"}


class _IoVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]


def _ptrace(req, pid, addr=0, data=0):
    ctypes.set_errno(0)
    res = _libc.ptrace(req, pid, ctypes.c_void_p(addr), ctypes.c_void_p(data))
    if res == -1:
        err = ctypes.get_errno()
        if err:
            raise OSError(err, f"ptrace({req}, {pid}): {os.strerror(err)}")
    return res


def _tgid(tid):
    try:
        with open(f"/proc/{tid}/status") as f:
            for line in f:
                if line.startswith("Tgid:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return tid


def _signed(v):
    return v - (1 << 64) if v >= 1 << 63 else v


class SyscallTracer(threading.Thread):
    """on_record(dict) вызывается для каждого завершённого системного вызова
    (из потока трассировки), on_finish(summary) — по окончании."""

    def __init__(self, command=None, pid=None, on_record=None, on_finish=None,
                 emit=None, decode_paths=True):
        super().__init__(daemon=True, name="ptrace")
        if not NREGS:
            raise RuntimeError(f"Архитектура {ARCH} не поддерживается")
        self.command, self.target = command, pid
        self.on_record, self.on_finish, self.emit = on_record, on_finish, emit
        self.decode_paths = decode_paths
        self.counts = collections.Counter()
        self.errors = collections.Counter()
        self.total = 0
        self.tids = set()
        self.in_call = {}           # tid -> (nr, args) на входе в вызов
        self.fresh = set()          # только что подключённые, ждём их SIGSTOP
        self._stop_evt = threading.Event()
        self.error = None
        self.started = time.time()
        self.root_pid = None

    def stop(self):
        self._stop_evt.set()

    # ------------------------------------------------------------ регистры/память
    def _regs(self, tid):
        buf = (ctypes.c_uint64 * NREGS)()
        iov = _IoVec(ctypes.cast(buf, ctypes.c_void_p), ctypes.sizeof(buf))
        _ptrace(PTRACE_GETREGSET, tid, NT_PRSTATUS, ctypes.addressof(iov))
        return buf

    def _read_str(self, tid, addr, limit=256):
        if not addr:
            return None
        try:
            with open(f"/proc/{tid}/mem", "rb", buffering=0) as f:
                out = b""
                while len(out) < limit:
                    chunk_len = min(64, 4096 - (addr + len(out)) % 4096)
                    f.seek(addr + len(out))
                    chunk = f.read(chunk_len)
                    if not chunk:
                        break
                    if b"\0" in chunk:
                        out += chunk.split(b"\0", 1)[0]
                        break
                    out += chunk
                return out.decode("utf-8", "replace")
        except (OSError, ValueError, OverflowError):
            return None

    # ------------------------------------------------------------ запуск/подключение
    def _launch(self):
        # Обёртка останавливает сама себя (SIGSTOP), мы подключаемся и только
        # потом она делает exec — так трассировка начинается с первого вызова.
        argv = ["/bin/sh", "-c", 'kill -STOP $$; exec "$@"', "sysaudit-trace"] + list(self.command)
        pid = os.posix_spawnp("/bin/sh", argv, dict(os.environ))
        for _ in range(500):
            try:
                with open(f"/proc/{pid}/stat") as f:
                    if f.read().rsplit(")", 1)[1].split()[0] == "T":
                        break
            except OSError:
                break
            time.sleep(0.01)
        return pid

    def _attach(self, tid):
        _ptrace(PTRACE_ATTACH, tid)
        self.fresh.add(tid)
        self.tids.add(tid)

    def _setopts(self, tid, exitkill):
        opts = O_TRACESYSGOOD | O_TRACEFORK | O_TRACEVFORK | O_TRACECLONE | O_TRACEEXEC
        if exitkill:
            opts |= O_EXITKILL
        _ptrace(PTRACE_SETOPTIONS, tid, 0, opts)

    def run(self):
        launched = self.command is not None
        try:
            if launched:
                self.root_pid = self._launch()
                self._attach(self.root_pid)
            else:
                self.root_pid = int(self.target)
                for t in sorted(int(x) for x in os.listdir(f"/proc/{self.root_pid}/task")):
                    try:
                        self._attach(t)
                    except OSError:
                        if t == self.root_pid:
                            raise
            self._log_event("trace", "notice",
                            f"Начата трассировка PID {self.root_pid}" +
                            (f": {' '.join(self.command)}" if launched else ""))
            self._loop(launched)
        except Exception as e:
            self.error = str(e)
            if self.emit:
                self._log_event("trace", "warning", f"Трассировка не удалась: {e}")
            if launched and self.root_pid:          # не оставлять остановленную обёртку
                try:
                    os.kill(self.root_pid, signal.SIGKILL)
                    os.waitpid(self.root_pid, 0)
                except OSError:
                    pass
        finally:
            summary = {"pid": self.root_pid, "total": self.total, "error": self.error,
                       "duration": round(time.time() - self.started, 2),
                       "top": self.counts.most_common(20), "errors": self.errors.most_common(10)}
            if self.total:
                top = ", ".join(f"{n}×{c}" for n, c in self.counts.most_common(8))
                self._log_event("trace", "notice",
                                f"Трассировка PID {self.root_pid} завершена: {self.total} вызовов"
                                f" ({top})", summary)
            if self.on_finish:
                self.on_finish(summary)

    def _loop(self, launched):
        stopping = False
        while self.tids:
            if self._stop_evt.is_set() and not stopping:
                stopping = True
                if launched:
                    os.kill(self.root_pid, signal.SIGKILL)
                else:
                    # остановить каждый поток, чтобы его можно было отсоединить
                    sys_tgkill = 234 if ARCH == "x86_64" else 131
                    for t in list(self.tids):
                        _libc.syscall(ctypes.c_long(sys_tgkill), ctypes.c_long(_tgid(t)),
                                      ctypes.c_long(t), ctypes.c_long(signal.SIGSTOP))
            got = False
            for tid in list(self.tids):
                try:
                    wpid, status = os.waitpid(tid, os.WNOHANG | WALL)
                except ChildProcessError:
                    self.tids.discard(tid)
                    continue
                if wpid == 0:
                    continue
                got = True
                self._on_wait(tid, status, stopping, launched)
            if not got:
                time.sleep(0.002)
        if stopping and not launched:
            try:
                os.kill(self.root_pid, signal.SIGCONT)
            except OSError:
                pass

    def _on_wait(self, tid, status, stopping, launched):
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            self.tids.discard(tid)
            self.in_call.pop(tid, None)
            return
        if not os.WIFSTOPPED(status):
            return
        sig = os.WSTOPSIG(status)
        event = status >> 16
        inject = 0
        if tid in self.fresh and sig == signal.SIGSTOP:
            self.fresh.discard(tid)
            self._setopts(tid, launched)
            if tid == self.root_pid and launched:
                os.kill(tid, signal.SIGCONT)       # обёртка продолжает и делает exec
        elif sig == (signal.SIGTRAP | 0x80):
            self._syscall_stop(tid)
        elif sig == signal.SIGTRAP and event:
            if event in (EV_FORK, EV_VFORK, EV_CLONE):
                msg = ctypes.c_ulong()
                _ptrace(PTRACE_GETEVENTMSG, tid, 0, ctypes.addressof(msg))
                self.tids.add(msg.value)          # потомок подключён автоматически
                self.fresh.add(msg.value)
        elif stopping and sig == signal.SIGSTOP:
            inject = 0
        else:
            inject = sig                           # обычный сигнал — доставить процессу
        if stopping and not launched:
            try:
                _ptrace(PTRACE_DETACH, tid, 0, 0 if sig == signal.SIGSTOP else inject)
            except OSError:
                pass
            self.tids.discard(tid)
            return
        try:
            _ptrace(PTRACE_SYSCALL, tid, 0, inject)
        except OSError:
            self.tids.discard(tid)

    def _syscall_stop(self, tid):
        regs = self._regs(tid)
        if tid not in self.in_call:                      # вход в вызов
            nr = regs[R_NR]
            args = [regs[i] for i in R_ARGS]
            path = None
            name = SYSCALLS.get(nr)
            if self.decode_paths and name in PATH_ARGS:  # строку читаем до вызова
                path = self._read_str(tid, args[PATH_ARGS[name]])
            self.in_call[tid] = (nr, args, path)
            return
        nr, args, path = self.in_call.pop(tid)           # выход из вызова
        ret = _signed(regs[R_RET])
        name = SYSCALLS.get(nr, f"sys_{nr}")
        self.total += 1
        self.counts[name] += 1
        if -4096 < ret < 0:
            self.errors[name] += 1
        shown = [hex(a) for a in args[:4]]
        if path is not None and name in PATH_ARGS:
            shown[PATH_ARGS[name]] = f'"{mask_secrets(path)}"'
        argstr = ", ".join(shown[:max(3, PATH_ARGS.get(name, 0) + 1)])
        rec = {"ts": time.time(), "tid": tid, "nr": nr, "name": name, "args": argstr,
               "ret": ret, "path": path}
        if self.on_record:
            self.on_record(rec)
        if name in SENSITIVE and self.emit:
            self._log_event("syscall", "notice", f"[{tid}] {name}({argstr}) = {ret}",
                            {"tid": tid, "syscall": name, "ret": ret, "path": path}, pid=tid)

    def _log_event(self, etype, sev, summary, details=None, pid=None):
        if not self.emit:
            return
        try:
            import psutil
            p = psutil.Process(pid or self.root_pid)
            proc, user = p.name(), p.username()
        except Exception:
            proc = user = None
        self.emit({"type": etype, "severity": sev, "pid": pid or self.root_pid,
                   "process": proc, "user": user, "summary": summary, "details": details or {}})
