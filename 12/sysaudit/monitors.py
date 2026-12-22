import ctypes
import ctypes.util
import datetime as dt
import errno
import json
import logging
import os
import pwd
import re
import select
import shutil
import socket
import struct
import subprocess
import threading
import time

import psutil

from .security import mask_secrets

log = logging.getLogger("sysaudit.monitors")


def uid_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, TypeError):
        return str(uid)


class Monitor(threading.Thread):
    title = "monitor"

    def __init__(self, emit, config):
        super().__init__(daemon=True, name=self.title)
        self.emit = emit
        self.cfg = config
        self._stop_evt = threading.Event()
        self.status = "остановлен"

    def stop(self):
        self._stop_evt.set()

    @property
    def stopped(self):
        return self._stop_evt.is_set()

    def run(self):
        self.status = "работает"
        try:
            self.loop()
            self.status = "остановлен"
        except Exception as e:
            log.exception("%s упал", self.title)
            self.status = f"ошибка: {e}"
            self.emit(
                {
                    "type": "system",
                    "severity": "warning",
                    "summary": f"Монитор «{self.title}» остановлен: {e}",
                }
            )

    def loop(self):
        raise NotImplementedError


class ProcessMonitor(Monitor):
    title = "Процессы"
    ATTRS = ("pid", "ppid", "name", "username", "create_time", "cpu_times", "cmdline", "exe")

    def __init__(self, emit, config, usage_sink):
        super().__init__(emit, config)
        self.usage_sink = usage_sink
        self.procs = {}
        self.usage = {}
        self._last_flush = time.time()
        self._high_cpu = self._high_mem = 0

    def snapshot(self):
        out = {}
        for p in psutil.process_iter(self.ATTRS):
            i = p.info
            if i["create_time"] is None:
                continue
            if i["pid"] == 2 or i["ppid"] == 2:
                continue
            ct = i["cpu_times"]
            out[(i["pid"], i["create_time"])] = {
                "pid": i["pid"],
                "ppid": i["ppid"],
                "name": i["name"] or "?",
                "user": i["username"] or "?",
                "cpu": (ct.user + ct.system) if ct else 0.0,
                "cmdline": mask_secrets(" ".join(i["cmdline"] or []))[:1000],
                "exe": i["exe"] or "",
                "create_time": i["create_time"],
            }
        return out

    def loop(self):
        interval = float(self.cfg.get("poll_interval", 2.0))
        self.procs = self.snapshot()
        last = time.time()
        psutil.cpu_percent(None)
        while not self._stop_evt.wait(interval):
            now = time.time()
            dt_s = now - last
            last = now
            cur = self.snapshot()
            day = dt.date.today().isoformat()
            ignore = set(self.cfg.get("ignore_processes", []))

            for key in cur.keys() - self.procs.keys():
                i = cur[key]
                if i["name"] in ignore:
                    continue
                self.emit(
                    {
                        "type": "process_start",
                        "severity": "info",
                        "user": i["user"],
                        "pid": i["pid"],
                        "process": i["name"],
                        "summary": f"Запущен {i['name']} (PID {i['pid']}, PPID {i['ppid']})",
                        "details": {"cmdline": i["cmdline"], "exe": i["exe"], "ppid": i["ppid"]},
                    }
                )
                u = self.usage.setdefault((day, i["name"], i["user"]), [0.0, 0.0, 0])
                u[2] += 1
                u[0] += i["cpu"]

            for key in self.procs.keys() - cur.keys():
                i = self.procs[key]
                if i["name"] in ignore:
                    continue
                life = now - i["create_time"]
                self.emit(
                    {
                        "type": "process_exit",
                        "severity": "info",
                        "user": i["user"],
                        "pid": i["pid"],
                        "process": i["name"],
                        "summary": f"Завершён {i['name']} (PID {i['pid']}), "
                        f"работал {life:.0f} с, CPU {i['cpu']:.2f} с",
                        "details": {
                            "lifetime": round(life, 2),
                            "cpu_seconds": round(i["cpu"], 3),
                            "cmdline": i["cmdline"],
                        },
                    }
                )

            alive = set()
            for key, i in cur.items():
                prev = self.procs.get(key)
                if prev:
                    d = i["cpu"] - prev["cpu"]
                    if d > 0:
                        self.usage.setdefault((day, i["name"], i["user"]), [0.0, 0.0, 0])[0] += d
                alive.add((i["name"], i["user"]))
            for name, user in alive:
                self.usage.setdefault((day, name, user), [0.0, 0.0, 0])[1] += dt_s

            self.procs = cur
            self._check_resources()
            if now - self._last_flush > 30:
                self.flush()

        self.flush()

    def flush(self):
        if self.usage:
            usage, self.usage = self.usage, {}
            try:
                self.usage_sink(usage)
            except Exception:
                log.exception("не удалось сохранить статистику приложений")
        self._last_flush = time.time()

    def _check_resources(self):
        cpu = psutil.cpu_percent(None)
        mem = psutil.virtual_memory().percent
        th_cpu = self.cfg.get("cpu_alert_threshold", 90)
        th_mem = self.cfg.get("mem_alert_threshold", 90)
        self._high_cpu = self._high_cpu + 1 if cpu >= th_cpu else 0
        self._high_mem = self._high_mem + 1 if mem >= th_mem else 0
        if self._high_cpu == 3:
            top = sorted(self.procs.values(), key=lambda i: -i["cpu"])[:3]
            self.emit(
                {
                    "type": "resource",
                    "severity": "warning",
                    "summary": f"Загрузка CPU {cpu:.0f}% (порог {th_cpu}%)",
                    "details": {"cpu": cpu, "top": [t["name"] for t in top]},
                }
            )
        if self._high_mem == 3:
            self.emit(
                {
                    "type": "resource",
                    "severity": "warning",
                    "summary": f"Занято памяти {mem:.0f}% (порог {th_mem}%)",
                    "details": {"mem": mem},
                }
            )


class ProcConnectorMonitor(Monitor):
    title = "exec (netlink)"
    NETLINK_CONNECTOR = 11
    CN_IDX_PROC = CN_VAL_PROC = 1
    PROC_CN_MCAST_LISTEN, PROC_CN_MCAST_IGNORE = 1, 2
    PROC_EVENT_EXEC = 0x00000002

    def loop(self):
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, self.NETLINK_CONNECTOR)
        try:
            sock.bind((0, self.CN_IDX_PROC))

            cn = struct.pack("=IIIIHH", self.CN_IDX_PROC, self.CN_VAL_PROC, 0, 0, 4, 0)
            op = struct.pack("=I", self.PROC_CN_MCAST_LISTEN)
            hdr = struct.pack("=IHHII", 16 + len(cn) + len(op), 3, 0, 0, os.getpid())
            sock.send(hdr + cn + op)
            sock.settimeout(1.0)
            while not self.stopped:
                try:
                    data = sock.recv(4096)
                except socket.timeout:
                    continue
                self._parse(data)
        finally:
            sock.close()

    def _parse(self, data):
        off = 0
        while off + 16 <= len(data):
            msg_len = struct.unpack_from("=I", data, off)[0]
            if msg_len < 16:
                break
            payload = data[off + 16 + 20 : off + msg_len]
            if len(payload) >= 16:
                what = struct.unpack_from("=I", payload, 0)[0]
                if what == self.PROC_EVENT_EXEC and len(payload) >= 24:
                    pid, tgid = struct.unpack_from("=ii", payload, 16)
                    if pid == tgid:
                        self._on_exec(tgid)
            off += (msg_len + 3) & ~3

    def _on_exec(self, pid):
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                name, user = p.name(), p.username()
                cmd = mask_secrets(" ".join(p.cmdline()))[:1000]
                ppid = p.ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return
        self.emit(
            {
                "type": "process_exec",
                "severity": "info",
                "user": user,
                "pid": pid,
                "process": name,
                "summary": f"exec {name} (PID {pid})",
                "details": {"cmdline": cmd, "ppid": ppid},
            }
        )


_libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
_libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]

IN_ATTRIB, IN_CLOSE_WRITE = 0x4, 0x8
IN_MOVED_FROM, IN_MOVED_TO, IN_CREATE, IN_DELETE = 0x40, 0x80, 0x100, 0x200
IN_DELETE_SELF, IN_Q_OVERFLOW, IN_IGNORED, IN_ISDIR = 0x400, 0x4000, 0x8000, 0x40000000
IN_NONBLOCK, IN_CLOEXEC = 0o4000, 0o2000000
WATCH_MASK = (
    IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF
)


class FileMonitor(Monitor):
    title = "Файлы"

    def __init__(self, emit, config):
        super().__init__(emit, config)
        self.fd = -1
        self.wd = {}
        self.depth = {}
        self.cookies = {}
        self.recent = {}
        self.excluded = [config.expand(p) for p in config.get("exclude_paths", [])]
        self.excluded.append(config.data_dir)
        self.sensitive = set(config.get("sensitive_files", []))
        self.max_watches = int(config.get("max_watches", 4096))
        self.max_depth = int(config.get("watch_depth", 2))

    def _excluded(self, path):
        return any(path == e or path.startswith(e + os.sep) for e in self.excluded)

    def add_watch(self, path, depth):
        if len(self.wd) >= self.max_watches or self._excluded(path):
            return
        wd = _libc.inotify_add_watch(self.fd, os.fsencode(path), WATCH_MASK)
        if wd < 0:
            return
        self.wd[wd] = path
        self.depth[path] = depth
        if depth < self.max_depth:
            try:
                with os.scandir(path) as it:
                    for e in it:
                        if e.is_dir(follow_symlinks=False) and not e.name.startswith("."):
                            self.add_watch(e.path, depth + 1)
            except OSError:
                pass

    def loop(self):
        self.fd = _libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1")
        try:
            for p in self.cfg.get("watch_paths", []):
                p = self.cfg.expand(p)
                if os.path.isdir(p):
                    self.add_watch(p, 0)
            self.status = f"работает, наблюдений: {len(self.wd)}"
            while not self.stopped:
                r, _, _ = select.select([self.fd], [], [], 1.0)
                if not r:
                    continue
                try:
                    data = os.read(self.fd, 65536)
                except BlockingIOError:
                    continue
                self._parse(data)
        finally:
            os.close(self.fd)

    def _parse(self, data):
        off = 0
        while off + 16 <= len(data):
            wd, mask, cookie, length = struct.unpack_from("iIII", data, off)
            name = data[off + 16 : off + 16 + length].split(b"\0", 1)[0]
            off += 16 + length
            if mask & IN_Q_OVERFLOW:
                self.emit(
                    {
                        "type": "system",
                        "severity": "warning",
                        "summary": "Очередь inotify переполнена — часть событий потеряна",
                    }
                )
                continue
            if mask & IN_IGNORED:
                p = self.wd.pop(wd, None)
                self.depth.pop(p, None)
                continue
            base = self.wd.get(wd)
            if base is None:
                continue
            path = os.path.join(base, os.fsdecode(name)) if name else base
            is_dir = bool(mask & IN_ISDIR)
            if self._excluded(path):
                continue
            if mask & IN_CREATE:
                if is_dir and self.depth.get(base, 0) < self.max_depth:
                    self.add_watch(path, self.depth.get(base, 0) + 1)
                self._report("file_create", path, is_dir)
            elif mask & IN_CLOSE_WRITE:
                self._report("file_modify", path, is_dir)
            elif mask & IN_ATTRIB:
                self._report("file_attrib", path, is_dir)
            elif mask & (IN_DELETE | IN_DELETE_SELF):
                self._report("file_delete", path, is_dir)
            elif mask & IN_MOVED_FROM:
                self.cookies[cookie] = path
                if len(self.cookies) > 1000:
                    self.cookies.clear()
            elif mask & IN_MOVED_TO:
                src = self.cookies.pop(cookie, None)
                self._report("file_move", path, is_dir, src=src)

    def _report(self, etype, path, is_dir, src=None):
        now = time.time()
        key = (path, etype)
        if now - self.recent.get(key, 0) < 1.0:
            return
        self.recent[key] = now
        if len(self.recent) > 5000:
            self.recent = {k: v for k, v in self.recent.items() if now - v < 5}
        owner = mode = size = None
        try:
            st = os.lstat(path)
            owner, mode, size = uid_name(st.st_uid), oct(st.st_mode & 0o7777), st.st_size
        except OSError:
            pass
        sensitive = path in self.sensitive or (src in self.sensitive if src else False)
        verbs = {
            "file_create": "создан",
            "file_modify": "изменён",
            "file_attrib": "сменены атрибуты",
            "file_delete": "удалён",
            "file_move": "перемещён",
        }
        what = "Каталог" if is_dir else "Файл"
        summary = f"{what} {verbs[etype]}: {path}" + (f" (из {src})" if src else "")
        self.emit(
            {
                "type": etype,
                "severity": "warning" if sensitive else "info",
                "user": owner,
                "summary": summary,
                "details": {
                    "path": path,
                    "src": src,
                    "is_dir": is_dir,
                    "mode": mode,
                    "size": size,
                    "sensitive": sensitive,
                },
            }
        )


class NetworkMonitor(Monitor):
    title = "Сеть"

    def snapshot(self):
        out = {}
        try:
            conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            return out
        skip_lo = self.cfg.get("net_ignore_loopback", True)
        for c in conns:
            if c.type != socket.SOCK_STREAM:
                continue
            laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
            raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
            if skip_lo and c.raddr and (c.raddr.ip.startswith("127.") or c.raddr.ip == "::1"):
                continue
            proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
            out[(proto, laddr, raddr, c.status, c.pid)] = c
        return out

    def _proc(self, pid):
        if not pid:
            return None, None
        try:
            p = psutil.Process(pid)
            return p.name(), p.username()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return None, None

    def loop(self):
        interval = max(2.0, float(self.cfg.get("poll_interval", 2.0)))
        prev = self.snapshot()
        while not self._stop_evt.wait(interval):
            cur = self.snapshot()
            for key in cur.keys() - prev.keys():
                proto, laddr, raddr, status, pid = key
                name, user = self._proc(pid)
                if status == psutil.CONN_LISTEN:
                    self.emit(
                        {
                            "type": "net_listen",
                            "severity": "notice",
                            "user": user,
                            "pid": pid,
                            "process": name,
                            "summary": f"{name or '?'} слушает {proto} {laddr}",
                            "details": {"proto": proto, "laddr": laddr},
                        }
                    )
                elif status == psutil.CONN_ESTABLISHED and raddr:
                    self.emit(
                        {
                            "type": "net_connect",
                            "severity": "info",
                            "user": user,
                            "pid": pid,
                            "process": name,
                            "summary": f"{name or '?'}: {proto} {laddr} ↔ {raddr}",
                            "details": {"proto": proto, "laddr": laddr, "raddr": raddr},
                        }
                    )
            for key in prev.keys() - cur.keys():
                proto, laddr, raddr, status, pid = key
                if status == psutil.CONN_ESTABLISHED and raddr:
                    self.emit(
                        {
                            "type": "net_close",
                            "severity": "info",
                            "pid": pid,
                            "summary": f"Закрыто {proto} {laddr} ↔ {raddr}",
                            "details": {"proto": proto, "laddr": laddr, "raddr": raddr},
                        }
                    )
            prev = cur


class JournalMonitor(Monitor):
    title = "Системный журнал"
    RX_FAIL = re.compile(
        r"(?i)(failed password|authentication failure|invalid user|"
        r"incorrect password|FAILED SU|maximum authentication attempts)"
    )
    RX_USER = (
        re.compile(r"for (?:invalid user )?(\S+) from"),
        re.compile(r"\buser[= ](\S+)"),
        re.compile(r"^\s*(\S+) : .*COMMAND="),
        re.compile(r"session opened for user (\S+)"),
    )

    def __init__(self, emit, config):
        super().__init__(emit, config)
        self.proc = None

    def _command(self):
        if shutil.which("journalctl"):
            return [
                "journalctl",
                "-f",
                "-n",
                "0",
                "-o",
                "json",
                "--no-pager",
                "SYSLOG_FACILITY=4",
                "SYSLOG_FACILITY=10",
            ], "json"
        for p in ("/var/log/auth.log", "/var/log/secure"):
            if os.access(p, os.R_OK):
                return ["tail", "-n", "0", "-F", p], "text"
        return None, None

    def loop(self):
        cmd, fmt = self._command()
        if not cmd:
            self.status = "нет доступа к журналу"
            return
        self.proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1
        )
        try:
            while not self.stopped:
                r, _, _ = select.select([self.proc.stdout], [], [], 1.0)
                if not r:
                    if self.proc.poll() is not None:
                        self.status = (
                            "journalctl завершился (нет прав? добавьте в группу systemd-journal)"
                        )
                        return
                    continue
                line = self.proc.stdout.readline()
                if not line:
                    continue
                self._handle(line, fmt)
        finally:
            self.stop_proc()

    def stop_proc(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(2)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def _handle(self, line, fmt):
        if fmt == "json":
            try:
                rec = json.loads(line)
            except ValueError:
                return
            msg = rec.get("MESSAGE", "")
            if isinstance(msg, list):
                msg = bytes(msg).decode("utf-8", "replace")
            comm = rec.get("SYSLOG_IDENTIFIER") or rec.get("_COMM") or "?"
            pid = int(rec.get("_PID", 0) or 0) or None
            ts = int(rec.get("__REALTIME_TIMESTAMP", 0)) / 1e6 or time.time()
        else:
            m = re.match(
                r"^\S+\s+\d+\s+[\d:]+\s+\S+\s+([\w.\-/]+)(?:\[(\d+)\])?:\s*(.*)$|"
                r"^\S+T\S+\s+\S+\s+([\w.\-/]+)(?:\[(\d+)\])?:\s*(.*)$",
                line.strip(),
            )
            if not m:
                return
            g = m.groups()
            comm, pid, msg = (g[0], g[1], g[2]) if g[0] else (g[3], g[4], g[5])
            pid = int(pid) if pid else None
            ts = time.time()
        msg = mask_secrets(msg)
        user = None
        for rx in self.RX_USER:
            m = rx.search(msg)
            if m:
                user = m.group(1).strip("()")
                break
        fail = bool(self.RX_FAIL.search(msg))
        sev = "warning" if fail else ("notice" if comm in ("sudo", "su", "sshd", "login") else "info")
        self.emit(
            {
                "ts": ts,
                "type": "auth_fail" if fail else "auth",
                "severity": sev,
                "user": user,
                "pid": pid,
                "process": comm,
                "summary": f"{comm}: {msg}"[:500],
                "details": {"message": msg, "source": fmt},
            }
        )

    def stop(self):
        super().stop()
        self.stop_proc()


def errno_name(e):
    return errno.errorcode.get(e, str(e))
