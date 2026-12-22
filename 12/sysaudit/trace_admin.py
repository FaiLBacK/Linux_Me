import json
import os
import subprocess
import sys
import threading

HELPER = "/opt/sysaudit/sysaudit/trace_admin.py"
PKEXEC = "/usr/bin/pkexec"


def start_time(pid):
    with open(f"/proc/{pid}/stat", "rb") as stat:
        return stat.read().rsplit(b")", 1)[1].split()[19].decode("ascii")


class AdminTracer(threading.Thread):
    def __init__(self, pid, on_record, on_finish, emit, decode_paths, started):
        super().__init__(daemon=True)
        self.pid = pid
        self.started = started
        self.decode = decode_paths
        self.callbacks = {"record": on_record, "event": emit}
        self.finish = on_finish
        self.cancelled = threading.Event()
        self.proc = None

    def stop(self):
        self.cancelled.set()
        if self.proc:
            self.proc.stdin.close()

    def run(self):
        summary = None
        try:
            cmd = [
                PKEXEC,
                "--disable-internal-agent",
                "/usr/bin/python3",
                "-I",
                HELPER,
                str(self.pid),
                str(int(self.decode)),
                self.started,
            ]
            with subprocess.Popen(
                cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8"
            ) as proc:
                self.proc = proc
                if self.cancelled.is_set():
                    self.stop()
                for line in proc.stdout:
                    kind, data = json.loads(line)
                    if kind == "finish":
                        summary = data
                    else:
                        self.callbacks[kind](data)
            if summary is None:
                error = {
                    126: "Авторизация отменена.",
                    127: "Нет разрешения. Проверьте наличие агента Polkit.",
                }
                summary = {
                    "error": error.get(
                        proc.returncode, f"Системный трассировщик завершился с кодом {proc.returncode}"
                    )
                }
        except Exception as exc:
            summary = {"error": str(exc)}
        self.finish(summary)


def main():
    sys.path.insert(0, "/opt/sysaudit")
    from sysaudit.tracer import SyscallTracer

    pid = int(sys.argv[1])
    if pid <= 1 or pid == os.getpid():
        raise ValueError("Недопустимый PID")

    def send(kind, data):
        try:
            print(json.dumps([kind, data]), flush=True)
        except BrokenPipeError:
            tracer.stop()

    try:
        same = start_time(pid) == sys.argv[3]
    except OSError:
        same = False
    if not same:
        print(json.dumps(["finish", {"error": "Процесс завершился или PID изменился."}]))
        return

    tracer = SyscallTracer(
        pid=pid,
        decode_paths=sys.argv[2] == "1",
        on_record=lambda row: send("record", row),
        emit=lambda event: send("event", event),
        on_finish=lambda result: send("finish", result),
    )

    def watch_gui():
        os.read(0, 1)
        tracer.stop()

    threading.Thread(target=watch_gui, daemon=True).start()
    tracer.run()


if __name__ == "__main__":
    main()
