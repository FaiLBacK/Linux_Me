import os, sys, time, threading, subprocess
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sysaudit.tracer import SyscallTracer
ev = []
# 1) запуск команды с потомками
recs = []; done = threading.Event()
t = SyscallTracer(command=["sh", "-c", "cat /etc/hostname > /dev/null; ls / >/dev/null"],
                  on_record=recs.append, on_finish=lambda s: done.set(), emit=ev.append)
t.start(); print("launch finished:", done.wait(20), "total", t.total, "err", t.error)
print(" top:", t.counts.most_common(6))
print(" execve:", [r["args"] for r in recs if r["name"] == "execve"])
print(" opened hostname:", any("hostname" in (r["path"] or "") for r in recs))
# 2) подключение к работающему процессу и отключение
p = subprocess.Popen(["python3", "-c", "import time\nwhile True: open('/etc/hostname').read(); time.sleep(0.05)"])
time.sleep(0.5)
recs2 = []; done2 = threading.Event()
t2 = SyscallTracer(pid=p.pid, on_record=recs2.append, on_finish=lambda s: done2.set())
t2.start(); time.sleep(1.0); t2.stop(); print("attach finished:", done2.wait(10), "total", t2.total, "err", t2.error)
time.sleep(0.5)
st = open(f"/proc/{p.pid}/stat").read().rsplit(")",1)[1].split()[0]
n_before = len(recs2); time.sleep(0.3)
print(" target state after detach:", st, "(should be S/R, alive)", p.poll() is None)
try:
    assert done2.is_set() and not t2.error and t2.total > 0, t2.error
    assert st not in ("T", "t", "Z") and p.poll() is None
    assert len(recs2) == n_before
finally:
    p.kill()
    p.wait()
print("events emitted:", [e["summary"][:70] for e in ev if e["type"]=="trace"])
