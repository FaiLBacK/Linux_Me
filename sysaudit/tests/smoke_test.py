import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sysaudit import reports
from sysaudit.collector import Collector
from sysaudit.config import Config
from sysaudit.tracer import SyscallTracer

data = tempfile.mkdtemp(prefix="sa-data-")
watch = tempfile.mkdtemp(prefix="sa-watch-")
cfg = Config(data)
cfg["watch_paths"] = [watch]
cfg["net_ignore_loopback"] = False
cfg["poll_interval"] = 0.5
cfg["alert_rules"].append(
    {
        "name": "тест",
        "event_type": "file_create",
        "contains": "secret",
        "min_severity": "info",
        "actions": ["internal"],
        "enabled": True,
    }
)
col = Collector(cfg)
got_alerts = []
col.alerts.listeners.append(got_alerts.append)
col.start()
time.sleep(1.5)

with open(os.path.join(watch, "secret.txt"), "w") as f:
    f.write("x")
os.rename(os.path.join(watch, "secret.txt"), os.path.join(watch, "moved.txt"))
os.remove(os.path.join(watch, "moved.txt"))
p = subprocess.Popen(["sleep", "2"])
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen()
port = srv.getsockname()[1]
cli = socket.create_connection(("127.0.0.1", port))
conn, _ = srv.accept()
subprocess.run(["sh", "-c", "echo mysql -ppassword=hunter2 >/dev/null; sleep 1.2"], check=False)
time.sleep(3)
cli.close()
conn.close()
srv.close()
p.wait()
time.sleep(2)


recs = []
done = threading.Event()
tr = SyscallTracer(
    command=["ls", "/etc/hostname"], on_record=recs.append, on_finish=lambda s: done.set(), emit=col.emit
)
tr.start()
done.wait(15)
print("ptrace:", tr.total, "calls, error:", tr.error, "top:", tr.counts.most_common(5))
print("  execve/openat:", [r["args"] for r in recs if r["name"] in ("execve", "openat")][:4])
time.sleep(1.5)
col.stop()

eventlog = col.log
print("by type:", eventlog.stats_by("type"))
print("file events:", [r["summary"] for r in eventlog.query({"types": ["file_*"]}, newest_first=False)])
print(
    "masked:",
    [r["details"] for r in eventlog.query({"text": "hunter"})],
    "| masked hits:",
    eventlog.count({"text": "mysql"}),
)
print("net:", [r["summary"] for r in eventlog.query({"types": ["net_*"]})][:4])
print("alerts:", [a["message"] for a in got_alerts], eventlog.recent_alerts()[:1])
print(
    "users:", eventlog.distinct("user")[:5], "filter user root count:", eventlog.count({"user": "root"})
)
print("integrity:", eventlog.verify_integrity())
print("usage:", eventlog.app_usage(limit=3))

path, n = eventlog.rotate(max_events=10, max_db_mb=0, retention_days=0, max_archives=3)
print(
    "rotate:",
    n,
    os.path.basename(path),
    "left:",
    eventlog.count(),
    "integrity:",
    eventlog.verify_integrity(),
)
eventlog.add_events([{"type": "system", "summary": "after rotation"}])
print("integrity after append:", eventlog.verify_integrity())
print("archive search:", len(eventlog.read_archive(path, {"types": ["file_create"]})))

eventlog.conn.execute("UPDATE events SET summary='tampered' WHERE id=(SELECT MAX(id) FROM events)")
print("tampered integrity:", eventlog.verify_integrity())
d = reports.collect(eventlog, days=1)
files = reports.save_charts(d, os.path.join(data, "charts"))
print("charts:", [os.path.basename(f) for f in files])
with open(os.path.join(data, "report.html"), "w", encoding="utf-8") as report:
    report.write(reports.html_report(d, eventlog))
print("perms:", oct(os.stat(cfg.db_path).st_mode & 0o777), oct(os.stat(data).st_mode & 0o777))
print("DATA", data)
