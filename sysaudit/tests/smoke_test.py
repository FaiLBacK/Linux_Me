"""Дымовой тест ядра: сбор событий, поиск, целостность, ротация, отчёты, ptrace."""
import os, sys, time, socket, subprocess, tempfile, threading
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sysaudit.config import Config
from sysaudit.collector import Collector
from sysaudit import reports
from sysaudit.tracer import SyscallTracer

data = tempfile.mkdtemp(prefix="sa-data-")
watch = tempfile.mkdtemp(prefix="sa-watch-")
cfg = Config(data)
cfg["watch_paths"] = [watch]
cfg["net_ignore_loopback"] = False
cfg["poll_interval"] = 0.5
cfg["alert_rules"].append({"name": "тест", "event_type": "file_create", "contains": "secret",
                           "min_severity": "info", "actions": ["internal"], "enabled": True})
col = Collector(cfg)
got_alerts = []
col.alerts.listeners.append(got_alerts.append)
col.start()
time.sleep(1.5)
# события: файлы, процессы, сеть
with open(os.path.join(watch, "secret.txt"), "w") as f: f.write("x")
os.rename(os.path.join(watch, "secret.txt"), os.path.join(watch, "moved.txt"))
os.remove(os.path.join(watch, "moved.txt"))
p = subprocess.Popen(["sleep", "2"]); 
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(); port = srv.getsockname()[1]
cli = socket.create_connection(("127.0.0.1", port)); conn, _ = srv.accept()
subprocess.run(["sh", "-c", "echo mysql -ppassword=hunter2 >/dev/null; sleep 1.2"])
time.sleep(3)
cli.close(); conn.close(); srv.close(); p.wait()
time.sleep(2)

# ptrace
recs = []
done = threading.Event()
tr = SyscallTracer(command=["ls", "/etc/hostname"], on_record=recs.append,
                   on_finish=lambda s: done.set(), emit=col.emit)
tr.start(); done.wait(15)
print("ptrace:", tr.total, "calls, error:", tr.error, "top:", tr.counts.most_common(5))
print("  execve/openat:", [r["args"] for r in recs if r["name"] in ("execve","openat")][:4])
time.sleep(1.5)
col.stop()

L = col.log
print("by type:", L.stats_by("type"))
print("file events:", [r["summary"] for r in L.query({"types": ["file_*"]}, newest_first=False)])
print("masked:", [r["details"] for r in L.query({"text": "hunter"})], "| masked hits:", L.count({"text": "mysql"}))
print("net:", [r["summary"] for r in L.query({"types": ["net_*"]})][:4])
print("alerts:", [a["message"] for a in got_alerts], L.recent_alerts()[:1])
print("users:", L.distinct("user")[:5], "filter user root count:", L.count({"user": "root"}))
print("integrity:", L.verify_integrity())
print("usage:", L.app_usage(limit=3))
# ротация
path, n = L.rotate(max_events=10, max_db_mb=0, retention_days=0, max_archives=3)
print("rotate:", n, os.path.basename(path), "left:", L.count(), "integrity:", L.verify_integrity())
L.add_events([{"type": "system", "summary": "after rotation"}])
print("integrity after append:", L.verify_integrity())
print("archive search:", len(L.read_archive(path, {"types": ["file_create"]})))
# подделка
L.conn.execute("UPDATE events SET summary='tampered' WHERE id=(SELECT MAX(id) FROM events)")
print("tampered integrity:", L.verify_integrity())
d = reports.collect(L, days=1)
files = reports.save_charts(d, os.path.join(data, "charts"))
print("charts:", [os.path.basename(f) for f in files])
open(os.path.join(data, "report.html"), "w").write(reports.html_report(d, L))
print("perms:", oct(os.stat(cfg.db_path).st_mode & 0o777), oct(os.stat(data).st_mode & 0o777))
print("DATA", data)
