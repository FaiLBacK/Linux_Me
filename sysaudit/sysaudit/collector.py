"""Сборщик: запускает мониторы, пишет события в журнал пакетами,
передаёт их правилам оповещений и подписчикам (GUI), выполняет ротацию."""

import logging
import logging.handlers
import os
import queue
import syslog
import threading
import time

from .alerts import AlertManager
from .monitors import (FileMonitor, JournalMonitor, NetworkMonitor, ProcConnectorMonitor,
                       ProcessMonitor)
from .security import load_smtp_password, secure_touch
from .storage import EventLog

log = logging.getLogger("sysaudit")


def setup_logging(config, verbose=False):
    """Собственный журнал программы с ротацией (5 файлов по 1 МБ)."""
    secure_touch(config.log_path)
    handler = logging.handlers.RotatingFileHandler(config.log_path, maxBytes=1_000_000,
                                                   backupCount=5, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    if verbose:
        root.addHandler(logging.StreamHandler())


class Collector:
    def __init__(self, config, eventlog=None):
        self.cfg = config
        self.log = eventlog or EventLog(config.db_path, config.key_path, config.archive_dir)
        self.smtp_password = load_smtp_password(config.secrets_path)
        self.alerts = AlertManager(config, self.log, lambda: self.smtp_password)
        self.listeners = []                 # f(list_of_events)
        self.monitors = []
        self._q = queue.Queue(maxsize=50000)
        self._stop_evt = threading.Event()
        self._writer = None
        self.dropped = 0
        self.written = 0
        self.last_rotation = time.time()
        self.running = False

    # ------------------------------------------------------------ события
    def emit(self, ev):
        ev.setdefault("ts", time.time())
        try:
            self._q.put_nowait(ev)
        except queue.Full:
            self.dropped += 1

    def _writer_loop(self):
        while not self._stop_evt.is_set() or not self._q.empty():
            batch = []
            try:
                batch.append(self._q.get(timeout=0.5))
                while len(batch) < 2000:
                    batch.append(self._q.get_nowait())
            except queue.Empty:
                pass
            if batch:
                self._process(batch)
            self._maybe_rotate()

    def _process(self, batch):
        try:
            self.log.add_events(batch)
            self.written += len(batch)
        except Exception:
            log.exception("ошибка записи в журнал")
            return
        for ev in batch:
            try:
                self.alerts.evaluate(ev)
            except Exception:
                log.exception("ошибка правил оповещений")
            if self.cfg.get("write_syslog") and ev.get("severity", 0) >= 2:
                syslog.openlog("sysaudit", syslog.LOG_PID, syslog.LOG_AUTH)
                syslog.syslog(syslog.LOG_WARNING, f"{ev['type']}: {ev.get('summary')}")
        for f in list(self.listeners):
            try:
                f(batch)
            except Exception:
                log.exception("ошибка подписчика")

    def _maybe_rotate(self, force=False):
        rot = self.cfg["rotation"]
        if not force and time.time() - self.last_rotation < rot.get("check_interval", 300):
            return None
        self.last_rotation = time.time()
        try:
            path, n = self.log.rotate(rot.get("max_events"), rot.get("max_db_mb"),
                                      rot.get("retention_days"), rot.get("max_archives"),
                                      force=force)
        except Exception as e:
            log.exception("ошибка ротации")
            return f"Ошибка ротации: {e}"
        if path:
            self.log.add_events([{"type": "system", "severity": "notice",
                                  "summary": f"Ротация журнала: {n} событий перенесено в "
                                             f"{os.path.basename(path)}",
                                  "details": {"archive": path, "count": n}}])
            return f"В архив перенесено {n} событий: {path}"
        return "Ротация не требуется"

    def rotate_now(self):
        return self._maybe_rotate(force=True)

    # ------------------------------------------------------------ управление
    def start(self):
        if self.running:
            return
        self._stop_evt.clear()
        self._writer = threading.Thread(target=self._writer_loop, daemon=True, name="writer")
        self._writer.start()
        c = self.cfg
        mons = []
        if c.get("process_monitor", True):
            mons.append(ProcessMonitor(self.emit, c, self.log.add_usage))
        if c.get("proc_connector", True) and os.geteuid() == 0:
            mons.append(ProcConnectorMonitor(self.emit, c))
        if c.get("file_monitor", True):
            mons.append(FileMonitor(self.emit, c))
        if c.get("net_monitor", True):
            mons.append(NetworkMonitor(self.emit, c))
        if c.get("journal_monitor", True):
            mons.append(JournalMonitor(self.emit, c))
        self.monitors = mons
        for m in mons:
            m.start()
        self.running = True
        self.emit({"type": "system", "severity": "notice",
                   "summary": f"Сбор событий запущен (PID {os.getpid()}, UID {os.geteuid()}),"
                              f" мониторов: {len(mons)}"})

    def stop(self):
        if not self.running:
            return
        self.emit({"type": "system", "severity": "notice", "summary": "Сбор событий остановлен"})
        for m in self.monitors:
            m.stop()
        for m in self.monitors:
            m.join(timeout=3)
        self._stop_evt.set()
        if self._writer:
            self._writer.join(timeout=5)
        self.running = False

    def status(self):
        return [(m.title, m.status if m.is_alive() else "остановлен") for m in self.monitors]
