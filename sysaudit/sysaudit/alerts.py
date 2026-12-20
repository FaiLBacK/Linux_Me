"""Правила оповещений и каналы доставки: внутренние сообщения (окно программы
и рабочий стол через notify-send), электронная почта, системный журнал."""

import fnmatch
import logging
import queue
import shutil
import subprocess
import syslog
import threading
import time

from . import mailer
from .storage import LEVEL_SEV, SEV_LEVEL

log = logging.getLogger("sysaudit.alerts")

CHANNELS = {"internal": "Внутреннее сообщение", "desktop": "Рабочий стол (notify-send)",
            "email": "Электронная почта", "syslog": "Системный журнал"}


def rule_matches(rule, ev):
    if not rule.get("enabled", True):
        return False
    pattern = rule.get("event_type") or "*"
    if not fnmatch.fnmatch(ev["type"], pattern):
        return False
    if ev.get("severity", 0) < SEV_LEVEL.get(rule.get("min_severity", "info"), 0):
        return False
    if rule.get("user") and ev.get("user") != rule["user"]:
        return False
    needle = (rule.get("contains") or "").lower()
    if needle:
        hay = " ".join(str(ev.get(k) or "") for k in ("summary", "details", "process")).lower()
        if needle not in hay:
            return False
    return True


class AlertManager:
    def __init__(self, config, eventlog, password_provider=None):
        self.cfg = config
        self.log = eventlog
        self.password_provider = password_provider or (lambda: "")
        self.listeners = []            # функции f(alert_dict) — для GUI
        self.last_fired = {}
        self._q = queue.Queue(maxsize=500)
        self._worker = threading.Thread(target=self._deliver_loop, daemon=True, name="alerts")
        self._worker.start()

    def evaluate(self, ev):
        """Вызывается для каждого события после записи в журнал."""
        if ev["type"] == "system" and ev.get("summary", "").startswith("Оповещение"):
            return
        cooldown = float(self.cfg.get("alert_cooldown", 60))
        for rule in self.cfg.get("alert_rules", []):
            if not rule_matches(rule, ev):
                continue
            key = rule.get("name")
            now = time.time()
            if now - self.last_fired.get(key, 0) < cooldown:
                continue
            self.last_fired[key] = now
            self.fire(rule, ev)

    def fire(self, rule, ev):
        channels = rule.get("actions") or ["internal"]
        message = f"{rule.get('name')}: {ev.get('summary')}"
        alert_id = self.log.add_alert(rule.get("name"), ev.get("severity", 0), message,
                                      ev.get("id"), channels, "в очереди")
        alert = {"id": alert_id, "ts": time.time(), "rule": rule.get("name"), "message": message,
                 "severity": ev.get("severity", 0), "event": ev, "channels": channels}
        try:
            self._q.put_nowait(alert)
        except queue.Full:
            self.log.update_alert_status(alert_id, "отброшено: очередь переполнена")

    def _deliver_loop(self):
        while True:
            alert = self._q.get()
            results = []
            for ch in alert["channels"]:
                try:
                    getattr(self, "_send_" + ch)(alert)
                    results.append(f"{ch}: ok")
                except Exception as e:
                    log.warning("канал %s: %s", ch, e)
                    results.append(f"{ch}: ошибка ({e})")
            try:
                self.log.update_alert_status(alert["id"], "; ".join(results))
            except Exception:
                pass

    # ------------------------------------------------------------ каналы
    def _send_internal(self, alert):
        for f in list(self.listeners):
            f(alert)

    def _send_desktop(self, alert):
        if not shutil.which("notify-send"):
            raise RuntimeError("notify-send не установлен")
        urgency = "critical" if alert["severity"] >= 2 else "normal"
        subprocess.run(["notify-send", "-u", urgency, "-a", "SysAudit", "SysAudit",
                        alert["message"][:300]], timeout=5, check=False)

    def _send_syslog(self, alert):
        prio = syslog.LOG_WARNING if alert["severity"] >= 2 else syslog.LOG_NOTICE
        syslog.openlog("sysaudit", syslog.LOG_PID, syslog.LOG_AUTH)
        syslog.syslog(prio, alert["message"])

    def _send_email(self, alert):
        ev = alert["event"]
        when = time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(ev.get("ts", time.time())))
        text = (f"Сработало правило: {alert['rule']}\n"
                f"Время: {when}\nТип: {ev.get('type')}\n"
                f"Важность: {LEVEL_SEV.get(ev.get('severity', 0))}\n"
                f"Пользователь: {ev.get('user') or '-'}\nПроцесс: {ev.get('process') or '-'}"
                f" (PID {ev.get('pid') or '-'})\n\n{ev.get('summary')}\n\n"
                f"Подробности: {ev.get('details') or '-'}\n")
        mailer.send_simple(self.cfg["smtp"], self.password_provider(),
                           f"[SysAudit] {alert['rule']}", text)
