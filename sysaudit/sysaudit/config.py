import copy
import json
import os
import threading

from .security import secure_makedirs, secure_write

SEVERITIES = ["info", "notice", "warning", "critical"]
SEVERITY_RU = {"info": "Инфо", "notice": "Внимание", "warning": "Предупреждение", "critical": "Критично"}

EVENT_TYPES = {
    "process_start": "Запуск процесса",
    "process_exit": "Завершение процесса",
    "process_exec": "exec() (netlink)",
    "file_create": "Создание файла",
    "file_modify": "Изменение файла",
    "file_delete": "Удаление файла",
    "file_move": "Перемещение файла",
    "file_attrib": "Смена атрибутов",
    "net_connect": "Сетевое соединение",
    "net_listen": "Открыт порт",
    "net_close": "Соединение закрыто",
    "auth": "Аутентификация",
    "auth_fail": "Ошибка входа",
    "syscall": "Системный вызов (ptrace)",
    "trace": "Сеанс трассировки",
    "resource": "Ресурсы",
    "system": "Служебное",
}

DEFAULT_CONFIG = {
    "poll_interval": 2.0,
    "process_monitor": True,
    "proc_connector": True,
    "file_monitor": True,
    "watch_paths": ["/etc", "~"],
    "watch_depth": 2,
    "max_watches": 4096,
    "exclude_paths": ["~/.cache", "~/.local/share/sysaudit", "/var/lib/sysaudit"],
    "sensitive_files": [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/sudoers",
        "/etc/ssh/sshd_config",
        "/etc/crontab",
        "/etc/hosts",
    ],
    "net_monitor": True,
    "net_ignore_loopback": True,
    "journal_monitor": True,
    "write_syslog": False,
    "cpu_alert_threshold": 90,
    "mem_alert_threshold": 90,
    "rotation": {
        "max_events": 200000,
        "max_db_mb": 100,
        "retention_days": 30,
        "max_archives": 20,
        "check_interval": 300,
    },
    "smtp": {
        "host": "",
        "port": 465,
        "security": "ssl",
        "user": "",
        "sender": "",
        "recipients": [],
        "save_password": False,
    },
    "alert_cooldown": 60,
    "alert_rules": [
        {
            "name": "Изменение критичных файлов",
            "event_type": "file_*",
            "contains": "",
            "user": "",
            "min_severity": "warning",
            "actions": ["internal"],
            "enabled": True,
        },
        {
            "name": "Неудачный вход",
            "event_type": "auth_fail",
            "contains": "",
            "user": "",
            "min_severity": "info",
            "actions": ["internal"],
            "enabled": True,
        },
        {
            "name": "Использование sudo",
            "event_type": "auth",
            "contains": "sudo",
            "user": "",
            "min_severity": "info",
            "actions": ["internal"],
            "enabled": True,
        },
        {
            "name": "Высокая нагрузка",
            "event_type": "resource",
            "contains": "",
            "user": "",
            "min_severity": "warning",
            "actions": ["internal"],
            "enabled": True,
        },
    ],
}


def default_data_dir():
    env = os.environ.get("SYSAUDIT_HOME")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    if os.geteuid() == 0:
        return "/var/lib/sysaudit"
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "sysaudit")


def _merge(dst, src):
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _merge(dst[k], v)
        else:
            dst[k] = v


class Config:
    def __init__(self, data_dir=None):
        self.data_dir = os.path.abspath(data_dir or default_data_dir())
        secure_makedirs(self.data_dir)
        secure_makedirs(self.archive_dir)
        self.path = os.path.join(self.data_dir, "config.json")
        self._lock = threading.Lock()
        self.data = copy.deepcopy(DEFAULT_CONFIG)
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    _merge(self.data, json.load(f))
            except (OSError, ValueError):
                pass
        else:
            self.save()

    @property
    def db_path(self):
        return os.path.join(self.data_dir, "events.db")

    @property
    def archive_dir(self):
        return os.path.join(self.data_dir, "archive")

    @property
    def key_path(self):
        return os.path.join(self.data_dir, "hmac.key")

    @property
    def auth_path(self):
        return os.path.join(self.data_dir, "auth.json")

    @property
    def secrets_path(self):
        return os.path.join(self.data_dir, "secrets.json")

    @property
    def log_path(self):
        return os.path.join(self.data_dir, "sysaudit.log")

    def get(self, key, default=None):
        return self.data.get(key, default)

    def __getitem__(self, key):
        return self.data[key]

    def __setitem__(self, key, value):
        self.data[key] = value

    def expand(self, path):
        return os.path.abspath(os.path.expanduser(path))

    def save(self):
        with self._lock:
            secure_write(self.path, json.dumps(self.data, ensure_ascii=False, indent=2))
