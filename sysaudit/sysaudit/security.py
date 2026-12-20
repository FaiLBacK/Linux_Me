"""Безопасность: права на файлы, пароль доступа к GUI, маскирование секретов,
HMAC-ключ целостности журнала и понижение привилегий процесса."""

import ctypes
import ctypes.util
import grp
import hashlib
import hmac
import json
import os
import pwd
import re
import secrets
import time

# ---------------------------------------------------------------- файлы

def secure_makedirs(path):
    """Создаёт каталог с правами 0700 (данные аудита видит только владелец)."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        if os.stat(path).st_uid == os.geteuid():
            os.chmod(path, 0o700)
    except OSError:
        pass


def secure_touch(path):
    """Создаёт файл с правами 0600 до того, как в него что-то запишут."""
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
    os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def secure_write(path, text):
    """Атомарная запись файла с правами 0600."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def check_permissions(path):
    """Возвращает список предупреждений о слишком широких правах."""
    warnings = []
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            p = os.path.join(root, name)
            try:
                mode = os.stat(p).st_mode & 0o777
            except OSError:
                continue
            if mode & 0o077:
                warnings.append(f"{p}: права {oct(mode)} — доступ есть у группы/других")
    return warnings

# ---------------------------------------------------------------- секреты в данных

_MASK_RULES = [
    (re.compile(r"(?i)((?:password|passwd|pass|pwd|token|secret|api[_-]?key|auth)[=:]\s*)(\S+)"), r"\1***"),
    (re.compile(r"(?i)(--(?:password|passwd|token|secret|api-key)[= ])(\S+)"), r"\1***"),
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^:/\s]+:)([^@\s]+)(@)"), r"\1***\3"),
    (re.compile(r"(\bmysql\b.*?\s-p)(\S+)"), r"\1***"),
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)(\S+)"), r"\1***"),
]


def mask_secrets(text):
    """Скрывает пароли/токены в командных строках перед записью в журнал."""
    if not text:
        return text
    for rx, repl in _MASK_RULES:
        text = rx.sub(repl, text)
    return text

# ---------------------------------------------------------------- HMAC целостности

def load_hmac_key(path):
    if not os.path.exists(path):
        secure_write(path, secrets.token_hex(32))
    with open(path, encoding="utf-8") as f:
        return bytes.fromhex(f.read().strip())


def chain_hash(key, prev_hash, payload):
    return hmac.new(key, (prev_hash or "").encode() + b"|" + payload.encode("utf-8"),
                    hashlib.sha256).hexdigest()

# ---------------------------------------------------------------- пароль GUI

PBKDF2_ITER = 240_000


class AccessControl:
    """Пароль на запуск графического интерфейса (PBKDF2-HMAC-SHA256 с солью)
    и защита от перебора: после 5 неудач — пауза, растущая экспоненциально."""

    def __init__(self, path):
        self.path = path
        self.failures = 0

    def is_configured(self):
        return os.path.exists(self.path)

    def set_password(self, password):
        if len(password) < 6:
            raise ValueError("Пароль должен быть не короче 6 символов")
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITER)
        secure_write(self.path, json.dumps({"salt": salt.hex(), "hash": digest.hex(),
                                            "iter": PBKDF2_ITER}))

    def lockout_remaining(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return 0
        until = data.get("locked_until", 0)
        return max(0, int(until - time.time()))

    def verify(self, password):
        with open(self.path, encoding="utf-8") as f:
            data = json.load(f)
        if data.get("locked_until", 0) > time.time():
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(data["salt"]),
                                     int(data.get("iter", PBKDF2_ITER)))
        ok = hmac.compare_digest(digest.hex(), data["hash"])
        if ok:
            data.pop("locked_until", None)
            data["failures"] = 0
        else:
            data["failures"] = data.get("failures", 0) + 1
            if data["failures"] >= 5:
                data["locked_until"] = time.time() + min(3600, 30 * 2 ** (data["failures"] - 5))
        secure_write(self.path, json.dumps(data))
        return ok

# ---------------------------------------------------------------- SMTP-пароль

def load_smtp_password(secrets_path):
    env = os.environ.get("SYSAUDIT_SMTP_PASSWORD")
    if env:
        return env
    try:
        with open(secrets_path, encoding="utf-8") as f:
            return json.load(f).get("smtp_password", "")
    except (OSError, ValueError):
        return ""


def save_smtp_password(secrets_path, password):
    secure_write(secrets_path, json.dumps({"smtp_password": password}))

# ---------------------------------------------------------------- понижение привилегий

_libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)

PR_SET_KEEPCAPS = 8
PR_CAPBSET_DROP = 24
PR_SET_NO_NEW_PRIVS = 38
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_RAISE = 2
_LINUX_CAPABILITY_VERSION_3 = 0x20080522

CAPS = {"CAP_DAC_READ_SEARCH": 2, "CAP_KILL": 5, "CAP_SETGID": 6, "CAP_SETUID": 7,
        "CAP_SETPCAP": 8, "CAP_NET_ADMIN": 12, "CAP_SYS_PTRACE": 19, "CAP_SYS_ADMIN": 21}
# Что нужно сборщику: читать /proc/<pid>/fd чужих процессов, трассировать,
# подписываться на netlink proc connector.
REQUIRED_CAPS = ["CAP_DAC_READ_SEARCH", "CAP_SYS_PTRACE", "CAP_NET_ADMIN"]


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                ("inheritable", ctypes.c_uint32)]


def _prctl(option, arg2=0, arg3=0, arg4=0, arg5=0):
    res = _libc.prctl(ctypes.c_int(option), ctypes.c_ulong(arg2), ctypes.c_ulong(arg3),
                      ctypes.c_ulong(arg4), ctypes.c_ulong(arg5))
    if res != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"prctl({option}): {os.strerror(err)}")


def _capset(cap_numbers):
    mask = [0, 0]
    for c in cap_numbers:
        mask[c // 32] |= 1 << (c % 32)
    hdr = _CapHeader(_LINUX_CAPABILITY_VERSION_3, 0)
    data = (_CapData * 2)()
    for i in range(2):
        data[i].effective = data[i].permitted = data[i].inheritable = mask[i]
    if _libc.capset(ctypes.byref(hdr), data) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"capset: {os.strerror(err)}")


def current_caps():
    """Эффективные capabilities текущего процесса (из /proc/self/status)."""
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("CapEff:"):
                eff = int(line.split()[1], 16)
                return [n for n, v in CAPS.items() if eff & (1 << v)]
    return []


def drop_privileges(username, keep=REQUIRED_CAPS):
    """Переход с root на непривилегированного пользователя с сохранением
    только нужных capabilities. Остальные удаляются из bounding set,
    включается NO_NEW_PRIVS — setuid-программы больше не дадут прав."""
    if os.geteuid() != 0:
        return False
    pw = pwd.getpwnam(username)
    keep_nums = [CAPS[c] for c in keep]
    # 1. убрать из bounding set всё лишнее (пока есть CAP_SETPCAP)
    last_cap = 40
    try:
        with open("/proc/sys/kernel/cap_last_cap") as f:
            last_cap = int(f.read())
    except OSError:
        pass
    for cap in range(last_cap + 1):
        if cap not in keep_nums:
            try:
                _prctl(PR_CAPBSET_DROP, cap)
            except OSError:
                pass
    # 2. сохранить capabilities при смене UID
    _prctl(PR_SET_KEEPCAPS, 1)
    groups = [g.gr_gid for g in grp.getgrall() if pw.pw_name in g.gr_mem]
    os.setgroups(groups)
    os.setresgid(pw.pw_gid, pw.pw_gid, pw.pw_gid)
    os.setresuid(pw.pw_uid, pw.pw_uid, pw.pw_uid)
    # 3. оставить только нужные capabilities и сделать их эффективными
    #    (ambient-набор не заполняем: дочерние процессы, например journalctl,
    #    capabilities не унаследуют)
    _capset(keep_nums)
    _prctl(PR_SET_NO_NEW_PRIVS, 1)
    os.environ["HOME"] = pw.pw_dir
    os.environ["USER"] = os.environ["LOGNAME"] = pw.pw_name
    return True
