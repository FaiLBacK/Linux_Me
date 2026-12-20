"""Журнал событий: SQLite (WAL), цепочка HMAC для контроля целостности,
поиск с фильтрами, статистика, ротация и архивирование в .jsonl.gz."""

import datetime as dt
import gzip
import json
import os
import sqlite3
import threading
import time

from .security import chain_hash, load_hmac_key, secure_touch

SEV_LEVEL = {"info": 0, "notice": 1, "warning": 2, "critical": 3}
LEVEL_SEV = {v: k for k, v in SEV_LEVEL.items()}

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL    NOT NULL,
    type      TEXT    NOT NULL,
    severity  INTEGER NOT NULL DEFAULT 0,
    user      TEXT,
    pid       INTEGER,
    process   TEXT,
    summary   TEXT,
    details   TEXT,
    chain     TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_ts   ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_type ON events(type, ts);
CREATE INDEX IF NOT EXISTS ix_events_user ON events(user, ts);

CREATE TABLE IF NOT EXISTS app_usage (
    day          TEXT NOT NULL,
    app          TEXT NOT NULL,
    user         TEXT NOT NULL,
    cpu_seconds  REAL NOT NULL DEFAULT 0,
    wall_seconds REAL NOT NULL DEFAULT 0,
    launches     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, app, user)
);

CREATE TABLE IF NOT EXISTS alerts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL NOT NULL,
    rule      TEXT,
    severity  INTEGER,
    message   TEXT,
    event_id  INTEGER,
    channels  TEXT,
    status    TEXT
);
CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(ts);

CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""


def _payload(ev):
    """Каноническое представление события для HMAC."""
    return json.dumps([round(ev["ts"], 6), ev["type"], ev["severity"], ev.get("user"),
                       ev.get("pid"), ev.get("process"), ev.get("summary"), ev.get("details")],
                      ensure_ascii=False, sort_keys=True)


class EventLog:
    def __init__(self, db_path, key_path, archive_dir=None, readonly=False):
        self.db_path = db_path
        self.archive_dir = archive_dir or os.path.join(os.path.dirname(db_path), "archive")
        self.readonly = readonly
        if not readonly:
            secure_touch(db_path)
        self.key = load_hmac_key(key_path) if not readonly or os.path.exists(key_path) else None
        self._lock = threading.RLock()
        uri = f"file:{db_path}?mode=ro" if readonly else f"file:{db_path}"
        self.conn = sqlite3.connect(uri, uri=True, check_same_thread=False, timeout=10,
                                    isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout=10000")
        if not readonly:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(SCHEMA)
            for suffix in ("-wal", "-shm"):
                if os.path.exists(db_path + suffix):
                    os.chmod(db_path + suffix, 0o600)

    def close(self):
        with self._lock:
            self.conn.close()

    # ------------------------------------------------------------ запись
    def add_events(self, events):
        """Пакетная запись событий. Возвращает список присвоенных id."""
        if not events:
            return []
        ids = []
        with self._lock:
            cur = self.conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                row = cur.execute("SELECT chain FROM events ORDER BY id DESC LIMIT 1").fetchone()
                prev = row[0] if row else self._meta_get(cur, "chain_anchor", "")
                for ev in events:
                    ev.setdefault("ts", time.time())
                    ev.setdefault("severity", 0)
                    if isinstance(ev["severity"], str):
                        ev["severity"] = SEV_LEVEL.get(ev["severity"], 0)
                    det = ev.get("details")
                    if det is not None and not isinstance(det, str):
                        ev["details"] = json.dumps(det, ensure_ascii=False, default=str)
                    prev = chain_hash(self.key, prev, _payload(ev))
                    cur.execute(
                        "INSERT INTO events(ts,type,severity,user,pid,process,summary,details,chain)"
                        " VALUES (?,?,?,?,?,?,?,?,?)",
                        (ev["ts"], ev["type"], ev["severity"], ev.get("user"), ev.get("pid"),
                         ev.get("process"), ev.get("summary"), ev.get("details"), prev))
                    ev["id"] = cur.lastrowid
                    ids.append(cur.lastrowid)
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return ids

    def add_usage(self, usage):
        """usage: {(day, app, user): [cpu_seconds, wall_seconds, launches]}"""
        if not usage:
            return
        with self._lock:
            cur = self.conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            for (day, app, user), (cpu, wall, launches) in usage.items():
                cur.execute(
                    "INSERT INTO app_usage(day,app,user,cpu_seconds,wall_seconds,launches)"
                    " VALUES(?,?,?,?,?,?) ON CONFLICT(day,app,user) DO UPDATE SET"
                    " cpu_seconds=cpu_seconds+excluded.cpu_seconds,"
                    " wall_seconds=wall_seconds+excluded.wall_seconds,"
                    " launches=launches+excluded.launches",
                    (day, app, user, cpu, wall, launches))
            cur.execute("COMMIT")

    def add_alert(self, rule, severity, message, event_id, channels, status):
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO alerts(ts,rule,severity,message,event_id,channels,status)"
                " VALUES (?,?,?,?,?,?,?)",
                (time.time(), rule, severity, message, event_id, ",".join(channels), status))
            return cur.lastrowid

    def update_alert_status(self, alert_id, status):
        with self._lock:
            self.conn.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))

    # ------------------------------------------------------------ поиск
    @staticmethod
    def _where(f):
        """Строит условие WHERE по словарю фильтров."""
        conds, args = [], []
        f = f or {}
        if f.get("types"):
            types = list(f["types"])
            plain = [t for t in types if not t.endswith("*")]
            parts = []
            if plain:
                parts.append("type IN (%s)" % ",".join("?" * len(plain)))
                args += plain
            for t in types:
                if t.endswith("*"):
                    parts.append("type LIKE ?")
                    args.append(t[:-1] + "%")
            conds.append("(" + " OR ".join(parts) + ")")
        if f.get("user"):
            conds.append("user = ?")
            args.append(f["user"])
        if f.get("process"):
            conds.append("process LIKE ?")
            args.append("%" + f["process"] + "%")
        if f.get("pid"):
            conds.append("pid = ?")
            args.append(int(f["pid"]))
        if f.get("text"):
            conds.append("(summary LIKE ? OR details LIKE ? OR process LIKE ?)")
            args += ["%" + f["text"] + "%"] * 3
        if f.get("min_severity") is not None:
            sev = f["min_severity"]
            conds.append("severity >= ?")
            args.append(SEV_LEVEL.get(sev, sev) if isinstance(sev, str) else int(sev))
        if f.get("ts_from"):
            conds.append("ts >= ?")
            args.append(float(f["ts_from"]))
        if f.get("ts_to"):
            conds.append("ts <= ?")
            args.append(float(f["ts_to"]))
        return (" WHERE " + " AND ".join(conds)) if conds else "", args

    def query(self, filters=None, limit=1000, offset=0, newest_first=True):
        where, args = self._where(filters)
        order = "DESC" if newest_first else "ASC"
        sql = f"SELECT * FROM events{where} ORDER BY id {order} LIMIT ? OFFSET ?"
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, args + [limit, offset])]

    def count(self, filters=None):
        where, args = self._where(filters)
        with self._lock:
            return self.conn.execute(f"SELECT COUNT(*) FROM events{where}", args).fetchone()[0]

    def distinct(self, column):
        assert column in ("user", "type", "process")
        with self._lock:
            return [r[0] for r in self.conn.execute(
                f"SELECT DISTINCT {column} FROM events WHERE {column} IS NOT NULL ORDER BY 1")]

    def recent_alerts(self, limit=200):
        with self._lock:
            return [dict(r) for r in self.conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))]

    # ------------------------------------------------------------ статистика
    def stats_by(self, column, filters=None, limit=50):
        assert column in ("type", "user", "process", "severity")
        where, args = self._where(filters)
        sql = (f"SELECT COALESCE({column}, '?') AS k, COUNT(*) AS n FROM events{where}"
               f" GROUP BY k ORDER BY n DESC LIMIT ?")
        with self._lock:
            return [(r["k"], r["n"]) for r in self.conn.execute(sql, args + [limit])]

    def tasks_by_user(self, filters=None):
        """Различные PID пользователя в пределах выбранного периода."""
        where, args = self._where(dict(filters or {}, types=["process_start", "process_exec"]))
        sql = ("SELECT COALESCE(user, '?') AS u, COUNT(DISTINCT pid) AS n "
               f"FROM events{where} GROUP BY u HAVING n > 0 ORDER BY n DESC, u")
        with self._lock:
            return [(r["u"], r["n"]) for r in self.conn.execute(sql, args)]

    def stats_by_hour(self, filters=None):
        """Количество событий по часам и категориям (process/file/net/auth/...)."""
        where, args = self._where(filters)
        sql = ("SELECT CAST(ts/3600 AS INTEGER)*3600 AS h,"
               " substr(type, 1, instr(type || '_', '_')-1) AS cat, COUNT(*) AS n"
               f" FROM events{where} GROUP BY h, cat ORDER BY h")
        with self._lock:
            return [(r["h"], r["cat"], r["n"]) for r in self.conn.execute(sql, args)]

    def app_usage(self, day_from=None, day_to=None, user=None, limit=15, order="wall"):
        conds, args = [], []
        if day_from:
            conds.append("day >= ?")
            args.append(day_from)
        if day_to:
            conds.append("day <= ?")
            args.append(day_to)
        if user:
            conds.append("user = ?")
            args.append(user)
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        col = "wall" if order == "wall" else "cpu"
        sql = ("SELECT app, SUM(cpu_seconds) AS cpu, SUM(wall_seconds) AS wall,"
               f" SUM(launches) AS launches FROM app_usage{where} GROUP BY app"
               f" ORDER BY {col} DESC LIMIT ?")
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, args + [limit])]

    def usage_by_user(self, day_from=None, day_to=None):
        conds, args = [], []
        if day_from:
            conds.append("day >= ?")
            args.append(day_from)
        if day_to:
            conds.append("day <= ?")
            args.append(day_to)
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        sql = ("SELECT user, SUM(cpu_seconds) AS cpu, SUM(wall_seconds) AS wall,"
               f" SUM(launches) AS launches FROM app_usage{where} GROUP BY user ORDER BY launches DESC")
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, args)]

    def db_size(self):
        total = 0
        for suffix in ("", "-wal", "-shm"):
            try:
                total += os.path.getsize(self.db_path + suffix)
            except OSError:
                pass
        return total

    # ------------------------------------------------------------ целостность
    def verify_integrity(self, progress=None):
        """Проверяет цепочку HMAC. Возвращает (ok, проверено, id_первой_ошибки)."""
        if self.key is None:
            return False, 0, None
        with self._lock:
            prev = self._meta_get(self.conn, "chain_anchor", "")
            first = True
            checked = 0
            for r in self.conn.execute("SELECT * FROM events ORDER BY id"):
                ev = dict(r)
                expected = chain_hash(self.key, prev, _payload(ev))
                if expected != ev["chain"]:
                    return False, checked, ev["id"]
                prev = ev["chain"]
                first = False
                checked += 1
                if progress and checked % 5000 == 0:
                    progress(checked)
            del first
        return True, checked, None

    @staticmethod
    def _meta_get(cur, k, default=None):
        row = cur.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return row[0] if row else default

    # ------------------------------------------------------------ ротация
    def rotate(self, max_events=200000, max_db_mb=100, retention_days=30, max_archives=20,
               force=False):
        """Переносит старые события в архив (gzip JSON Lines) и удаляет их из БД.

        Условия: события старше retention_days; превышение max_events или
        max_db_mb (тогда архивируется самая старая треть). force=True —
        архивировать всё, кроме последних 1000 событий.
        Возвращает (путь_к_архиву | None, число_событий)."""
        with self._lock:
            total = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if total == 0:
                return None, 0
            min_id, max_id = self.conn.execute("SELECT MIN(id), MAX(id) FROM events").fetchone()
            cutoff_id = 0
            if retention_days:
                row = self.conn.execute("SELECT MAX(id) FROM events WHERE ts < ?",
                                        (time.time() - retention_days * 86400,)).fetchone()
                cutoff_id = row[0] or 0
            if max_events and total > max_events:
                cutoff_id = max(cutoff_id, max_id - int(max_events * 0.7))
            if max_db_mb and self.db_size() > max_db_mb * 1024 * 1024:
                cutoff_id = max(cutoff_id, min_id + total // 3)
            if force:
                cutoff_id = max(cutoff_id, max_id - 1000)
            if cutoff_id < min_id:
                return None, 0

            os.makedirs(self.archive_dir, mode=0o700, exist_ok=True)
            stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
            path = os.path.join(self.archive_dir, f"events-{stamp}.jsonl.gz")
            fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
            n = 0
            last_chain = None
            with os.fdopen(fd, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb") as gz:
                for r in self.conn.execute("SELECT * FROM events WHERE id <= ? ORDER BY id",
                                           (cutoff_id,)):
                    gz.write((json.dumps(dict(r), ensure_ascii=False) + "\n").encode("utf-8"))
                    last_chain = r["chain"]
                    n += 1
            cur = self.conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            cur.execute("DELETE FROM events WHERE id <= ?", (cutoff_id,))
            # якорь цепочки: следующая запись в БД продолжает цепочку из архива
            cur.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('chain_anchor', ?)", (last_chain,))
            cur.execute("DELETE FROM alerts WHERE ts < ?",
                        (time.time() - max(retention_days or 30, 1) * 86400,))
            cur.execute("DELETE FROM app_usage WHERE day < ?",
                        ((dt.date.today() - dt.timedelta(days=365)).isoformat(),))
            cur.execute("COMMIT")
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self.conn.execute("VACUUM")
            self._prune_archives(max_archives)
            return path, n

    def _prune_archives(self, max_archives):
        files = sorted(f for f in os.listdir(self.archive_dir) if f.startswith("events-"))
        for f in files[:-max_archives] if max_archives else []:
            try:
                os.remove(os.path.join(self.archive_dir, f))
            except OSError:
                pass

    def list_archives(self):
        if not os.path.isdir(self.archive_dir):
            return []
        out = []
        for f in sorted(os.listdir(self.archive_dir), reverse=True):
            p = os.path.join(self.archive_dir, f)
            out.append((f, os.path.getsize(p), os.path.getmtime(p)))
        return out

    @staticmethod
    def read_archive(path, filters=None, limit=5000):
        """Поиск по архиву без распаковки на диск."""
        f = filters or {}
        text = (f.get("text") or "").lower()
        out = []
        with gzip.open(path, "rt", encoding="utf-8") as gz:
            for line in gz:
                ev = json.loads(line)
                if f.get("types") and ev["type"] not in f["types"]:
                    continue
                if f.get("user") and ev.get("user") != f["user"]:
                    continue
                if text and text not in ((ev.get("summary") or "") + (ev.get("details") or "")).lower():
                    continue
                out.append(ev)
                if len(out) >= limit:
                    break
        return out
