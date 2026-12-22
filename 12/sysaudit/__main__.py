import argparse
import datetime as dt
import os
import signal
import sys
import time

from . import __version__
from .config import Config


def _parse_time(s):
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d", "%d.%m.%Y %H:%M", "%d.%m.%Y"):
        try:
            return dt.datetime.strptime(s, fmt).timestamp()
        except ValueError:
            pass
    raise SystemExit(f"Неверный формат времени: {s} (ожидается ГГГГ-ММ-ДД [ЧЧ:ММ])")


def cmd_daemon(args, cfg):
    from .collector import Collector, setup_logging
    from .security import drop_privileges

    setup_logging(cfg, args.verbose)
    col = Collector(cfg)
    if args.drop_to:
        import pwd

        pw = pwd.getpwnam(args.drop_to)
        for root, dirs, files in os.walk(cfg.data_dir):
            for n in dirs + files + [""]:
                os.chown(os.path.join(root, n), pw.pw_uid, pw.pw_gid)
        drop_privileges(args.drop_to)
        print(f"Привилегии понижены до {args.drop_to}")
    col.start()
    print(f"SysAudit {__version__}: сбор запущен, данные: {cfg.data_dir}")
    stop = []
    signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    signal.signal(signal.SIGINT, lambda *a: stop.append(1))
    while not stop:
        time.sleep(0.5)
    col.stop()


def cmd_search(args, cfg):
    from .config import EVENT_TYPES
    from .storage import LEVEL_SEV, EventLog

    log = EventLog(cfg.db_path, cfg.key_path, readonly=True)
    f = {
        "types": args.type,
        "user": args.user,
        "text": args.text,
        "process": args.process,
        "min_severity": args.severity,
        "ts_from": _parse_time(args.since),
        "ts_to": _parse_time(args.until),
    }
    for r in reversed(log.query(f, limit=args.limit)):
        t = dt.datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        print(
            f"{t}  {LEVEL_SEV[r['severity']]:<8} {EVENT_TYPES.get(r['type'], r['type'])[:22]:<22}"
            f" {r['user'] or '-':<10} {r['summary']}"
        )


def cmd_rotate(args, cfg):
    from .storage import EventLog

    rot = cfg["rotation"]
    path, n = EventLog(cfg.db_path, cfg.key_path).rotate(
        rot["max_events"], rot["max_db_mb"], rot["retention_days"], rot["max_archives"], force=args.force
    )
    print(f"Перенесено в архив: {n}" + (f" → {path}" if path else ""))


def cmd_verify(args, cfg):
    from .storage import EventLog

    ok, n, bad = EventLog(cfg.db_path, cfg.key_path).verify_integrity()
    print(
        f"Проверено записей: {n}. "
        + ("Целостность не нарушена." if ok else f"НАРУШЕНИЕ целостности на записи id={bad}!")
    )
    sys.exit(0 if ok else 2)


def cmd_report(args, cfg):
    from . import reports
    from .storage import EventLog

    log = EventLog(cfg.db_path, cfg.key_path, readonly=True)
    data = reports.collect(log, args.days, args.human_only)
    out = args.output or f"sysaudit-report-{dt.date.today()}.html"
    with open(out, "w", encoding="utf-8") as f:
        f.write(reports.html_report(data, log))
    print(f"Отчёт сохранён: {out}")


def main():
    parser = argparse.ArgumentParser(prog="sysaudit", description="Аудит и мониторинг системы Linux")
    parser.add_argument(
        "--data-dir",
        help="каталог данных (по умолчанию ~/.local/share/sysaudit или /var/lib/sysaudit для root)",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="cmd")
    gui = sub.add_parser("gui", help="графический интерфейс (по умолчанию)")
    gui.add_argument(
        "--no-collect",
        action="store_true",
        help="только просмотр: не запускать сбор (если работает служба)",
    )
    daemon = sub.add_parser("daemon", help="фоновый сбор событий без GUI")
    daemon.add_argument("--drop-to", metavar="USER", help="после запуска перейти на этого пользователя")
    daemon.add_argument("-v", "--verbose", action="store_true")
    search = sub.add_parser("search", help="поиск в журнале")
    search.add_argument("-t", "--type", action="append", help="тип события (можно file_*)")
    search.add_argument("-u", "--user")
    search.add_argument("-p", "--process")
    search.add_argument("-q", "--text")
    search.add_argument("--severity", choices=["info", "notice", "warning", "critical"])
    search.add_argument("--since", help="ГГГГ-ММ-ДД [ЧЧ:ММ]")
    search.add_argument("--until")
    search.add_argument("-n", "--limit", type=int, default=100)
    rotate = sub.add_parser("rotate", help="ротация/архивация журнала")
    rotate.add_argument("--force", action="store_true")
    sub.add_parser("verify", help="проверка целостности журнала (HMAC)")
    report = sub.add_parser("report", help="HTML-отчёт")
    report.add_argument("--days", type=int, default=7)
    report.add_argument("--human-only", action="store_true")
    report.add_argument("-o", "--output")
    args = parser.parse_args()
    os.umask(0o077)
    cfg = Config(args.data_dir)
    cmd = args.cmd or "gui"
    if cmd == "gui":
        from .gui import run_gui

        sys.exit(run_gui(cfg, collect=not getattr(args, "no_collect", False)))
    {
        "daemon": cmd_daemon,
        "search": cmd_search,
        "rotate": cmd_rotate,
        "verify": cmd_verify,
        "report": cmd_report,
    }[cmd](args, cfg)


if __name__ == "__main__":
    main()
