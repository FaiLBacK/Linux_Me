#!/usr/bin/env python3
"""Отправка диаграмм SysAudit по электронной почте (отдельный скрипт).

Берёт PNG из папки (созданной make_charts.py или программой) и отправляет
письмо с указанного ящика на указанный адрес. SMTP-сервер определяется
по домену отправителя (gmail.com, yandex.ru, mail.ru, ukr.net, outlook.com…)
или задаётся вручную.

Пароль можно передать: --password, переменной SYSAUDIT_SMTP_PASSWORD
или ввести с клавиатуры (не отображается). Для Gmail/Яндекса/Mail.ru нужен
«пароль приложения».

Примеры:
  python3 scripts/send_charts.py --from me@gmail.com --to boss@mail.ru
  python3 scripts/send_charts.py --dir charts --from me@ukr.net --to a@x.com b@y.com \\
      --password 'abcd efgh ijkl mnop' --subject "Отчёт за неделю"
  python3 scripts/send_charts.py --make --days 1 --from me@yandex.ru --to me@yandex.ru
  python3 scripts/send_charts.py --from me@corp.local --to a@corp.local \\
      --smtp mail.corp.local --port 587 --security starttls
"""

import argparse
from contextlib import ExitStack
import getpass
import glob
import os
import smtplib
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sysaudit import charts_mail, mailer  # noqa: E402


def main(stack):
    p = argparse.ArgumentParser(description="Отправка диаграмм SysAudit на почту")
    p.add_argument("--from", dest="sender", required=True, help="почта отправителя")
    p.add_argument("--password", help="пароль (лучше не указывать — будет запрошен)")
    p.add_argument("--to", nargs="+", required=True, help="адрес(а) получателя")
    p.add_argument("--dir", default="charts", help="папка с PNG (по умолчанию ./charts)")
    p.add_argument("--files", nargs="+", help="конкретные файлы вместо --dir")
    p.add_argument("--subject", help="тема письма")
    p.add_argument("--smtp", help="SMTP-сервер (по умолчанию — по домену отправителя)")
    p.add_argument("--port", type=int)
    p.add_argument("--security", choices=["ssl", "starttls", "none"])
    p.add_argument("--login", help="логин SMTP, если отличается от адреса")
    p.add_argument("--no-attach", action="store_true", help="только в теле письма, без вложений")
    p.add_argument("--make", action="store_true", help="сначала построить диаграммы (make_charts)")
    p.add_argument("--days", type=int, default=7, help="период для --make")
    p.add_argument("--data-dir", help="каталог данных SysAudit для --make и --logs")
    p.add_argument("--logs", action="store_true", help="приложить до 100 последних событий всех пользователей")
    a = p.parse_args()

    if a.logs and a.no_attach:
        p.error("--logs несовместим с --no-attach")
    if a.make and (a.files or a.days < 0):
        p.error("--make требует неотрицательный период и не допускает --files")
    log = None
    if a.make or a.logs:
        from sysaudit.config import default_data_dir
        from sysaudit.storage import EventLog
        d = a.data_dir or default_data_dir()
        log = EventLog(os.path.join(d, "events.db"), os.path.join(d, "hmac.key"), readonly=True)
        stack.callback(log.close)
    password = a.password or os.environ.get("SYSAUDIT_SMTP_PASSWORD") or \
        getpass.getpass(f"Пароль для {a.sender}: ")

    if a.make:
        import matplotlib
        matplotlib.use("Agg")
        from sysaudit import reports
        files = reports.save_charts(reports.collect(log, a.days), a.dir, ["app_time", "user_tasks"])
    else:
        files = a.files or sorted(glob.glob(os.path.join(a.dir, "*.png")))
    files = [f for f in files if os.path.isfile(f)]
    if not files:
        sys.exit(f"Нет PNG-файлов в «{a.dir}». Сначала: python3 scripts/make_charts.py -o {a.dir}")

    host, port, security = a.smtp, a.port, a.security
    if not host:
        host, gport, gsec = mailer.guess_server(a.sender)
        port, security = port or gport, security or gsec
    security = security or "ssl"
    port = port or (465 if security == "ssl" else 587 if security == "starttls" else 25)

    print(f"Сервер: {host}:{port} ({security}); файлов: {len(files)} → {', '.join(a.to)}")
    try:
        refused = charts_mail.send_charts(a.sender, password, a.to, files, a.subject,
                                          charts_mail.load_manifest(os.path.dirname(files[0])),
                                          host, port, security, a.login, not a.no_attach,
                                          eventlog=log if a.logs else None)
    except smtplib.SMTPAuthenticationError:
        sys.exit("Ошибка входа: неверный логин/пароль. Для Gmail, Яндекса, Mail.ru "
                 "создайте «пароль приложения» в настройках безопасности почты.")
    except (OSError, smtplib.SMTPException) as e:
        sys.exit(f"Не удалось отправить: {e}")
    if refused:
        sys.exit("Не приняты адреса: " + ", ".join(refused))
    print("Письмо отправлено.")


if __name__ == "__main__":
    with ExitStack() as stack:
        main(stack)
