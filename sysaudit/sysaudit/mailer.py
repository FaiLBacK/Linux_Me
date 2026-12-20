"""Отправка писем по SMTP (SSL, STARTTLS или без шифрования) с вложениями
и встроенными изображениями. Используется оповещениями и скриптом send_charts.py."""

import mimetypes
import os
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

# Известные почтовые сервисы: домен -> (сервер, порт, шифрование)
PROVIDERS = {
    "gmail.com": ("smtp.gmail.com", 465, "ssl"),
    "googlemail.com": ("smtp.gmail.com", 465, "ssl"),
    "yandex.ru": ("smtp.yandex.ru", 465, "ssl"),
    "ya.ru": ("smtp.yandex.ru", 465, "ssl"),
    "yandex.com": ("smtp.yandex.com", 465, "ssl"),
    "mail.ru": ("smtp.mail.ru", 465, "ssl"),
    "bk.ru": ("smtp.mail.ru", 465, "ssl"),
    "inbox.ru": ("smtp.mail.ru", 465, "ssl"),
    "list.ru": ("smtp.mail.ru", 465, "ssl"),
    "rambler.ru": ("smtp.rambler.ru", 465, "ssl"),
    "ukr.net": ("smtp.ukr.net", 465, "ssl"),
    "i.ua": ("smtp.i.ua", 465, "ssl"),
    "outlook.com": ("smtp-mail.outlook.com", 587, "starttls"),
    "hotmail.com": ("smtp-mail.outlook.com", 587, "starttls"),
    "live.com": ("smtp-mail.outlook.com", 587, "starttls"),
    "yahoo.com": ("smtp.mail.yahoo.com", 465, "ssl"),
    "icloud.com": ("smtp.mail.me.com", 587, "starttls"),
    "proton.me": ("smtp.protonmail.ch", 587, "starttls"),
}


def guess_server(address):
    """Подбирает SMTP-сервер по домену адреса отправителя."""
    domain = address.rsplit("@", 1)[-1].lower()
    if domain in PROVIDERS:
        return PROVIDERS[domain]
    return (f"smtp.{domain}", 465, "ssl")


def build_message(sender, recipients, subject, text, html=None, attachments=(), inline=()):
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[-1] if "@" in sender else None)
    msg.set_content(text)
    if html:
        cids = {}
        for path in inline:
            cids[os.path.basename(path)] = make_msgid()[1:-1]
        for name, cid in cids.items():
            html = html.replace(f"cid:{name}", f"cid:{cid}")
        msg.add_alternative(html, subtype="html")
        html_part = msg.get_payload()[-1]
        for path in inline:
            ctype = mimetypes.guess_type(path)[0] or "image/png"
            maintype, subtype = ctype.split("/", 1)
            with open(path, "rb") as f:
                html_part.add_related(f.read(), maintype=maintype, subtype=subtype,
                                      disposition="inline", cid=f"<{cids[os.path.basename(path)]}>",
                                      filename=os.path.basename(path))
    for path in attachments:
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        maintype, subtype = ctype.split("/", 1)
        with open(path, "rb") as f:
            msg.add_attachment(f.read(), maintype=maintype, subtype=subtype,
                               filename=os.path.basename(path))
    return msg


def send(host, port, security, user, password, msg, timeout=30):
    """Отправляет EmailMessage. security: ssl | starttls | none."""
    if security not in ("ssl", "starttls", "none"):
        raise ValueError("Неизвестный режим SMTP")
    ctx = ssl.create_default_context()
    if security == "ssl":
        server = smtplib.SMTP_SSL(host, port, context=ctx, timeout=timeout)
    else:
        server = smtplib.SMTP(host, port, timeout=timeout)
    try:
        server.ehlo()
        if security == "starttls":
            server.starttls(context=ctx)
            server.ehlo()
        if user and password:
            server.login(user, password)
        refused = server.send_message(msg)
    finally:
        try:
            server.quit()
        except smtplib.SMTPException:
            server.close()
    return refused


def send_simple(smtp_cfg, password, subject, text, recipients=None, html=None,
                attachments=(), inline=()):
    """Отправка по настройкам из config['smtp']."""
    sender = smtp_cfg.get("sender") or smtp_cfg.get("user")
    to = recipients or smtp_cfg.get("recipients") or []
    if not sender or not to:
        raise ValueError("Не указаны отправитель или получатели")
    host = smtp_cfg.get("host")
    port = smtp_cfg.get("port")
    security = smtp_cfg.get("security", "ssl")
    if not host:
        host, port, security = guess_server(sender)
    msg = build_message(sender, to, subject, text, html, attachments, inline)
    return send(host, int(port), security, smtp_cfg.get("user") or sender, password, msg)
