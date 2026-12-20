"""Письмо с диаграммами: общий код для GUI и скрипта scripts/send_charts.py."""

import datetime as dt
import html
import json
import os
import socket

from . import mailer

TITLES = {"cpu_share": "Доли процессорного времени",
          "app_time": "Время работы приложений", "app_cpu": "Процессорное время приложений",
          "user_tasks": "Запущено задач по пользователям", "event_types": "События по типам",
          "timeline": "Активность по часам"}


def compose(chart_files, manifest=None, host=None):
    """Возвращает (text, html) письма; диаграммы встраиваются в тело через cid."""
    host = host or socket.gethostname()
    m = manifest or {}
    per = m.get("period") or [None, None]
    period = f"{per[0]} — {per[1]}" if per[0] else "всё время"
    lines = [f"Отчёт аудита системы {host}", f"Период: {period}",
             f"Сформирован: {m.get('generated', dt.datetime.now().strftime('%d.%m.%Y %H:%M'))}",
             f"Событий за период: {m.get('total_events', '—')}", ""]
    if m.get("apps_wall"):
        lines.append("Дольше всего работали приложения:")
        for a in m["apps_wall"][:5]:
            lines.append(f"  {a['app']}: {a['wall'] / 3600:.2f} ч, CPU {a['cpu']:.1f} с")
    if m.get("user_tasks"):
        lines.append("Запущено задач по пользователям:")
        for user, n in m["user_tasks"][:10]:
            lines.append(f"  {user}: {n}")
    lines.append("\nДиаграммы — во вложениях.")
    text = "\n".join(lines)

    e = html.escape
    body = [f"<div style='font-family:Arial,sans-serif;color:#191919'>"
            f"<h2 style='margin:0'>Отчёт аудита системы {e(host)}</h2>"
            f"<p style='color:#666'>Период: {e(period)} · событий: {e(str(m.get('total_events', '—')))}</p>"]
    for path in chart_files:
        name = os.path.basename(path)
        title = TITLES.get(os.path.splitext(name)[0], name)
        body.append(f"<h3>{e(title)}</h3><img src='cid:{e(name)}' alt='{e(title)}' "
                    f"style='max-width:100%;border:1px solid #e6e6e6'>")
    body.append("<p style='color:#666;font-size:12px'>Письмо создано SysAudit.</p></div>")
    return text, "".join(body)


def load_manifest(folder):
    try:
        with open(os.path.join(folder, "manifest.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def send_charts(sender, password, recipients, chart_files, subject=None, manifest=None,
                host=None, port=None, security=None, login=None, attach=True, eventlog=None):
    """Отправляет диаграммы: встроенными в письмо и (по умолчанию) вложениями."""
    if not chart_files:
        raise ValueError("Нет файлов диаграмм для отправки")
    if not host:
        host, port, security = mailer.guess_server(sender)
    text, body = compose(chart_files, manifest)
    if not attach:
        text = text.replace("Диаграммы — во вложениях.", "Диаграммы доступны в HTML-версии письма.")
    if eventlog is not None:
        note = "Во вложении recent.jsonl до 100 последних записей общего журнала без поля details."
        text += "\n" + note
        body += f"<p>{note}</p>"
    subject = subject or f"Отчёт SysAudit: {socket.gethostname()}, {dt.date.today():%d.%m.%Y}"
    msg = mailer.build_message(sender, recipients, subject, text, body,
                               attachments=chart_files if attach else (), inline=chart_files)
    if eventlog is not None:
        fields = ("id", "ts", "type", "severity", "user", "pid", "process", "summary")
        rows = eventlog.query(limit=100)
        payload = "".join(json.dumps({k: row[k] for k in fields}, ensure_ascii=False) + "\n"
                          for row in rows)
        msg.add_attachment(payload.encode("utf-8"), maintype="application",
                           subtype="octet-stream", filename="recent.jsonl")
    return mailer.send(host, int(port or 465), security or "ssl", login or sender, password, msg)
