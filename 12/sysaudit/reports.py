import base64
import csv
import datetime as dt
import html
import io
import json
import os
import socket

from matplotlib.figure import Figure

from .config import EVENT_TYPES
from .storage import LEVEL_SEV

SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
TEXT, TEXT2, GRID, SURFACE = "#191919", "#666666", "#e6e6e6", "#ffffff"
CATEGORY_RU = {
    "process": "Процессы",
    "file": "Файлы",
    "net": "Сеть",
    "auth": "Вход/sudo",
    "syscall": "ptrace",
    "trace": "ptrace",
    "resource": "Ресурсы",
    "system": "Служебные",
}


def _is_human(user: str) -> bool:
    import pwd

    try:
        return pwd.getpwnam(user).pw_uid >= 1000 and user != "nobody"
    except (KeyError, TypeError):
        return False


def period(days):
    today = dt.date.today()
    if not days:
        return None, None, today.isoformat()
    start = today - dt.timedelta(days=days - 1)
    ts_from = dt.datetime.combine(start, dt.time()).timestamp()
    return ts_from, start.isoformat(), today.isoformat()


def collect(eventlog, days=7, human_only=False, top=10):
    ts_from, day_from, day_to = period(days)
    filters = {"ts_from": ts_from} if ts_from else {}
    if human_only:
        users = [row for row in eventlog.usage_by_user(day_from, day_to) if _is_human(row["user"])]
        merged = {}
        for user in users:
            for row in eventlog.app_usage(day_from, day_to, user=user["user"], limit=-1):
                name = row["app"]
                if name not in merged:
                    merged[name] = {"app": name, "cpu": 0, "wall": 0, "launches": 0}
                for field in ("cpu", "wall", "launches"):
                    merged[name][field] += row[field] or 0
        apps = list(merged.values())
    else:
        apps = eventlog.app_usage(day_from, day_to, limit=-1, order="wall")
    by_wall = sorted(apps, key=lambda a: -(a["wall"] or 0))
    by_cpu = sorted(apps, key=lambda a: -(a["cpu"] or 0))[:top]

    starts = eventlog.tasks_by_user(filters)
    if human_only:
        starts = [(u, n) for u, n in starts if _is_human(u)]
    if not starts:
        if not human_only:
            users = eventlog.usage_by_user(day_from, day_to)
        starts = [(row["user"], row["launches"]) for row in users if row["launches"]]
    by_type = eventlog.stats_by("type", filters, limit=-1)
    by_sev = eventlog.stats_by("severity", filters)
    hourly = eventlog.stats_by_hour(filters)
    return {
        "generated": dt.datetime.now().strftime("%d.%m.%Y %H:%M"),
        "days": days,
        "day_from": day_from,
        "day_to": day_to,
        "human_only": human_only,
        "cpu_total": sum(a["cpu"] or 0 for a in apps),
        "apps_wall": by_wall,
        "apps_cpu": by_cpu,
        "user_tasks": starts[:top],
        "by_type": by_type,
        "by_severity": [(LEVEL_SEV.get(s, s), n) for s, n in by_sev],
        "hourly": hourly,
        "total": eventlog.count(filters),
    }


def _style(ax, title):
    ax.set_title(title, loc="left", fontsize=12, color=TEXT, pad=12, fontweight="bold")
    ax.set_facecolor(SURFACE)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=TEXT2, labelsize=9, length=0)


def _empty(ax, title):
    _style(ax, title)
    ax.text(
        0.5, 0.5, "Нет данных за период", ha="center", va="center", color=TEXT2, transform=ax.transAxes
    )
    ax.set_xticks([])
    ax.set_yticks([])


def _hbar(fig, labels, values, title, unit, fmt):
    ax = fig.add_subplot(111)
    if not any(values):
        _empty(ax, title)
        return fig
    labels, values = labels[::-1], values[::-1]
    bars = ax.barh(range(len(values)), values, color=SERIES[0], height=0.6)
    _style(ax, title)
    ax.set_yticks(range(len(values)))
    ax.set_yticklabels([label[:28] for label in labels], color=TEXT)
    ax.set_xlabel(unit, color=TEXT2, fontsize=9)
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    vmax = max(values)
    for b, v in zip(bars, values):
        ax.text(
            b.get_width() + vmax * 0.01,
            b.get_y() + b.get_height() / 2,
            fmt(v),
            va="center",
            fontsize=8,
            color=TEXT2,
        )
    ax.set_xlim(0, vmax * 1.15)
    fig.tight_layout()
    return fig


def _fmt_hours(h):
    return f"{h:.1f} ч" if h >= 1 else f"{h * 60:.0f} мин"


def _time_unit(max_seconds):
    if max_seconds < 120:
        return 1, "секунды", lambda v: f"{v:.0f} с"
    if max_seconds < 7200:
        return 60, "минуты", lambda v: f"{v:.1f} мин"
    return 3600, "часы", lambda v: f"{v:.1f} ч"


def fig_app_wall(data, size=(8, 4.5)):
    apps = data["apps_wall"]
    size = (size[0], max(size[1], 1.2 + 0.30 * len(apps)))
    secs = [(a["wall"] or 0) for a in apps]
    div, unit, fmt = _time_unit(max(secs or [0]))
    return _hbar(
        Figure(figsize=size, facecolor=SURFACE),
        [a["app"] for a in apps],
        [s / div for s in secs],
        "Время работы по имени процесса",
        unit,
        lambda v: (
            f"{v * div:.1f} с"
            if v * div < 60
            else f"{v * div / 60:.1f} мин"
            if v * div < 3600
            else fmt(v)
        ),
    )


def fig_app_cpu(data, size=(8, 4.5)):
    apps = data["apps_cpu"]
    secs = [(a["cpu"] or 0) for a in apps]
    div, unit, fmt = _time_unit(max(secs or [0]))
    if div == 1:
        fmt = lambda v: f"{v:.2f} с"
    return _hbar(
        Figure(figsize=size, facecolor=SURFACE),
        [a["app"] for a in apps],
        [s / div for s in secs],
        "Процессорное время приложений",
        unit + " ЦП",
        fmt,
    )


def cpu_shares(data):
    total = data["cpu_total"]
    if not total:
        return []
    return [(a["app"], 100 * a["cpu"] / total) for a in data["apps_cpu"]]


def fig_cpu_share(data, size=(8, 4.5)):
    rows = cpu_shares(data)
    return _hbar(
        Figure(figsize=size, facecolor=SURFACE),
        [name for name, _ in rows],
        [value for _, value in rows],
        "Доли процессорного времени",
        "% от времени ЦП всех приложений",
        lambda v: f"{v:.1f} %",
    )


def fig_user_tasks(data, size=(8, 4.5)):
    fig = Figure(figsize=size, facecolor=SURFACE)
    ax = fig.add_subplot(111)
    rows = data["user_tasks"]
    title = "Запущено задач по пользователям"
    if not rows:
        _empty(ax, title)
        return fig
    users, counts = [r[0] for r in rows], [r[1] for r in rows]
    bars = ax.bar(range(len(users)), counts, color=SERIES[0], width=0.6)
    _style(ax, title)
    ax.set_xticks(range(len(users)))
    ax.set_xticklabels(
        users,
        rotation=30 if len(users) > 5 else 0,
        ha="right" if len(users) > 5 else "center",
        color=TEXT,
    )
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_ylabel("процессов", color=TEXT2, fontsize=9)
    n = len(users)
    pad = (max(n, 6) - n) / 2
    ax.set_xlim(-0.5 - pad, n - 0.5 + pad)
    for b, v in zip(bars, counts):
        ax.text(
            b.get_x() + b.get_width() / 2,
            b.get_height(),
            str(v),
            ha="center",
            va="bottom",
            fontsize=8,
            color=TEXT2,
        )
    fig.tight_layout()
    return fig


def fig_event_types(data, size=(8, 4.5)):
    rows = data["by_type"][:12]
    return _hbar(
        Figure(figsize=size, facecolor=SURFACE),
        [EVENT_TYPES.get(t, t) for t, _ in rows],
        [n for _, n in rows],
        "События по типам",
        "количество",
        lambda v: str(int(v)),
    )


def fig_timeline(data, size=(8, 4.5)):
    fig = Figure(figsize=size, facecolor=SURFACE)
    ax = fig.add_subplot(111)
    title = "Активность по часам"
    if not data["hourly"]:
        _empty(ax, title)
        return fig
    hours = sorted({h for h, _, _ in data["hourly"]})
    totals = {}
    for _, cat, n in data["hourly"]:
        totals[cat] = totals.get(cat, 0) + n
    cats = [c for c, _ in sorted(totals.items(), key=lambda x: -x[1])]
    shown, other = cats[:4], cats[4:]
    series = {c: dict.fromkeys(hours, 0) for c in shown + (["other"] if other else [])}
    for h, cat, n in data["hourly"]:
        series[cat if cat in shown else "other"][h] += n
    xs = [dt.datetime.fromtimestamp(h) for h in hours]
    _style(ax, title)
    for i, (cat, vals) in enumerate(series.items()):
        color = SERIES[i] if cat != "other" else "#9c9c9c"
        ax.plot(
            xs,
            [vals[h] for h in hours],
            color=color,
            linewidth=2,
            marker="o" if len(xs) < 30 else None,
            markersize=4,
            label=CATEGORY_RU.get(cat, "Прочее" if cat == "other" else cat),
        )
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_ylabel("событий в час", color=TEXT2, fontsize=9)
    ax.legend(frameon=False, fontsize=9, labelcolor=TEXT, loc="upper left", ncol=min(5, len(series)))
    import matplotlib.dates as mdates

    ax.xaxis.set_major_formatter(mdates.DateFormatter("%d.%m %H:%M"))
    if len(xs) < 3:
        ax.set_xlim(xs[0] - dt.timedelta(hours=2), xs[-1] + dt.timedelta(hours=2))
    ax.set_ylim(bottom=0)
    fig.autofmt_xdate()
    fig.tight_layout()
    return fig


CHARTS = [
    ("app_time", "Время работы приложений", fig_app_wall),
    ("app_cpu", "Процессорное время приложений", fig_app_cpu),
    ("cpu_share", "Доли процессорного времени", fig_cpu_share),
    ("user_tasks", "Задачи по пользователям", fig_user_tasks),
    ("event_types", "События по типам", fig_event_types),
    ("timeline", "Активность по часам", fig_timeline),
]


def save_charts(data, out_dir, keys=None, dpi=120):
    os.makedirs(out_dir, exist_ok=True)
    files = []
    for key, title, fn in CHARTS:
        if keys and key not in keys:
            continue
        path = os.path.join(out_dir, f"{key}.png")
        fn(data).savefig(path, dpi=dpi, facecolor=SURFACE)
        files.append(path)
    manifest = {
        "generated": data["generated"],
        "days": data["days"],
        "period": [data["day_from"], data["day_to"]],
        "total_events": data["total"],
        "charts": [os.path.basename(p) for p in files],
        "titles": {k: t for k, t, _ in CHARTS},
        "apps_wall": data["apps_wall"],
        "user_tasks": data["user_tasks"],
        "by_type": data["by_type"],
    }
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    return files


def _fig_b64(fig):
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=110, facecolor=SURFACE)
    return base64.b64encode(buf.getvalue()).decode()


def html_report(data, eventlog=None, recent=50):
    e = html.escape
    per = (
        "за всё время"
        if not data["days"]
        else f"за {data['days']} дн. ({data['day_from']} — {data['day_to']})"
    )
    parts = [
        f"""<!doctype html><html lang="ru"><head><meta charset="utf-8">
<title>Отчёт SysAudit</title><style>
body{{font-family:system-ui,sans-serif;color:{TEXT};background:#fafafa;margin:0;padding:24px}}
.wrap{{max-width:1000px;margin:auto}} h1{{margin:0 0 4px}} .muted{{color:{TEXT2}}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:20px 0}}
.tile{{background:#fff;border:1px solid #e6e6e6;border-radius:8px;padding:14px}}
.tile b{{display:block;font-size:26px}} img{{max-width:100%;background:#fff;border:1px solid #e6e6e6;border-radius:8px;margin:8px 0}}
table{{border-collapse:collapse;width:100%;background:#fff;font-size:13px}}
td,th{{border-bottom:1px solid #eee;padding:6px 8px;text-align:left}} th{{background:#f3f3f3}}
</style></head><body><div class="wrap">
<h1>Отчёт аудита системы</h1><div class="muted">Сформирован {e(data["generated"])}, период {e(per)},
            хост {e(socket.gethostname())}</div><div class="grid">
<div class="tile"><span class="muted">Всего событий</span><b>{data["total"]}</b></div>"""
    ]
    for sev, n in data["by_severity"]:
        parts.append(f'<div class="tile"><span class="muted">{e(str(sev))}</span><b>{n}</b></div>')
    parts.append("</div>")
    for key, title, fn in CHARTS:
        parts.append(
            f'<h2>{e(title)}</h2><img alt="{e(title)}" src="data:image/png;base64,{_fig_b64(fn(data))}">'
        )
    parts.append(
        "<h2>Приложения</h2><table><tr><th>Приложение</th><th>Время работы</th>"
        "<th>CPU, с</th><th>Запусков</th></tr>"
    )
    for a in data["apps_wall"]:
        parts.append(
            f"<tr><td>{e(a['app'])}</td><td>{_fmt_hours((a['wall'] or 0) / 3600)}</td>"
            f"<td>{(a['cpu'] or 0):.1f}</td><td>{a['launches'] or 0}</td></tr>"
        )
    parts.append("</table>")
    if eventlog is not None:
        ts_from, _, _ = period(data["days"])
        rows = eventlog.query({"ts_from": ts_from, "min_severity": 1}, limit=recent)
        parts.append(
            "<h2>Важные события</h2><table><tr><th>Время</th><th>Тип</th>"
            "<th>Пользователь</th><th>Описание</th></tr>"
        )
        for r in rows:
            t = dt.datetime.fromtimestamp(r["ts"]).strftime("%d.%m %H:%M:%S")
            parts.append(
                f"<tr><td>{t}</td><td>{e(EVENT_TYPES.get(r['type'], r['type']))}</td>"
                f"<td>{e(r['user'] or '')}</td><td>{e(r['summary'] or '')}</td></tr>"
            )
        parts.append("</table>")
    parts.append("</div></body></html>")
    return "".join(parts)


def export_csv(rows, path):
    cols = ["id", "ts", "time", "type", "severity", "user", "pid", "process", "summary", "details"]
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(cols)
        for r in rows:
            w.writerow(
                [
                    r["id"],
                    r["ts"],
                    dt.datetime.fromtimestamp(r["ts"]).isoformat(" ", "seconds"),
                    r["type"],
                    LEVEL_SEV.get(r["severity"], r["severity"]),
                    r["user"],
                    r["pid"],
                    r["process"],
                    r["summary"],
                    r["details"],
                ]
            )
