#!/usr/bin/env python3
"""Построение диаграмм по журналу SysAudit (отдельный скрипт).

Создаёт PNG-файлы и manifest.json в указанной папке:
  app_time.png    — время работы приложений (часы)
  app_cpu.png     — процессорное время приложений
  user_tasks.png  — количество запущенных задач по пользователям
  event_types.png — события по типам
  timeline.png    — активность по часам

Примеры:
  python3 scripts/make_charts.py                       # за 7 дней в ./charts
  python3 scripts/make_charts.py --days 1 -o /tmp/ch --charts app_time user_tasks
  sudo python3 scripts/make_charts.py --data-dir /var/lib/sysaudit
"""

import argparse
import os
import sys

import matplotlib
matplotlib.use("Agg")      # без графической среды

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sysaudit import reports                      # noqa: E402
from sysaudit.config import default_data_dir      # noqa: E402
from sysaudit.storage import EventLog             # noqa: E402

KEYS = [k for k, _, _ in reports.CHARTS]


def main():
    p = argparse.ArgumentParser(description="Диаграммы по журналу SysAudit")
    p.add_argument("--data-dir", default=default_data_dir(), help="каталог данных SysAudit")
    p.add_argument("-o", "--out", default="charts", help="папка для PNG (по умолчанию ./charts)")
    p.add_argument("--days", type=int, default=7, help="период в днях (0 — всё время)")
    p.add_argument("--charts", nargs="+", choices=KEYS, default=["app_time", "user_tasks"],
                   help="какие диаграммы строить (по умолчанию app_time user_tasks)")
    p.add_argument("--all", action="store_true", help="построить все диаграммы")
    p.add_argument("--top", type=int, default=10, help="сколько приложений/пользователей показать")
    p.add_argument("--human-only", action="store_true",
                   help="только обычные пользователи (UID >= 1000)")
    p.add_argument("--dpi", type=int, default=120)
    a = p.parse_args()

    db = os.path.join(a.data_dir, "events.db")
    if not os.path.exists(db):
        sys.exit(f"Журнал не найден: {db}. Запустите SysAudit или укажите --data-dir.")
    log = EventLog(db, os.path.join(a.data_dir, "hmac.key"), readonly=True)
    data = reports.collect(log, a.days, a.human_only, a.top)
    files = reports.save_charts(data, a.out, None if a.all else a.charts, a.dpi)
    print(f"Период: {'всё время' if not a.days else f'{a.days} дн.'}, событий: {data['total']}")
    for f in files:
        print("  ", f)
    print(f"Манифест: {os.path.join(a.out, 'manifest.json')}")
    print(f"Отправка: python3 scripts/send_charts.py --dir {a.out} --from ВЫ@gmail.com --to КОМУ@mail.ru")


if __name__ == "__main__":
    main()
