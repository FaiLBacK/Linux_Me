import collections
import datetime as dt
import json
import logging
import os
import platform
import queue
import signal
import time
from typing import ClassVar

import psutil
from PyQt5.QtCore import (
    QAbstractTableModel,
    QDateTime,
    QObject,
    QPointF,
    QSortFilterProxyModel,
    Qt,
    QTimer,
    pyqtSignal,
)
from PyQt5.QtGui import QBrush, QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QAction,
    QApplication,
    QCheckBox,
    QComboBox,
    QDateTimeEdit,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QStyle,
    QSystemTrayIcon,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

try:
    from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
except ImportError:
    from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas

import contextlib

from . import APP_NAME, __version__, charts_mail, mailer, reports
from .alerts import CHANNELS
from .collector import Collector, setup_logging
from .config import EVENT_TYPES, SEVERITIES, SEVERITY_RU
from .security import AccessControl, check_permissions, current_caps, save_smtp_password
from .storage import LEVEL_SEV, EventLog
from .trace_admin import HELPER, PKEXEC, AdminTracer, start_time
from .tracer import SyscallTracer

SEV_COLORS = {0: None, 1: QColor("#e8f1fc"), 2: QColor("#fff3d6"), 3: QColor("#fde2e2")}
ACCENT = QColor("#257de0")


def fmt_ts(ts, with_date=True):
    if not ts:
        return ""
    return dt.datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M:%S" if with_date else "%H:%M:%S")


def fmt_bytes(n):
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}" if unit != "Б" else f"{int(n)} {unit}"
        n /= 1024
    return f"{n:.1f} ПБ"


def ro_item(text, align_right=False):
    it = QTableWidgetItem("" if text is None else str(text))
    it.setFlags(it.flags() & ~Qt.ItemIsEditable)
    if align_right:
        it.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
    return it


def setup_table(view, stretch_last=True):
    view.setSelectionBehavior(QAbstractItemView.SelectRows)
    view.setAlternatingRowColors(True)
    view.verticalHeader().setVisible(False)
    view.verticalHeader().setDefaultSectionSize(22)
    view.horizontalHeader().setStretchLastSection(stretch_last)
    view.horizontalHeader().setHighlightSections(False)
    view.setWordWrap(False)


class Bridge(QObject):
    events = pyqtSignal(object)
    alert = pyqtSignal(object)
    trace_done = pyqtSignal(object)


class PasswordDialog(QDialog):
    def __init__(self, access, first_run=False, parent=None):
        super().__init__(parent)
        self.access = access
        self.first_run = first_run
        self.setWindowTitle(f"{APP_NAME} — " + ("задайте пароль" if first_run else "вход"))
        lay = QFormLayout(self)
        info = QLabel(
            "Первый запуск: задайте пароль для доступа к журналу аудита."
            if first_run
            else "Введите пароль для доступа к журналу аудита."
        )
        info.setWordWrap(True)
        lay.addRow(info)
        self.pw = QLineEdit()
        self.pw.setEchoMode(QLineEdit.Password)
        lay.addRow("Пароль:", self.pw)
        self.pw2 = QLineEdit()
        self.pw2.setEchoMode(QLineEdit.Password)
        if first_run:
            lay.addRow("Повторите:", self.pw2)
        self.msg = QLabel()
        self.msg.setStyleSheet("color:#c0392b")
        lay.addRow(self.msg)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.check)
        bb.rejected.connect(self.reject)
        lay.addRow(bb)

    def check(self):
        if self.first_run:
            if self.pw.text() != self.pw2.text():
                self.msg.setText("Пароли не совпадают")
                return
            try:
                self.access.set_password(self.pw.text())
            except ValueError as e:
                self.msg.setText(str(e))
                return
            self.accept()
            return
        wait = self.access.lockout_remaining()
        if wait:
            self.msg.setText(f"Слишком много попыток. Подождите {wait} с.")
            return
        if self.access.verify(self.pw.text()):
            self.accept()
        else:
            self.pw.clear()
            wait = self.access.lockout_remaining()
            self.msg.setText("Неверный пароль" + (f". Блокировка на {wait} с." if wait else ""))


class ProcessModel(QAbstractTableModel):
    COLS = (
        "Имя",
        "PID",
        "Пользователь",
        "ЦП, %",
        "Память",
        "Память, %",
        "Потоки",
        "Состояние",
        "Запущен",
        "Командная строка",
    )
    STATUS_RU: ClassVar[dict] = {
        "running": "выполняется",
        "sleeping": "ожидание",
        "disk-sleep": "ввод-вывод",
        "stopped": "приостановлен",
        "zombie": "зомби",
        "idle": "простой",
        "tracing-stop": "трассировка",
    }

    def __init__(self):
        super().__init__()
        self.rows = []

    def set_rows(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=None):
        return len(self.rows)

    def columnCount(self, parent=None):
        return len(self.COLS)

    def headerData(self, section, orient, role=Qt.DisplayRole):
        if orient == Qt.Horizontal and role == Qt.DisplayRole:
            return self.COLS[section]
        return None

    def data(self, idx, role=Qt.DisplayRole):
        r = self.rows[idx.row()]
        c = idx.column()
        if role == Qt.DisplayRole:
            return [
                r["name"],
                r["pid"],
                r["user"],
                f"{r['cpu']:.1f}",
                fmt_bytes(r["rss"]),
                f"{r['mem']:.1f}",
                r["threads"],
                self.STATUS_RU.get(r["status"], r["status"]),
                fmt_ts(r["started"]),
                r["cmd"],
            ][c]
        if role == Qt.UserRole:
            return [
                r["name"].lower(),
                r["pid"],
                r["user"],
                r["cpu"],
                r["rss"],
                r["mem"],
                r["threads"],
                r["status"],
                r["started"],
                r["cmd"],
            ][c]
        if role == Qt.TextAlignmentRole and c in (1, 3, 4, 5, 6):
            return int(Qt.AlignRight | Qt.AlignVCenter)
        if role == Qt.BackgroundRole and c == 3:
            a = min(1.0, r["cpu"] / 50)
            if a > 0.02:
                return QBrush(QColor(255, 200, 60, int(40 + a * 140)))
        if role == Qt.ForegroundRole and r["status"] in ("stopped", "zombie"):
            return QBrush(QColor("#999999"))
        return None


class ProcessesTab(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        lay = QVBoxLayout(self)
        top = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Поиск по имени, PID, пользователю или команде…")
        self.only_mine = QCheckBox("Только мои процессы")
        top.addWidget(self.search, 1)
        top.addWidget(self.only_mine)
        lay.addLayout(top)

        self.model = ProcessModel()
        self.proxy = QSortFilterProxyModel()
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(Qt.UserRole)
        self.proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.proxy.setFilterKeyColumn(-1)
        self.view = QTableView()
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.sortByColumn(3, Qt.DescendingOrder)
        setup_table(self.view)
        self.view.setSelectionMode(QAbstractItemView.SingleSelection)
        for i, w in enumerate([180, 70, 110, 70, 90, 80, 60, 110, 140]):
            self.view.setColumnWidth(i, w)
        self.view.setContextMenuPolicy(Qt.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self.context_menu)
        self.view.doubleClicked.connect(lambda *_: self.properties())
        lay.addWidget(self.view)

        bottom = QHBoxLayout()
        self.summary = QLabel()
        bottom.addWidget(self.summary, 1)
        for text, slot in [
            ("Свойства", self.properties),
            ("Трассировать (ptrace)", self.trace),
            ("Приостановить", lambda: self.signal(signal.SIGSTOP)),
            ("Продолжить", lambda: self.signal(signal.SIGCONT)),
            ("Завершить принудительно", lambda: self.signal(signal.SIGKILL)),
            ("Снять задачу", lambda: self.signal(signal.SIGTERM)),
        ]:
            b = QPushButton(text)
            b.clicked.connect(slot)
            bottom.addWidget(b)
        lay.addLayout(bottom)
        self.search.textChanged.connect(self.proxy.setFilterFixedString)
        self.only_mine.toggled.connect(lambda *_: self.update_rows(self.main.last_procs))

    def update_rows(self, procs):
        if procs is None:
            return
        sel = self.selected_pid()
        me = psutil.Process().username()
        rows = [p for p in procs if not self.only_mine.isChecked() or p["user"] == me]
        self.model.set_rows(rows)
        if sel is not None:
            for r in range(self.proxy.rowCount()):
                if self.proxy.index(r, 1).data(Qt.UserRole) == sel:
                    self.view.selectRow(r)
                    break
        cpu = psutil.cpu_percent(None)
        self.summary.setText(
            f"Процессов: {len(procs)}   ЦП: {cpu:.0f}%   Память: {psutil.virtual_memory().percent:.0f}%"
        )

    def selected_pid(self):
        idx = self.view.selectionModel().selectedRows(1) if self.view.selectionModel() else []
        return idx[0].data(Qt.UserRole) if idx else None

    def selected_name(self):
        idx = self.view.selectionModel().selectedRows(0)
        return idx[0].data(Qt.DisplayRole) if idx else ""

    def context_menu(self, pos):
        if self.selected_pid() is None:
            return
        m = QMenu(self)
        m.addAction("Снять задачу (SIGTERM)", lambda: self.signal(signal.SIGTERM))
        m.addAction("Завершить принудительно (SIGKILL)", lambda: self.signal(signal.SIGKILL))
        m.addSeparator()
        m.addAction("Приостановить (SIGSTOP)", lambda: self.signal(signal.SIGSTOP))
        m.addAction("Продолжить (SIGCONT)", lambda: self.signal(signal.SIGCONT))
        m.addSeparator()
        m.addAction("Трассировать системные вызовы", self.trace)
        m.addAction("События этого процесса в журнале", self.show_events)
        m.addAction("Свойства", self.properties)
        m.exec_(self.view.viewport().mapToGlobal(pos))

    def signal(self, sig):
        pid = self.selected_pid()
        if pid is None:
            return
        name = self.selected_name()
        names = {
            signal.SIGTERM: "Снять задачу",
            signal.SIGKILL: "Завершить принудительно",
            signal.SIGSTOP: "Приостановить",
            signal.SIGCONT: "Продолжить",
        }
        if (
            sig in (signal.SIGTERM, signal.SIGKILL)
            and QMessageBox.question(self, APP_NAME, f"{names[sig]}: {name} (PID {pid})?")
            != QMessageBox.Yes
        ):
            return
        try:
            os.kill(pid, sig)
            ok = True
            msg = f"{names[sig]}: {name} (PID {pid}) — сигнал {signal.Signals(sig).name} отправлен"
        except OSError as e:
            ok = False
            msg = f"{names[sig]}: {name} (PID {pid}) — отказ: {e.strerror}"
            QMessageBox.warning(self, APP_NAME, msg)
        self.main.log_action(msg, "notice" if ok else "warning", pid=pid, process=name)

    def trace(self):
        pid = self.selected_pid()
        if pid is not None:
            self.main.tabs.setCurrentWidget(self.main.trace_tab)
            self.main.trace_tab.pid.setValue(pid)

    def show_events(self):
        pid = self.selected_pid()
        if pid is not None:
            self.main.tabs.setCurrentWidget(self.main.journal_tab)
            self.main.journal_tab.reset_filters()
            self.main.journal_tab.pid_filter = pid
            self.main.journal_tab.refresh()

    def properties(self):
        pid = self.selected_pid()
        if pid is None:
            return
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                info = collections.OrderedDict()
                info["Имя"] = p.name()
                info["PID / PPID"] = f"{p.pid} / {p.ppid()}"
                info["Пользователь"] = p.username()
                info["Состояние"] = p.status()
                info["Запущен"] = fmt_ts(p.create_time())
                info["Потоков"] = p.num_threads()
                info["Память (RSS / VMS)"] = (
                    f"{fmt_bytes(p.memory_info().rss)} / {fmt_bytes(p.memory_info().vms)}"
                )
                ct = p.cpu_times()
                info["Время ЦП (user / system)"] = f"{ct.user:.2f} с / {ct.system:.2f} с"
                info["Приоритет (nice)"] = p.nice()
                for key, fn in [
                    ("Исполняемый файл", p.exe),
                    ("Рабочий каталог", p.cwd),
                    ("Открытых файлов", lambda: len(p.open_files())),
                    ("Сетевых соединений", lambda: len(p.connections())),
                ]:
                    try:
                        info[key] = fn()
                    except (psutil.AccessDenied, psutil.ZombieProcess):
                        info[key] = "нет доступа"
                info["Командная строка"] = " ".join(p.cmdline())
        except psutil.NoSuchProcess:
            QMessageBox.information(self, APP_NAME, "Процесс уже завершился")
            return
        except psutil.AccessDenied:
            QMessageBox.warning(self, APP_NAME, "Нет доступа к процессу")
            return
        d = QDialog(self)
        d.setWindowTitle(f"Свойства: {info['Имя']}")
        f = QFormLayout(d)
        for k, v in info.items():
            lab = QLabel(str(v))
            lab.setTextInteractionFlags(Qt.TextSelectableByMouse)
            lab.setWordWrap(True)
            f.addRow(k + ":", lab)
        bb = QDialogButtonBox(QDialogButtonBox.Close)
        bb.rejected.connect(d.reject)
        f.addRow(bb)
        d.resize(560, 0)
        d.exec_()


class Graph(QWidget):
    def __init__(self, title, color, maximum=100.0, unit="%"):
        super().__init__()
        self.title, self.color, self.maximum, self.unit = title, QColor(color), maximum, unit
        self.auto = maximum is None
        self.values = collections.deque([0.0] * 60, maxlen=60)
        self.values2 = None
        self.caption = ""
        self.setMinimumHeight(150)

    def push(self, v, v2=None):
        self.values.append(v)
        if v2 is not None:
            if self.values2 is None:
                self.values2 = collections.deque([0.0] * 60, maxlen=60)
            self.values2.append(v2)
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        p.fillRect(0, 0, w, h, QColor("#ffffff"))
        p.setPen(QColor("#191919"))
        f = QFont(self.font())
        f.setBold(True)
        p.setFont(f)
        p.drawText(8, 18, self.title)
        p.setFont(self.font())
        p.setPen(QColor("#666666"))
        p.drawText(8, 34, self.caption)
        top, bottom = 42, h - 6
        gh = bottom - top
        p.setPen(QPen(QColor("#e6e6e6"), 1))
        for i in range(5):
            y = top + gh * i / 4
            p.drawLine(6, int(y), w - 6, int(y))
        for i in range(0, 61, 10):
            x = 6 + (w - 12) * i / 60
            p.drawLine(int(x), top, int(x), bottom)
        p.drawRect(6, top, w - 12, gh)
        series = [(self.values, self.color)]
        if self.values2 is not None:
            series.append((self.values2, QColor("#f47230")))
        mx = self.maximum
        if self.auto:
            mx = max([1.0] + [max(s) for s, _ in series]) * 1.2
        p.setPen(QColor("#666666"))
        p.drawText(w - 90, top - 4, 84, 14, Qt.AlignRight, f"{mx:.0f} {self.unit}" if self.unit else "")
        for vals, color in series:
            pts = [
                QPointF(6 + (w - 12) * i / 59, bottom - gh * min(v, mx) / mx) for i, v in enumerate(vals)
            ]
            path = QPainterPath()
            path.moveTo(pts[0])
            for pt in pts[1:]:
                path.lineTo(pt)
            fill = QColor(color)
            fill.setAlpha(40)
            poly = QPolygonF(pts + [QPointF(w - 6, bottom), QPointF(6, bottom)])
            p.setBrush(fill)
            p.setPen(Qt.NoPen)
            p.drawPolygon(poly)
            p.setBrush(Qt.NoBrush)
            p.setPen(QPen(color, 2))
            p.drawPath(path)
        p.end()


class PerformanceTab(QWidget):
    def __init__(self):
        super().__init__()
        lay = QGridLayout(self)
        self.cpu = Graph("ЦП", "#257de0")
        self.mem = Graph("Память", "#6a4ce2")
        self.disk = Graph("Диск (чтение / запись)", "#00b894", None, "МБ/с")
        self.net = Graph("Сеть (приём / передача)", "#257de0", None, "КБ/с")
        lay.addWidget(self.cpu, 0, 0)
        lay.addWidget(self.mem, 0, 1)
        lay.addWidget(self.disk, 1, 0)
        lay.addWidget(self.net, 1, 1)
        self.info = QLabel()
        self.info.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(self.info, 2, 0, 1, 2)
        self.last_disk = psutil.disk_io_counters()
        self.last_net = psutil.net_io_counters()
        self.last_t = time.time()
        self.cpu_model = platform.processor() or ""
        try:
            with open("/proc/cpuinfo") as f:
                for line in f:
                    if line.startswith("model name"):
                        self.cpu_model = line.split(":", 1)[1].strip()
                        break
        except OSError:
            pass

    def tick(self, nprocs, nthreads):
        now = time.time()
        dt_s = max(0.1, now - self.last_t)
        self.last_t = now
        cpu = psutil.cpu_percent(None)
        vm = psutil.virtual_memory()
        self.cpu.caption = f"{cpu:.0f}%  •  {psutil.cpu_count()} лог. процессоров"
        self.cpu.push(cpu)
        self.mem.caption = f"{fmt_bytes(vm.used)} из {fmt_bytes(vm.total)} ({vm.percent:.0f}%)"
        self.mem.push(vm.percent)
        d = psutil.disk_io_counters()
        if d and self.last_disk:
            r = (d.read_bytes - self.last_disk.read_bytes) / dt_s / 1048576
            wr = (d.write_bytes - self.last_disk.write_bytes) / dt_s / 1048576
            self.disk.caption = f"чтение {r:.2f} МБ/с  •  запись {wr:.2f} МБ/с"
            self.disk.push(r, wr)
        self.last_disk = d
        n = psutil.net_io_counters()
        rx = (n.bytes_recv - self.last_net.bytes_recv) / dt_s / 1024
        tx = (n.bytes_sent - self.last_net.bytes_sent) / dt_s / 1024
        self.net.caption = f"приём {rx:.1f} КБ/с  •  передача {tx:.1f} КБ/с"
        self.net.push(rx, tx)
        self.last_net = n
        up = dt.timedelta(seconds=int(now - psutil.boot_time()))
        la = os.getloadavg()
        sw = psutil.swap_memory()
        freq = psutil.cpu_freq()
        self.info.setText(
            f"<b>{self.cpu_model}</b><br>Время работы: {up}   •   Средняя загрузка: "
            f"{la[0]:.2f} {la[1]:.2f} {la[2]:.2f}   •   Процессов: {nprocs}   •   Потоков: {nthreads}"
            f"<br>Частота: {(freq.current if freq else 0):.0f} МГц   •   Подкачка: "
            f"{fmt_bytes(sw.used)} из {fmt_bytes(sw.total)}   •   Ядро: {platform.release()}"
        )


class UsersTab(QWidget):
    COLS = (
        "Пользователь",
        "Процессов",
        "ЦП, %",
        "Память",
        "Сеансы",
        "Запущено за сегодня",
        "Время работы приложений сегодня",
    )

    def __init__(self, main):
        super().__init__()
        self.main = main
        lay = QVBoxLayout(self)
        self.table = QTableWidget(0, len(self.COLS))
        self.table.setHorizontalHeaderLabels(self.COLS)
        setup_table(self.table)
        self.table.setSortingEnabled(True)
        lay.addWidget(self.table)
        hint = QLabel("Двойной щелчок — события пользователя в журнале.")
        hint.setStyleSheet("color:#666")
        lay.addWidget(hint)
        self.table.cellDoubleClicked.connect(self.open_journal)

    def update_rows(self, procs):
        agg = {}
        for p in procs:
            a = agg.setdefault(p["user"], [0, 0.0, 0])
            a[0] += 1
            a[1] += p["cpu"]
            a[2] += p["rss"]
        sessions = collections.Counter(u.name for u in psutil.users())
        today = dt.date.today().isoformat()
        starts = dict(
            self.main.log.stats_by(
                "user",
                {
                    "types": ["process_start"],
                    "ts_from": dt.datetime.combine(dt.date.today(), dt.time()).timestamp(),
                },
            )
        )
        usage = {u["user"]: u for u in self.main.log.usage_by_user(today, today)}
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(agg))
        for row, (user, (n, cpu, rss)) in enumerate(sorted(agg.items(), key=lambda x: -x[1][0])):
            wall = (usage.get(user) or {}).get("wall") or 0
            vals = [user, n, round(cpu, 1), rss, sessions.get(user, 0), starts.get(user, 0), wall]
            for col, v in enumerate(vals):
                if col == 3:
                    it = ro_item(fmt_bytes(v), True)
                elif col == 6:
                    it = ro_item(str(dt.timedelta(seconds=int(v))), True)
                elif col == 0:
                    it = ro_item(v)
                else:
                    it = ro_item("", True)
                    it.setData(Qt.DisplayRole, v)
                self.table.setItem(row, col, it)
        self.table.setSortingEnabled(True)

    def open_journal(self, row, _col):
        user = self.table.item(row, 0).text()
        j = self.main.journal_tab
        j.reset_filters()
        j.user.setCurrentText(user)
        self.main.tabs.setCurrentWidget(j)
        j.refresh()


class JournalTab(QWidget):
    COLS = ("Время", "Важность", "Тип", "Пользователь", "PID", "Процесс", "Описание")
    GROUPS = (
        ("Все типы", None),
        ("Процессы", ["process_*"]),
        ("Файлы", ["file_*"]),
        ("Сеть", ["net_*"]),
        ("Аутентификация", ["auth", "auth_fail"]),
        ("ptrace", ["syscall", "trace"]),
        ("Ресурсы", ["resource"]),
        ("Служебные", ["system"]),
    )

    def __init__(self, main):
        super().__init__()
        self.main = main
        self.pid_filter = None
        self.archive_path = None
        self.rows = []
        lay = QVBoxLayout(self)

        box = QGroupBox("Фильтры")
        g = QGridLayout(box)
        self.type = QComboBox()
        for title, types in self.GROUPS:
            self.type.addItem(title, types)
        self.type.insertSeparator(len(self.GROUPS))
        for t, title in EVENT_TYPES.items():
            self.type.addItem(f"  {title}", [t])
        self.user = QComboBox()
        self.user.setEditable(True)
        self.process = QLineEdit()
        self.process.setPlaceholderText("имя процесса")
        self.text = QLineEdit()
        self.text.setPlaceholderText("текст в описании / подробностях")
        self.sev = QComboBox()
        self.sev.addItem("Любая", None)
        for s in SEVERITIES:
            self.sev.addItem(f"не ниже: {SEVERITY_RU[s]}", s)
        self.use_from = QCheckBox("с")
        self.dt_from = QDateTimeEdit(QDateTime.currentDateTime().addDays(-1))
        self.use_to = QCheckBox("по")
        self.dt_to = QDateTimeEdit(QDateTime.currentDateTime())
        for w in (self.dt_from, self.dt_to):
            w.setCalendarPopup(True)
            w.setDisplayFormat("dd.MM.yyyy HH:mm")
        g.addWidget(QLabel("Тип:"), 0, 0)
        g.addWidget(self.type, 0, 1)
        g.addWidget(QLabel("Пользователь:"), 0, 2)
        g.addWidget(self.user, 0, 3)
        g.addWidget(QLabel("Процесс:"), 0, 4)
        g.addWidget(self.process, 0, 5)
        g.addWidget(QLabel("Важность:"), 0, 6)
        g.addWidget(self.sev, 0, 7)
        g.addWidget(QLabel("Текст:"), 1, 0)
        g.addWidget(self.text, 1, 1, 1, 3)
        g.addWidget(self.use_from, 1, 4)
        g.addWidget(self.dt_from, 1, 5)
        g.addWidget(self.use_to, 1, 6)
        g.addWidget(self.dt_to, 1, 7)
        btns = QHBoxLayout()
        for text, slot in [
            ("Найти", self.refresh),
            ("Сбросить", self.reset_and_refresh),
            ("Экспорт CSV…", self.export),
            ("Поиск в архиве…", self.open_archive),
        ]:
            b = QPushButton(text)
            b.clicked.connect(slot)
            btns.addWidget(b)
        self.live = QCheckBox("Автообновление")
        self.live.setChecked(True)
        btns.addWidget(self.live)
        btns.addStretch(1)
        self.count = QLabel()
        btns.addWidget(self.count)
        g.addLayout(btns, 2, 0, 1, 8)
        lay.addWidget(box)

        split = QSplitter(Qt.Vertical)
        self.table = QTableWidget(0, len(self.COLS))
        self.table.setHorizontalHeaderLabels(self.COLS)
        setup_table(self.table)
        for i, w in enumerate([140, 110, 150, 100, 60, 120]):
            self.table.setColumnWidth(i, w)
        self.table.itemSelectionChanged.connect(self.show_details)
        split.addWidget(self.table)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setFont(QFont("Monospace", 9))
        split.addWidget(self.details)
        split.setSizes([500, 140])
        lay.addWidget(split, 1)
        self.text.returnPressed.connect(self.refresh)
        self.process.returnPressed.connect(self.refresh)
        self._dirty = False
        self.reload_users()

    def reload_users(self):
        cur = self.user.currentText()
        self.user.clear()
        self.user.addItem("")
        self.user.addItems([u for u in self.main.log.distinct("user") if u])
        self.user.setCurrentText(cur)

    def filters(self):
        f = {
            "types": self.type.currentData(),
            "user": self.user.currentText().strip() or None,
            "process": self.process.text().strip() or None,
            "text": self.text.text().strip() or None,
            "min_severity": self.sev.currentData(),
            "pid": self.pid_filter,
        }
        if self.use_from.isChecked():
            f["ts_from"] = self.dt_from.dateTime().toSecsSinceEpoch()
        if self.use_to.isChecked():
            f["ts_to"] = self.dt_to.dateTime().toSecsSinceEpoch()
        return f

    def reset_filters(self):
        self.type.setCurrentIndex(0)
        self.user.setCurrentText("")
        self.process.clear()
        self.text.clear()
        self.sev.setCurrentIndex(0)
        self.use_from.setChecked(False)
        self.use_to.setChecked(False)
        self.pid_filter = None
        self.archive_path = None

    def reset_and_refresh(self):
        self.reset_filters()
        self.refresh()

    def refresh(self):
        f = self.filters()
        if self.archive_path:
            self.rows = EventLog.read_archive(self.archive_path, f, limit=5000)
            total = len(self.rows)
            src = f"архив {os.path.basename(self.archive_path)}"
        else:
            self.rows = self.main.log.query(f, limit=2000)
            total = self.main.log.count(f)
            src = "журнал"
        self.fill()
        extra = f", PID={self.pid_filter}" if self.pid_filter else ""
        self.count.setText(f"Источник: {src}{extra}. Показано {len(self.rows)} из {total}")
        self._dirty = False

    def fill(self):
        self.table.setRowCount(len(self.rows))
        for row, r in enumerate(self.rows):
            sev = r["severity"]
            vals = [
                fmt_ts(r["ts"]),
                SEVERITY_RU.get(LEVEL_SEV.get(sev), sev),
                EVENT_TYPES.get(r["type"], r["type"]),
                r["user"],
                r["pid"],
                r["process"],
                r["summary"],
            ]
            for col, v in enumerate(vals):
                it = ro_item(v, col == 4)
                if SEV_COLORS.get(sev):
                    it.setBackground(SEV_COLORS[sev])
                self.table.setItem(row, col, it)

    def show_details(self):
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        r = self.rows[rows[0].row()]
        det = r.get("details")
        with contextlib.suppress(TypeError, ValueError):
            det = json.dumps(json.loads(det), ensure_ascii=False, indent=2) if det else ""
        self.details.setPlainText(
            f"#{r['id']}  {fmt_ts(r['ts'])}  [{r['type']}]  важность: "
            f"{LEVEL_SEV.get(r['severity'])}\nПользователь: {r['user']}   PID: {r['pid']}   "
            f"Процесс: {r['process']}\n{r['summary']}\n\n{det}\n\nHMAC: {r.get('chain')}"
        )

    def on_new_events(self, _batch):
        self._dirty = True

    def tick(self):
        if (
            self._dirty
            and self.live.isChecked()
            and not self.archive_path
            and self.isVisible()
            and not self.table.selectionModel().selectedRows()
        ):
            self.refresh()

    def export(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Экспорт событий", f"sysaudit-events-{dt.date.today()}.csv", "CSV (*.csv)"
        )
        if not path:
            return
        rows = self.rows if self.archive_path else self.main.log.query(self.filters(), limit=1_000_000)
        reports.export_csv(rows, path)
        self.main.status(f"Экспортировано событий: {len(rows)} → {path}")

    def open_archive(self):
        arch = self.main.log.list_archives()
        if not arch:
            QMessageBox.information(self, APP_NAME, "Архивов пока нет — они создаются при ротации.")
            return
        items = ["(текущий журнал)"] + [f"{n}  ({fmt_bytes(s)}, {fmt_ts(m)})" for n, s, m in arch]
        item, ok = QInputDialog.getItem(self, "Поиск в архиве", "Архив:", items, 0, False)
        if not ok:
            return
        idx = items.index(item)
        self.archive_path = (
            None if idx == 0 else os.path.join(self.main.log.archive_dir, arch[idx - 1][0])
        )
        self.refresh()


class TraceTab(QWidget):
    COLS = ("Время", "TID", "Вызов", "Аргументы", "Результат")
    MAX_ROWS = 5000

    def __init__(self, main):
        super().__init__()
        self.main = main
        self.tracer = None
        self.q = queue.Queue()
        lay = QVBoxLayout(self)
        box = QGroupBox("Трассировка системных вызовов (ptrace)")
        g = QGridLayout(box)
        self.cmd = QLineEdit()
        self.cmd.setPlaceholderText("команда, например: ls -la /etc")
        self.pid = QSpinBox()
        self.pid.setRange(0, 4194304)
        self.decode = QCheckBox("Читать пути из памяти процесса")
        self.decode.setChecked(True)
        self.b_run = QPushButton("Запустить под трассировкой")
        self.b_attach = QPushButton("Подключиться к PID")
        self.b_stop = QPushButton("Остановить")
        self.b_stop.setEnabled(False)
        g.addWidget(QLabel("Команда:"), 0, 0)
        g.addWidget(self.cmd, 0, 1)
        g.addWidget(self.b_run, 0, 2)
        g.addWidget(QLabel("PID:"), 1, 0)
        g.addWidget(self.pid, 1, 1)
        g.addWidget(self.b_attach, 1, 2)
        g.addWidget(self.decode, 2, 1)
        self.b_stop.setToolTip(
            "При подключении по PID процесс продолжит работу. "
            "Команда, запущенная трассировщиком, будет завершена."
        )
        g.addWidget(self.b_stop, 2, 2)
        self.state = QLabel(self.permission_hint())
        self.state.setWordWrap(True)
        self.state.setStyleSheet("color:#666")
        g.addWidget(self.state, 3, 0, 1, 3)
        lay.addWidget(box)

        filt = QHBoxLayout()
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Фильтр по имени вызова (например open, exec, connect)")
        self.only_err = QCheckBox("Только ошибки")
        filt.addWidget(self.filter, 1)
        filt.addWidget(self.only_err)
        lay.addLayout(filt)

        split = QSplitter(Qt.Horizontal)
        self.table = QTableWidget(0, len(self.COLS))
        self.table.setHorizontalHeaderLabels(self.COLS)
        setup_table(self.table)
        for i, w in enumerate([90, 70, 120, 420]):
            self.table.setColumnWidth(i, w)
        split.addWidget(self.table)
        self.stats = QTableWidget(0, 3)
        self.stats.setHorizontalHeaderLabels(["Вызов", "Количество", "Ошибок"])
        setup_table(self.stats)
        split.addWidget(self.stats)
        split.setSizes([800, 260])
        lay.addWidget(split, 1)

        self.b_run.clicked.connect(self.run_cmd)
        self.b_attach.clicked.connect(self.attach)
        self.b_stop.clicked.connect(self.stop)
        self.main.bridge.trace_done.connect(self.finished)

    @staticmethod
    def permission_hint():
        scope = "неизвестно"
        try:
            with open("/proc/sys/kernel/yama/ptrace_scope") as f:
                scope = f.read().strip()
        except OSError:
            pass
        capable = "CAP_SYS_PTRACE" in current_caps()
        status = f"ptrace_scope = {scope}. У SysAudit {'есть' if capable else 'нет'} CAP_SYS_PTRACE. "
        if scope == "3":
            return status + "Ядро запрещает оба режима трассировки."
        if scope == "2" and not capable:
            return status + "Для обоих режимов требуется CAP_SYS_PTRACE."
        if scope == "1" and not capable:
            return status + (
                "По умолчанию можно подключаться только к потомкам SysAudit. "
                "Отдельно запущенный процесс может явно разрешить подключение. "
                "Для подключения к другим PID доступен запрос прав через Polkit "
                "при системной установке SysAudit."
            )
        return status + "Проверьте права на процесс и не подключён ли уже другой отладчик."

    def _start(self, admin=False, **kw):
        if self.tracer and self.tracer.is_alive():
            return
        self.table.setRowCount(0)
        self.stats.setRowCount(0)
        self.q = queue.Queue()
        tracer_class = AdminTracer if admin else SyscallTracer
        self.tracer = tracer_class(
            on_record=self.q.put,
            emit=self.main.emit,
            on_finish=self.main.bridge.trace_done.emit,
            decode_paths=self.decode.isChecked(),
            **kw,
        )
        self.tracer.start()
        self.b_stop.setEnabled(True)
        self.b_run.setEnabled(False)
        self.b_attach.setEnabled(False)
        self.state.setText("Идёт трассировка…")

    def run_cmd(self):
        import shlex

        try:
            argv = shlex.split(self.cmd.text())
        except ValueError as e:
            QMessageBox.warning(self, APP_NAME, f"Ошибка в команде: {e}")
            return
        if argv:
            self._start(command=argv)

    def attach(self):
        pid = self.pid.value()
        if pid <= 1 or pid == os.getpid():
            QMessageBox.warning(self, APP_NAME, "Укажите PID другого процесса")
            return
        try:
            self.attach_started = start_time(pid)
        except OSError:
            self.attach_started = None
        self._start(pid=pid)

    def stop(self):
        if self.tracer:
            self.tracer.stop()

    def finished(self, summary):
        self.tick()
        self.b_stop.setEnabled(False)
        self.b_run.setEnabled(True)
        self.b_attach.setEnabled(True)
        if summary.get("error"):
            message = f"Ошибка: {summary['error']}"
            if summary.get("attach_denied"):
                pid = summary["pid"]
                message = f"Ядро отклонило подключение к PID {pid} (PTRACE_ATTACH).\n{summary['error']}"
                if isinstance(self.tracer, AdminTracer):
                    message += (
                        "\nОтказ даже с правами администратора. Проверьте TracerPid и ограничения ядра."
                    )
                elif self.tracer.command is None and "CAP_SYS_PTRACE" not in current_caps():
                    if not self.attach_started:
                        message += "\nНе удалось проверить время запуска процесса. Обновите список PID."
                    elif not os.path.isfile(HELPER):
                        message += (
                            "\nДля запроса прав установите SysAudit командой sudo ./install.sh --system."
                        )
                    elif not os.access(PKEXEC, os.X_OK):
                        message += "\nДля запроса прав установите pkexec."
                    elif (
                        QMessageBox.question(
                            self,
                            APP_NAME,
                            f"Нет доступа к PID {pid}. Повторить подключение "
                            "с правами администратора через Polkit? Права получит только трассировщик.",
                            QMessageBox.Yes | QMessageBox.No,
                            QMessageBox.No,
                        )
                        == QMessageBox.Yes
                    ):
                        self._start(admin=True, pid=pid, started=self.attach_started)
                        return
                else:
                    message += "\n" + self.permission_hint()
            self.state.setText(message)
        else:
            self.state.setText(
                f"Готово: PID {summary['pid']}, вызовов {summary['total']}, {summary['duration']} с"
            )

    def tick(self):
        if not self.tracer:
            return
        recs = []
        try:
            while len(recs) < 3000:
                recs.append(self.q.get_nowait())
        except queue.Empty:
            pass
        needle = self.filter.text().strip().lower()
        recs = [
            r
            for r in recs
            if (not needle or needle in r["name"])
            and (not self.only_err.isChecked() or -4096 < r["ret"] < 0)
        ]
        if recs:
            start = self.table.rowCount()
            self.table.setRowCount(min(self.MAX_ROWS, start + len(recs)))
            if start + len(recs) > self.MAX_ROWS:
                shift = start + len(recs) - self.MAX_ROWS
                for _ in range(min(shift, start)):
                    self.table.removeRow(0)
                start = self.table.rowCount() - len(recs[-self.MAX_ROWS :])
                recs = recs[-self.MAX_ROWS :]
                self.table.setRowCount(start + len(recs))
            for i, r in enumerate(recs):
                ret = r["ret"]
                rtxt = str(ret)
                if -4096 < ret < 0:
                    import errno

                    rtxt = f"-1 {errno.errorcode.get(-ret, '')}"
                for col, v in enumerate([fmt_ts(r["ts"], False), r["tid"], r["name"], r["args"], rtxt]):
                    it = ro_item(v, col in (1, 4))
                    if -4096 < ret < 0:
                        it.setForeground(QBrush(QColor("#c0392b")))
                    self.table.setItem(start + i, col, it)
            self.table.scrollToBottom()
        t = self.tracer
        self.stats.setRowCount(len(t.counts))
        for row, (name, n) in enumerate(t.counts.most_common()):
            self.stats.setItem(row, 0, ro_item(name))
            self.stats.setItem(row, 1, ro_item(n, True))
            self.stats.setItem(row, 2, ro_item(t.errors.get(name, 0), True))


class RuleDialog(QDialog):
    def __init__(self, rule=None, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Правило оповещения")
        rule = rule or {
            "name": "",
            "event_type": "*",
            "contains": "",
            "user": "",
            "min_severity": "info",
            "actions": ["internal"],
            "enabled": True,
        }
        f = QFormLayout(self)
        self.name = QLineEdit(rule["name"])
        self.etype = QComboBox()
        self.etype.setEditable(True)
        self.etype.addItems(["*", "process_*", "file_*", "net_*", "auth*"] + list(EVENT_TYPES))
        self.etype.setCurrentText(rule.get("event_type", "*"))
        self.contains = QLineEdit(rule.get("contains", ""))
        self.user = QLineEdit(rule.get("user", ""))
        self.sev = QComboBox()
        for s in SEVERITIES:
            self.sev.addItem(SEVERITY_RU[s], s)
        self.sev.setCurrentIndex(SEVERITIES.index(rule.get("min_severity", "info")))
        self.enabled = QCheckBox("Включено")
        self.enabled.setChecked(rule.get("enabled", True))
        f.addRow("Название:", self.name)
        f.addRow("Тип события (шаблон):", self.etype)
        f.addRow("Содержит текст:", self.contains)
        f.addRow("Пользователь:", self.user)
        f.addRow("Важность не ниже:", self.sev)
        self.ch = {}
        for key, title in CHANNELS.items():
            cb = QCheckBox(title)
            cb.setChecked(key in rule.get("actions", []))
            self.ch[key] = cb
            f.addRow("" if key != "internal" else "Каналы:", cb)
        f.addRow(self.enabled)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        f.addRow(bb)

    def rule(self):
        return {
            "name": self.name.text().strip() or "Без названия",
            "event_type": self.etype.currentText().strip() or "*",
            "contains": self.contains.text().strip(),
            "user": self.user.text().strip(),
            "min_severity": self.sev.currentData(),
            "actions": [k for k, cb in self.ch.items() if cb.isChecked()] or ["internal"],
            "enabled": self.enabled.isChecked(),
        }


class AlertsTab(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        cfg = main.cfg
        lay = QVBoxLayout(self)

        rules_box = QGroupBox("Правила оповещений")
        rl = QVBoxLayout(rules_box)
        self.rules = QTableWidget(0, 6)
        self.rules.setHorizontalHeaderLabels(
            ["Вкл.", "Название", "Тип события", "Условие", "Важность ≥", "Каналы"]
        )
        setup_table(self.rules)
        self.rules.cellDoubleClicked.connect(lambda r, c: self.edit_rule())
        rl.addWidget(self.rules)
        rb = QHBoxLayout()
        for text, slot in [
            ("Добавить…", self.add_rule),
            ("Изменить…", self.edit_rule),
            ("Удалить", self.del_rule),
        ]:
            b = QPushButton(text)
            b.clicked.connect(slot)
            rb.addWidget(b)
        rb.addWidget(QLabel("Пауза между повторами правила, с:"))
        self.cooldown = QSpinBox()
        self.cooldown.setRange(0, 86400)
        self.cooldown.setValue(int(cfg.get("alert_cooldown", 60)))
        self.cooldown.valueChanged.connect(self.save_cooldown)
        rb.addWidget(self.cooldown)
        rb.addStretch(1)
        rl.addLayout(rb)

        smtp_box = QGroupBox("Электронная почта (SMTP)")
        sf = QGridLayout(smtp_box)
        s = cfg["smtp"]
        self.sender = QLineEdit(s.get("sender", ""))
        self.sender.setPlaceholderText("you@gmail.com")
        self.host = QLineEdit(s.get("host", ""))
        self.host.setPlaceholderText("определяется по адресу")
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(int(s.get("port", 465)))
        self.security = QComboBox()
        self.security.addItems(["ssl", "starttls", "none"])
        self.security.setCurrentText(s.get("security", "ssl"))
        self.login = QLineEdit(s.get("user", ""))
        self.login.setPlaceholderText("обычно совпадает с адресом")
        self.password = QLineEdit(main.collector.smtp_password if main.collector else "")
        self.password.setEchoMode(QLineEdit.Password)
        self.save_pw = QCheckBox("Хранить пароль на диске (файл 0600)")
        self.save_pw.setChecked(s.get("save_password", False))
        self.recipients = QLineEdit(", ".join(s.get("recipients", [])))
        self.recipients.setPlaceholderText("admin@example.com, second@example.com")
        sf.addWidget(QLabel("Отправитель:"), 0, 0)
        sf.addWidget(self.sender, 0, 1)
        sf.addWidget(QLabel("Получатели:"), 0, 2)
        sf.addWidget(self.recipients, 0, 3)
        sf.addWidget(QLabel("Сервер:"), 1, 0)
        sf.addWidget(self.host, 1, 1)
        hp = QHBoxLayout()
        hp.addWidget(self.port)
        hp.addWidget(self.security)
        sf.addWidget(QLabel("Порт / защита:"), 1, 2)
        sf.addLayout(hp, 1, 3)
        sf.addWidget(QLabel("Логин:"), 2, 0)
        sf.addWidget(self.login, 2, 1)
        sf.addWidget(QLabel("Пароль:"), 2, 2)
        sf.addWidget(self.password, 2, 3)
        sb = QHBoxLayout()
        sb.addWidget(self.save_pw)
        sb.addStretch(1)
        for text, slot in [
            ("Определить сервер по адресу", self.guess),
            ("Сохранить", self.save_smtp),
            ("Отправить тестовое письмо", self.test_mail),
        ]:
            b = QPushButton(text)
            b.clicked.connect(slot)
            sb.addWidget(b)
        sf.addLayout(sb, 3, 0, 1, 4)
        hint = QLabel("Для Gmail, Яндекса и Mail.ru нужен «пароль приложения», а не обычный пароль.")
        hint.setStyleSheet("color:#666")
        sf.addWidget(hint, 4, 0, 1, 4)

        hist_box = QGroupBox("Сработавшие оповещения (внутренние сообщения)")
        hl = QVBoxLayout(hist_box)
        self.history = QTableWidget(0, 4)
        self.history.setHorizontalHeaderLabels(["Время", "Правило", "Сообщение", "Доставка"])
        setup_table(self.history)
        self.history.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.history.horizontalHeader().setStretchLastSection(False)
        self.history.setColumnWidth(0, 140)
        self.history.setColumnWidth(1, 180)
        self.history.setColumnWidth(3, 200)
        hl.addWidget(self.history)

        split = QSplitter(Qt.Vertical)
        for w in (rules_box, smtp_box, hist_box):
            split.addWidget(w)
        split.setSizes([200, 170, 300])
        lay.addWidget(split)
        self.fill_rules()
        self.refresh_history()

    def fill_rules(self):
        rules = self.main.cfg["alert_rules"]
        self.rules.setRowCount(len(rules))
        for row, r in enumerate(rules):
            cond = (
                " и ".join(
                    x
                    for x in [
                        f"содержит «{r['contains']}»" if r.get("contains") else "",
                        f"user={r['user']}" if r.get("user") else "",
                    ]
                    if x
                )
                or "—"
            )
            vals = [
                "✔" if r.get("enabled", True) else "",
                r["name"],
                r.get("event_type", "*"),
                cond,
                SEVERITY_RU[r.get("min_severity", "info")],
                ", ".join(CHANNELS.get(a, a) for a in r.get("actions", [])),
            ]
            for col, v in enumerate(vals):
                self.rules.setItem(row, col, ro_item(v))

    def _save_rules(self):
        self.main.cfg.save()
        self.fill_rules()

    def add_rule(self):
        d = RuleDialog(parent=self)
        if d.exec_():
            self.main.cfg["alert_rules"].append(d.rule())
            self._save_rules()

    def edit_rule(self):
        row = self.rules.currentRow()
        if row < 0:
            return
        d = RuleDialog(self.main.cfg["alert_rules"][row], self)
        if d.exec_():
            self.main.cfg["alert_rules"][row] = d.rule()
            self._save_rules()

    def del_rule(self):
        row = self.rules.currentRow()
        if row >= 0:
            del self.main.cfg["alert_rules"][row]
            self._save_rules()

    def save_cooldown(self, v):
        self.main.cfg["alert_cooldown"] = v
        self.main.cfg.save()

    def guess(self):
        if "@" not in self.sender.text():
            QMessageBox.information(self, APP_NAME, "Сначала укажите адрес отправителя")
            return
        host, port, sec = mailer.guess_server(self.sender.text().strip())
        self.host.setText(host)
        self.port.setValue(port)
        self.security.setCurrentText(sec)

    def smtp_cfg(self):
        return {
            "host": self.host.text().strip(),
            "port": self.port.value(),
            "security": self.security.currentText(),
            "user": self.login.text().strip(),
            "sender": self.sender.text().strip(),
            "recipients": [
                x.strip() for x in self.recipients.text().replace(";", ",").split(",") if x.strip()
            ],
            "save_password": self.save_pw.isChecked(),
        }

    def save_smtp(self):
        self.main.cfg["smtp"] = self.smtp_cfg()
        self.main.cfg.save()
        pw = self.password.text()
        if self.main.collector:
            self.main.collector.smtp_password = pw
        if self.save_pw.isChecked():
            save_smtp_password(self.main.cfg.secrets_path, pw)
        elif os.path.exists(self.main.cfg.secrets_path):
            os.remove(self.main.cfg.secrets_path)
        self.main.status("Настройки почты сохранены")

    def test_mail(self):
        self.save_smtp()
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            mailer.send_simple(
                self.main.cfg["smtp"],
                self.password.text(),
                f"[{APP_NAME}] Тестовое письмо",
                f"Проверка оповещений {APP_NAME} с хоста {os.uname().nodename}.",
            )
            QMessageBox.information(self, APP_NAME, "Письмо отправлено")
        except Exception as e:
            QMessageBox.warning(self, APP_NAME, f"Не удалось отправить письмо:\n{e}")
        finally:
            QApplication.restoreOverrideCursor()

    def refresh_history(self):
        rows = self.main.log.recent_alerts(300)
        self.history.setRowCount(len(rows))
        for i, a in enumerate(rows):
            for col, v in enumerate([fmt_ts(a["ts"]), a["rule"], a["message"], a["status"]]):
                it = ro_item(v)
                if (a["severity"] or 0) >= 2:
                    it.setBackground(SEV_COLORS[2])
                self.history.setItem(i, col, it)


class SendChartsDialog(QDialog):
    def __init__(self, cfg, password, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Отправить диаграммы по почте")
        s = cfg["smtp"]
        f = QFormLayout(self)
        self.sender = QLineEdit(s.get("sender", ""))
        self.password = QLineEdit(password)
        self.password.setEchoMode(QLineEdit.Password)
        self.to = QLineEdit(", ".join(s.get("recipients", [])))
        self.subject = QLineEdit(f"Отчёт {APP_NAME}: {os.uname().nodename}, {dt.date.today():%d.%m.%Y}")
        f.addRow("С адреса:", self.sender)
        f.addRow("Пароль:", self.password)
        f.addRow("На адрес(а):", self.to)
        f.addRow("Тема:", self.subject)
        self.logs = QCheckBox("Приложить 100 последних событий всех пользователей (JSONL)")
        f.addRow(self.logs)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.button(QDialogButtonBox.Ok).setText("Отправить")
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        f.addRow(bb)
        self.resize(460, 0)


class ReportsTab(QWidget):
    PERIODS = (("Сегодня", 1), ("7 дней", 7), ("30 дней", 30), ("Всё время", 0))

    def __init__(self, main):
        super().__init__()
        self.main = main
        self.data = None
        lay = QVBoxLayout(self)
        top = QHBoxLayout()
        self.period = QComboBox()
        for t, d in self.PERIODS:
            self.period.addItem(t, d)
        self.period.setCurrentIndex(1)
        self.human = QCheckBox("Только пользователи (UID ≥ 1000)")
        top.addWidget(QLabel("Период:"))
        top.addWidget(self.period)
        top.addWidget(self.human)
        top.addStretch(1)
        for text, slot in [
            ("Обновить", self.refresh),
            ("HTML-отчёт…", self.save_html),
            ("Сохранить диаграммы (PNG)…", self.save_png),
            ("Отправить диаграммы по почте…", self.send_mail),
        ]:
            b = QPushButton(text)
            b.clicked.connect(slot)
            top.addWidget(b)
        lay.addLayout(top)

        self.tiles = QLabel()
        self.tiles.setTextFormat(Qt.RichText)
        lay.addWidget(self.tiles)

        split = QSplitter(Qt.Horizontal)
        self.list = QListWidget()
        for key, title, _ in reports.CHARTS:
            it = QListWidgetItem(title)
            it.setData(Qt.UserRole, key)
            it.setFlags(it.flags() | Qt.ItemIsUserCheckable)
            it.setCheckState(Qt.Checked if key in ("app_time", "user_tasks") else Qt.Unchecked)
            self.list.addItem(it)
        self.list.setMaximumWidth(260)
        hint = QWidget()
        hl = QVBoxLayout(hint)
        hl.setContentsMargins(0, 0, 0, 0)
        hl.addWidget(self.list)
        note = QLabel("Отмеченные диаграммы сохраняются и отправляются по почте.")
        note.setWordWrap(True)
        note.setStyleSheet("color:#666")
        hl.addWidget(note)
        split.addWidget(hint)
        self.canvas_box = QWidget()
        self.canvas_lay = QVBoxLayout(self.canvas_box)
        self.canvas = None
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(self.canvas_box)
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        self.pager = QWidget()
        nav = QHBoxLayout(self.pager)
        nav.setContentsMargins(0, 0, 0, 0)
        self.prev_page = QPushButton("← Назад")
        self.next_page = QPushButton("Вперёд →")
        self.page_info = QLabel()
        nav.addStretch()
        nav.addWidget(self.prev_page)
        nav.addWidget(self.page_info)
        nav.addWidget(self.next_page)
        nav.addStretch()
        self.page = 0
        self.prev_page.clicked.connect(lambda: self.show_chart(0, self.page - 1))
        self.next_page.clicked.connect(lambda: self.show_chart(0, self.page + 1))
        self.pager.hide()
        layout.addWidget(self.pager)
        layout.addWidget(scroll, 1)
        split.addWidget(panel)
        split.setSizes([240, 900])
        lay.addWidget(split, 1)
        self.list.currentRowChanged.connect(self.show_chart)
        self.period.currentIndexChanged.connect(lambda *_: self.refresh())
        self.human.toggled.connect(lambda *_: self.refresh())

    def refresh(self):
        self.data = reports.collect(self.main.log, self.period.currentData(), self.human.isChecked())
        d = self.data
        tiles = [("Всего событий", d["total"])] + [
            (SEVERITY_RU.get(s, s), n) for s, n in d["by_severity"]
        ]
        top_app = d["apps_wall"][0]["app"] if d["apps_wall"] else "—"
        tiles.append(("Дольше всех работает", top_app))
        self.tiles.setText(
            "&nbsp;&nbsp;".join(
                f"<span style='color:#666'>{t}:</span> <b style='font-size:15px'>{v}</b>"
                for t, v in tiles
            )
        )
        self.show_chart(max(0, self.list.currentRow()))

    def show_chart(self, row, page=0):
        if self.data is None or row < 0:
            return
        key, _, draw_chart = reports.CHARTS[row]
        data = self.data
        per_page = 10
        apps = data["apps_wall"]
        pages = max(1, (len(apps) + per_page - 1) // per_page)
        self.pager.setVisible(key == "app_time" and pages > 1)
        if key == "app_time":
            self.page = max(0, min(page, pages - 1))
            start = self.page * per_page
            end = min(start + per_page, len(apps))
            data = dict(data, apps_wall=apps[start:end])
            self.page_info.setText(f"{start + 1}–{end} из {len(apps)}")
            self.prev_page.setEnabled(self.page > 0)
            self.next_page.setEnabled(self.page + 1 < pages)
        fig = draw_chart(data, size=(8, 4.8))
        if self.canvas:
            self.canvas_lay.removeWidget(self.canvas)
            self.canvas.setParent(None)
            self.canvas.deleteLater()
        self.canvas = FigureCanvas(fig)
        if key == "app_time":
            self.canvas.setMinimumSize(780, 480)
        self.canvas_lay.addWidget(self.canvas)

    def checked_keys(self):
        return [
            self.list.item(i).data(Qt.UserRole)
            for i in range(self.list.count())
            if self.list.item(i).checkState() == Qt.Checked
        ]

    def save_html(self):
        if self.data is None:
            self.refresh()
        path, _ = QFileDialog.getSaveFileName(
            self, "HTML-отчёт", f"sysaudit-report-{dt.date.today()}.html", "HTML (*.html)"
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(reports.html_report(self.data, self.main.log))
            self.main.status(f"Отчёт сохранён: {path}")

    def save_png(self):
        if self.data is None:
            self.refresh()
        folder = QFileDialog.getExistingDirectory(self, "Папка для диаграмм")
        if folder:
            files = reports.save_charts(self.data, folder, self.checked_keys() or None)
            self.main.status(f"Сохранено диаграмм: {len(files)} в {folder}")

    def send_mail(self):
        if self.data is None:
            self.refresh()
        keys = self.checked_keys()
        if not keys:
            QMessageBox.information(self, APP_NAME, "Отметьте хотя бы одну диаграмму")
            return
        pw = self.main.collector.smtp_password if self.main.collector else ""
        d = SendChartsDialog(self.main.cfg, pw, self)
        if not d.exec_():
            return
        to = [x.strip() for x in d.to.text().replace(";", ",").split(",") if x.strip()]
        if not to or "@" not in d.sender.text():
            QMessageBox.warning(self, APP_NAME, "Укажите адрес отправителя и получателей")
            return
        folder = os.path.join(self.main.cfg.data_dir, "charts")
        smtp = self.main.cfg["smtp"]
        same = smtp.get("sender") == d.sender.text().strip() and smtp.get("host")
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            self.refresh()
            files = reports.save_charts(self.data, folder, keys)
            refused = charts_mail.send_charts(
                d.sender.text().strip(),
                d.password.text(),
                to,
                files,
                d.subject.text(),
                charts_mail.load_manifest(folder),
                host=smtp["host"] if same else None,
                port=smtp.get("port") if same else None,
                security=smtp.get("security") if same else None,
                login=(smtp.get("user") or None) if same else None,
                eventlog=self.main.log if d.logs.isChecked() else None,
            )
            if refused:
                QMessageBox.warning(self, APP_NAME, "SMTP отклонил адреса: " + ", ".join(refused))
                return
            self.main.log_action(f"Диаграммы ({len(files)}) отправлены на {', '.join(to)}", "notice")
            QMessageBox.information(self, APP_NAME, f"Отправлено на: {', '.join(to)}")
        except Exception as e:
            QMessageBox.warning(self, APP_NAME, f"Ошибка отправки:\n{e}")
        finally:
            QApplication.restoreOverrideCursor()


class SettingsTab(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        c = main.cfg
        lay = QHBoxLayout(self)
        left = QVBoxLayout()

        mon = QGroupBox("Источники событий")
        mf = QFormLayout(mon)
        self.checks = {}
        for key, title in [
            ("process_monitor", "Процессы (запуск/завершение, учёт времени)"),
            ("proc_connector", "Каждый exec() через netlink (нужен root)"),
            ("file_monitor", "Изменения файлов (inotify)"),
            ("net_monitor", "Сетевые соединения"),
            ("net_ignore_loopback", "  не учитывать соединения с localhost"),
            ("journal_monitor", "Системный журнал (вход, sudo, ssh)"),
            ("write_syslog", "Дублировать важные события в syslog"),
        ]:
            cb = QCheckBox(title)
            cb.setChecked(bool(c.get(key, True)))
            self.checks[key] = cb
            mf.addRow(cb)
        self.poll = QDoubleSpinBox()
        self.poll.setRange(0.5, 60)
        self.poll.setValue(float(c.get("poll_interval", 2)))
        self.poll.setSuffix(" с")
        mf.addRow("Интервал опроса:", self.poll)
        self.cpu_th = QSpinBox()
        self.cpu_th.setRange(10, 100)
        self.cpu_th.setValue(int(c.get("cpu_alert_threshold", 90)))
        self.mem_th = QSpinBox()
        self.mem_th.setRange(10, 100)
        self.mem_th.setValue(int(c.get("mem_alert_threshold", 90)))
        mf.addRow("Порог ЦП, %:", self.cpu_th)
        mf.addRow("Порог памяти, %:", self.mem_th)
        left.addWidget(mon)

        files = QGroupBox("Наблюдаемые каталоги")
        fl = QVBoxLayout(files)
        self.paths = QListWidget()
        self.paths.addItems(c.get("watch_paths", []))
        fl.addWidget(self.paths)
        pb = QHBoxLayout()
        b_add = QPushButton("Добавить…")
        b_add.clicked.connect(self.add_path)
        b_del = QPushButton("Удалить")
        b_del.clicked.connect(lambda: self.paths.takeItem(self.paths.currentRow()))
        pb.addWidget(b_add)
        pb.addWidget(b_del)
        self.depth = QSpinBox()
        self.depth.setRange(0, 10)
        self.depth.setValue(int(c.get("watch_depth", 2)))
        pb.addWidget(QLabel("Глубина:"))
        pb.addWidget(self.depth)
        self.max_watches = QSpinBox()
        self.max_watches.setRange(16, 500000)
        self.max_watches.setValue(int(c.get("max_watches", 4096)))
        pb.addWidget(QLabel("Макс. наблюдений:"))
        pb.addWidget(self.max_watches)
        fl.addLayout(pb)
        left.addWidget(files)
        lay.addLayout(left, 1)

        right = QVBoxLayout()
        rot = QGroupBox("Ротация и архивирование журнала")
        rf = QFormLayout(rot)
        r = c["rotation"]
        self.rot = {}
        for key, title, lo, hi in [
            ("max_events", "Макс. событий в БД:", 1000, 100_000_000),
            ("max_db_mb", "Макс. размер БД, МБ:", 1, 100000),
            ("retention_days", "Хранить в БД, дней:", 1, 3650),
            ("max_archives", "Хранить архивов:", 1, 1000),
            ("check_interval", "Проверка каждые, с:", 10, 86400),
        ]:
            sb = QSpinBox()
            sb.setRange(lo, hi)
            sb.setValue(int(r.get(key, lo)))
            self.rot[key] = sb
            rf.addRow(title, sb)
        right.addWidget(rot)

        sec = QGroupBox("Безопасность")
        sl = QVBoxLayout(sec)
        self.sec_info = QLabel()
        self.sec_info.setWordWrap(True)
        self.sec_info.setTextInteractionFlags(Qt.TextSelectableByMouse)
        sl.addWidget(self.sec_info)
        for text, slot in [
            ("Проверить целостность журнала (HMAC)", self.verify),
            ("Проверить права на файлы данных", self.check_perms),
            ("Ротация сейчас", self.rotate_now),
            ("Сменить пароль…", self.change_password),
        ]:
            b = QPushButton(text)
            b.clicked.connect(slot)
            sl.addWidget(b)
        right.addWidget(sec)

        arch = QGroupBox("Архивы")
        al = QVBoxLayout(arch)
        self.archives = QTableWidget(0, 3)
        self.archives.setHorizontalHeaderLabels(["Файл", "Размер", "Создан"])
        setup_table(self.archives)
        al.addWidget(self.archives)
        right.addWidget(arch, 1)
        save = QPushButton("Сохранить и перезапустить сбор")
        save.clicked.connect(self.save)
        right.addWidget(save)
        lay.addLayout(right, 1)
        self.refresh_info()

    def add_path(self):
        p = QFileDialog.getExistingDirectory(self, "Каталог для наблюдения", os.path.expanduser("~"))
        if p:
            self.paths.addItem(p)

    def refresh_info(self):
        c = self.main.cfg
        caps = ", ".join(current_caps()) or "нет"
        self.sec_info.setText(
            f"Каталог данных: {c.data_dir} (права 0700, файлы 0600)<br>"
            f"Процесс: UID {os.getuid()}, EUID {os.geteuid()}; capabilities: {caps}<br>"
            f"Журнал: {fmt_bytes(self.main.log.db_size())}, событий: {self.main.log.count()}<br>"
            "Пароли и токены в командных строках маскируются; записи защищены цепочкой HMAC-SHA256."
        )
        arch = self.main.log.list_archives()
        self.archives.setRowCount(len(arch))
        for i, (n, s, m) in enumerate(arch):
            self.archives.setItem(i, 0, ro_item(n))
            self.archives.setItem(i, 1, ro_item(fmt_bytes(s), True))
            self.archives.setItem(i, 2, ro_item(fmt_ts(m)))

    def save(self):
        c = self.main.cfg
        for key, cb in self.checks.items():
            c[key] = cb.isChecked()
        c["poll_interval"] = self.poll.value()
        c["cpu_alert_threshold"] = self.cpu_th.value()
        c["mem_alert_threshold"] = self.mem_th.value()
        c["watch_paths"] = [self.paths.item(i).text() for i in range(self.paths.count())]
        c["watch_depth"] = self.depth.value()
        c["max_watches"] = self.max_watches.value()
        for key, sb in self.rot.items():
            c["rotation"][key] = sb.value()
        c.save()
        self.main.restart_collector()
        self.main.status("Настройки сохранены, сбор перезапущен")

    def verify(self):
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            ok, n, bad = self.main.log.verify_integrity()
        finally:
            QApplication.restoreOverrideCursor()
        if ok:
            QMessageBox.information(self, APP_NAME, f"Проверено записей: {n}. Целостность не нарушена.")
        else:
            QMessageBox.critical(
                self,
                APP_NAME,
                f"Нарушена целостность журнала!\n"
                f"Первая некорректная запись: id={bad} "
                f"(проверено до неё: {n}).",
            )
            self.main.log_action(f"Обнаружено нарушение целостности журнала (id={bad})", "critical")

    def check_perms(self):
        w = check_permissions(self.main.cfg.data_dir)
        QMessageBox.information(
            self, APP_NAME, "\n".join(w) if w else "Права в порядке: данные доступны только владельцу."
        )

    def rotate_now(self):
        if self.main.collector:
            msg = self.main.collector.rotate_now()
        else:
            r = self.main.cfg["rotation"]
            path, n = self.main.log.rotate(
                r["max_events"], r["max_db_mb"], r["retention_days"], r["max_archives"], force=True
            )
            msg = f"В архив перенесено {n} событий" if path else "Ротация не требуется"
        self.refresh_info()
        QMessageBox.information(self, APP_NAME, msg)

    def change_password(self):
        if PasswordDialog(self.main.access, first_run=False, parent=self).exec_():
            PasswordDialog(self.main.access, first_run=True, parent=self).exec_()


class MainWindow(QMainWindow):
    def __init__(self, cfg, log, collector, access):
        super().__init__()
        self.cfg, self.log, self.collector, self.access = cfg, log, collector, access
        self.last_procs = []
        self.unread_alerts = 0
        self.bridge = Bridge()
        self.setWindowTitle(f"{APP_NAME} — диспетчер задач и аудит системы ({os.uname().nodename})")
        self.resize(1280, 800)
        self.setWindowIcon(self.style().standardIcon(QStyle.SP_ComputerIcon))

        self.tabs = QTabWidget()
        self.proc_tab = ProcessesTab(self)
        self.perf_tab = PerformanceTab()
        self.users_tab = UsersTab(self)
        self.journal_tab = JournalTab(self)
        self.trace_tab = TraceTab(self)
        self.alerts_tab = AlertsTab(self)
        self.reports_tab = ReportsTab(self)
        self.settings_tab = SettingsTab(self)
        for w, t in [
            (self.proc_tab, "Процессы"),
            (self.perf_tab, "Производительность"),
            (self.users_tab, "Пользователи"),
            (self.journal_tab, "Журнал событий"),
            (self.trace_tab, "Трассировка"),
            (self.alerts_tab, "Оповещения"),
            (self.reports_tab, "Отчёты"),
            (self.settings_tab, "Настройки"),
        ]:
            self.tabs.addTab(w, t)
        self.setCentralWidget(self.tabs)
        self.tabs.currentChanged.connect(self.tab_changed)

        tb = self.addToolBar("Сбор")
        tb.setMovable(False)
        self.act_toggle = QAction(
            "Остановить сбор" if collector and collector.running else "Запустить сбор", self
        )
        self.act_toggle.triggered.connect(self.toggle_collector)
        self.act_toggle.setEnabled(collector is not None)
        tb.addAction(self.act_toggle)
        act_lock = QAction("Заблокировать", self)
        act_lock.triggered.connect(self.lock)
        tb.addAction(act_lock)
        act_about = QAction("О программе", self)
        act_about.triggered.connect(self.about)
        tb.addAction(act_about)

        self.status_label = QLabel()
        self.statusBar().addPermanentWidget(self.status_label)

        self.tray = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(self.windowIcon(), self)
            menu = QMenu()
            menu.addAction("Показать", self.showNormal)
            menu.addAction("Выход", self.close)
            self.tray.setContextMenu(menu)
            self.tray.activated.connect(lambda *_: self.showNormal())
            self.tray.show()

        self.bridge.events.connect(self.on_events)
        self.bridge.alert.connect(self.on_alert)
        if collector:
            collector.listeners.append(self.bridge.events.emit)
            collector.alerts.listeners.append(self.bridge.alert.emit)

        psutil.cpu_percent(None)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.start(2000)
        self.fast = QTimer(self)
        self.fast.timeout.connect(self.trace_tab.tick)
        self.fast.start(300)
        QTimer.singleShot(100, self.tick)
        QTimer.singleShot(200, self.journal_tab.refresh)

    def snapshot(self):
        ncpu = psutil.cpu_count() or 1
        rows, threads = [], 0
        for p in psutil.process_iter(
            [
                "pid",
                "name",
                "username",
                "cpu_percent",
                "memory_info",
                "memory_percent",
                "num_threads",
                "status",
                "create_time",
                "cmdline",
            ]
        ):
            i = p.info
            mi = i["memory_info"]
            threads += i["num_threads"] or 0
            rows.append(
                {
                    "pid": i["pid"],
                    "name": i["name"] or "?",
                    "user": i["username"] or "?",
                    "cpu": (i["cpu_percent"] or 0.0) / ncpu,
                    "rss": mi.rss if mi else 0,
                    "mem": i["memory_percent"] or 0.0,
                    "threads": i["num_threads"] or 0,
                    "status": i["status"] or "",
                    "started": i["create_time"] or 0,
                    "cmd": " ".join(i["cmdline"] or []),
                }
            )
        return rows, threads

    def tick(self):
        procs, threads = self.snapshot()
        self.last_procs = procs
        cur = self.tabs.currentWidget()
        self.perf_tab.tick(len(procs), threads)
        if cur is self.proc_tab:
            self.proc_tab.update_rows(procs)
        elif cur is self.users_tab:
            self.users_tab.update_rows(procs)
        self.journal_tab.tick()
        c = self.collector
        state = "работает" if c and c.running else ("только просмотр" if not c else "остановлен")
        mons = ""
        if c and c.running:
            mons = " | " + ", ".join(f"{t}: {s}" for t, s in c.status())
        self.status_label.setText(
            f"Сбор: {state} | записано: {c.written if c else 0} | БД: {fmt_bytes(self.log.db_size())}"
            f" | оповещений: {self.unread_alerts}{mons}"
        )

    def tab_changed(self, _):
        w = self.tabs.currentWidget()
        if w is self.proc_tab:
            self.proc_tab.update_rows(self.last_procs)
        elif w is self.users_tab:
            self.users_tab.update_rows(self.last_procs)
        elif w is self.journal_tab:
            self.journal_tab.reload_users()
            self.journal_tab.refresh()
        elif w is self.alerts_tab:
            self.unread_alerts = 0
            self.tabs.setTabText(self.tabs.indexOf(self.alerts_tab), "Оповещения")
            self.alerts_tab.refresh_history()
        elif w is self.reports_tab:
            self.reports_tab.refresh()
        elif w is self.settings_tab:
            self.settings_tab.refresh_info()

    def on_events(self, batch):
        self.journal_tab.on_new_events(batch)

    def on_alert(self, alert):
        self.unread_alerts += 1
        self.tabs.setTabText(self.tabs.indexOf(self.alerts_tab), f"Оповещения ({self.unread_alerts})")
        self.statusBar().showMessage(f"⚠ {alert['message']}", 15000)
        if self.tray:
            icon = QSystemTrayIcon.Warning if alert["severity"] >= 2 else QSystemTrayIcon.Information
            self.tray.showMessage(f"{APP_NAME}: {alert['rule']}", alert["message"][:250], icon, 8000)
        if self.tabs.currentWidget() is self.alerts_tab:
            QTimer.singleShot(500, self.alerts_tab.refresh_history)

    def emit(self, ev):
        if self.collector and self.collector.running:
            self.collector.emit(ev)
        else:
            try:
                self.log.add_events([ev])
            except Exception:
                logging.getLogger(__name__).exception("Не удалось записать событие интерфейса")

    def log_action(self, summary, severity="notice", pid=None, process=None):
        self.emit(
            {
                "type": "system",
                "severity": severity,
                "pid": pid,
                "process": process,
                "user": psutil.Process().username(),
                "summary": f"[GUI] {summary}",
            }
        )
        self.status(summary)

    def status(self, text):
        self.statusBar().showMessage(text, 10000)

    def toggle_collector(self):
        if not self.collector:
            return
        if self.collector.running:
            self.collector.stop()
            self.act_toggle.setText("Запустить сбор")
        else:
            self.collector.start()
            self.act_toggle.setText("Остановить сбор")

    def restart_collector(self):
        if self.collector and self.collector.running:
            self.collector.stop()
            self.collector.start()

    def lock(self):
        self.hide()
        if self.tray:
            self.tray.hide()
        while True:
            d = PasswordDialog(self.access)
            if d.exec_():
                break
            if QMessageBox.question(None, APP_NAME, "Выйти из программы?") == QMessageBox.Yes:
                self.close()
                return
        if self.tray:
            self.tray.show()
        self.show()

    def about(self):
        QMessageBox.about(
            self,
            APP_NAME,
            f"<b>{APP_NAME} {__version__}</b><br>Инструмент аудита и "
            "мониторинга Linux: процессы, файлы, сеть, вход в систему, ptrace, "
            "журнал с ротацией и контролем целостности, оповещения, отчёты.",
        )

    def closeEvent(self, e):
        self.timer.stop()
        self.fast.stop()
        if self.trace_tab.tracer and self.trace_tab.tracer.is_alive():
            self.trace_tab.tracer.stop()
            self.trace_tab.tracer.join(3)
        if self.collector:
            self.collector.stop()
        if self.tray:
            self.tray.hide()
        e.accept()


def run_gui(cfg, collect=True):
    app = QApplication.instance() or QApplication([APP_NAME])
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")
    access = AccessControl(cfg.auth_path)
    if not PasswordDialog(access, first_run=not access.is_configured()).exec_():
        return 1
    setup_logging(cfg)
    try:
        log = EventLog(cfg.db_path, cfg.key_path, cfg.archive_dir)
    except Exception as e:
        QMessageBox.critical(None, APP_NAME, f"Не удалось открыть журнал {cfg.db_path}:\n{e}")
        return 1
    collector = Collector(cfg, log) if collect else None
    if os.geteuid() == 0:
        QMessageBox.warning(
            None,
            APP_NAME,
            "Интерфейс запущен от root. Рекомендуется запускать "
            "сбор службой (sysaudit-daemon с понижением привилегий), а интерфейс — "
            "от обычного пользователя.",
        )
    win = MainWindow(cfg, log, collector, access)
    if collector:
        collector.start()
        win.act_toggle.setText("Остановить сбор")
    win.show()
    return app.exec_()
