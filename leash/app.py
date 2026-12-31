"""The dashboard window, the tray icon and the block popup."""
import os
import threading
import time

from PySide6.QtCore import QObject, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QAction, QColor, QDesktopServices, QGuiApplication
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QButtonGroup, QFileDialog, QFrame,
                               QGridLayout, QHBoxLayout, QHeaderView, QLineEdit, QMenu,
                               QPlainTextEdit, QScrollArea,
                               QStackedWidget, QSystemTrayIcon, QTableWidget, QTableWidgetItem,
                               QVBoxLayout, QWidget)

from . import APP, VERSION
from .blockpage import BlockPages
from .core import (APP_OPTIONS, BROWSERS, PROTECTION_OPTIONS, REPORT_PAGES, clean_host, save_settings,
                   site_report, threat_report)
from .engine import kill_program
from .system import set_autostart, set_priority
from .theme import (DIM, GREEN, RED, TEXT, OptionRow, Window, app_icon, button, fade_in,
                    icon_pixmap, label, line)

PIPE = "LeashDashboard"
MAX_ROWS = 300


def ago(t):
    s = max(0, time.time() - t)
    if s < 60:
        return "just now"
    if s < 3600:
        return f"{int(s // 60)}m ago"
    if s < 86400:
        return f"{int(s // 3600)}h ago"
    return f"{int(s // 86400)}d ago"


def page(title, subtitle):
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(28, 6, 28, 24)
    lay.setSpacing(14)
    if title:
        lay.addWidget(label(title, "h1"))
    if subtitle:
        s = label(subtitle, "dim", wrap=True)
        lay.addWidget(s)
    return w, lay


def table(headers, stretch, fixed=None):
    """fixed: {column: width} for columns that hold buttons, which Qt cannot measure."""
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().hide()
    t.verticalHeader().setDefaultSectionSize(38)
    t.setShowGrid(False)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setSelectionMode(QAbstractItemView.SingleSelection)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
    t.horizontalHeader().setHighlightSections(False)
    for i in range(len(headers)):
        t.horizontalHeader().setSectionResizeMode(
            i, QHeaderView.Stretch if i == stretch else QHeaderView.ResizeToContents)
    for col, width in (fixed or {}).items():
        t.horizontalHeader().setSectionResizeMode(col, QHeaderView.Fixed)
        t.setColumnWidth(col, width)
    return t


def cell(text, colour=None, tip=None):
    it = QTableWidgetItem(text)
    if colour:
        it.setForeground(QColor(colour))
    if tip:
        it.setToolTip(tip)
    return it


def cell_buttons(*pairs):
    w = QWidget()
    w.setStyleSheet("background: transparent;")
    lay = QHBoxLayout(w)
    lay.setContentsMargins(6, 0, 6, 0)
    lay.setSpacing(6)
    lay.addStretch(1)
    for text, fn in pairs:
        lay.addWidget(button(text, "small", fn))
    return w


class Bridge(QObject):
    """Carries block events from the engine thread to the UI thread."""
    blocked = Signal(dict)
    threat = Signal(dict)
    site = Signal(dict)
    unblock = Signal(str)


class ReportWindow(Window):
    """A report ready to send: read it, copy it, save it, and open the page
    where it can be filed. Leash never submits anything by itself."""

    def __init__(self, title, text, pages):
        super().__init__(title, 640, 520, minimize=False)
        self.setAttribute(Qt.WA_DeleteOnClose)
        self.text = QPlainTextEdit(text)
        self.text.setReadOnly(True)
        self.text.setStyleSheet("font-family: 'Cascadia Mono', Consolas; font-size: 12px;"
                                "background: #111113; border: 1px solid #232326; padding: 8px;")
        self.note = label("Sending copies the report and opens the review page in your browser. "
                          "Paste it there and submit.", "dim", wrap=True)
        row = QHBoxLayout()
        row.addWidget(button("Copy", "ghost", self.copy))
        row.addWidget(button("Save as\u2026", "ghost", self.save))
        row.addStretch(1)
        for name, url in pages:
            row.addWidget(button("Send to " + name, None, lambda _=0, u=url: self.send(u)))
        body = QVBoxLayout()
        body.setContentsMargins(24, 0, 24, 20)
        body.setSpacing(10)
        body.addWidget(label(title, "h1"))
        body.addWidget(self.text, 1)
        body.addWidget(self.note)
        body.addLayout(row)
        root = QVBoxLayout(self)
        root.setContentsMargins(1, 1, 1, 1)
        root.addLayout(self.strip)
        root.addLayout(body, 1)

    def copy(self):
        QGuiApplication.clipboard().setText(self.text.toPlainText())
        self.note.setText("Copied.")

    def save(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save report", "leash-report.txt", "Text (*.txt)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.text.toPlainText())
            self.note.setText("Saved to " + path)

    def send(self, url):
        self.copy()
        QDesktopServices.openUrl(QUrl(url))
        self.note.setText("Report copied and the review page opened. Paste the report there and submit.")


class Toast(QFrame):
    """The card in the corner: what was blocked, and a one-click Allow."""

    def __init__(self, on_allow):
        super().__init__()
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.Tool | Qt.WindowStaysOnTopHint)
        self.setAttribute(Qt.WA_ShowWithoutActivating)
        self.setProperty("role", "card")
        self.setFixedSize(360, 150)
        self.row = None
        self.title = label("", wrap=True)
        self.title.setStyleSheet("font-size: 14px; font-weight: 600;")
        self.reason = label("", "dim", wrap=True)
        tag = self.tag = label("BLOCKED", "h2")
        tag.setStyleSheet(f"color: {RED};")
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        self.action = button("Allow this program", "ghost", self._act)
        self._on_allow = self._do = on_allow
        buttons.addWidget(self.action)
        buttons.addWidget(button("Keep blocked", None, self.hide))
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.addWidget(tag)
        lay.addWidget(self.title)
        lay.addWidget(self.reason, 1)
        lay.addLayout(buttons)
        self.timer = QTimer(self, singleShot=True, interval=9000, timeout=self.hide)

    def _act(self):
        self._do(self.row)
        self.hide()

    def show_block(self, row, tag="BLOCKED", action="Allow this program", do=None):
        """action: the left button's text, or None for no button. do: what it does."""
        self.row = row
        self.tag.setText(tag)
        self.action.setVisible(bool(action))
        self.action.setText(action or "")
        self._do = do or self._on_allow
        self.title.setText(row["name"] if row["host"] == "blocked" else f"{row['name']}  \u2192  {row['host']}")
        self.reason.setText(row["reason"])
        area = QGuiApplication.primaryScreen().availableGeometry()
        self.move(area.right() - self.width() - 16, area.bottom() - self.height() - 16)
        self.show()
        self.timer.start()


class Dashboard(Window):
    def __init__(self, store, settings, engine):
        super().__init__(APP, 1060, 640)
        self.store, self.settings, self.engine = store, settings, engine
        self._seen = -1
        self._filter = "all"

        # sidebar
        side = QVBoxLayout()
        side.setContentsMargins(0, 22, 0, 16)
        side.setSpacing(2)
        mark = label("L E A S H")
        mark.setStyleSheet("font-size: 18px; font-weight: 600; padding-left: 8px;")
        bear = label()
        bear.setPixmap(icon_pixmap(30, tile=False))
        brand = QHBoxLayout()
        brand.setContentsMargins(18, 0, 0, 0)
        brand.setSpacing(0)
        brand.addWidget(bear)
        brand.addWidget(mark, 1)
        side.addLayout(brand)
        ver = label(f"v{VERSION}", "dim")
        ver.setStyleSheet("padding-left: 20px; font-size: 11px;")
        side.addWidget(ver)
        side.addSpacing(22)
        self.stack = QStackedWidget()
        self.nav = QButtonGroup(self)
        self.reports = []
        for i, (name, build) in enumerate([("Overview", self._overview), ("Activity", self._activity),
                                           ("Threats", self._threats), ("Blocklist", self._blocklist),
                                           ("Folders", self._folders),
                                           ("Programs", self._programs), ("Settings", self._settings_page)]):
            b = button(name, "nav", checkable=True)
            self.nav.addButton(b, i)
            side.addWidget(b)
            self.stack.addWidget(build())
        self.nav.idClicked.connect(self._go)
        self.nav.button(0).setChecked(True)
        side.addStretch(1)
        self.side_status = label("", "dim")
        self.side_status.setStyleSheet("padding-left: 20px; font-size: 12px;")
        side.addWidget(self.side_status)
        side_w = QWidget()
        side_w.setFixedWidth(190)
        side_w.setLayout(side)

        right = QVBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(0)
        right.addLayout(self.strip)
        right.addWidget(self.stack, 1)
        div = QFrame()
        div.setFixedWidth(1)
        div.setStyleSheet("background: #232326;")
        root = QHBoxLayout(self)
        root.setContentsMargins(1, 1, 1, 1)
        root.setSpacing(0)
        root.addWidget(side_w)
        root.addWidget(div)
        root.addLayout(right, 1)

        self.timer = QTimer(self, interval=1000, timeout=self.refresh)
        self.timer.start()
        self.refresh()

    # -- pages --
    def _overview(self):
        w, lay = page("", "")   # the status banner is this page's heading
        self.status = label("", "h1")
        self.status_sub = label("", "dim", wrap=True)
        self.pause_btn = button("Pause", "ghost", self.toggle_pause)
        head = QHBoxLayout()
        text = QVBoxLayout()
        text.setSpacing(4)
        text.addWidget(self.status)
        text.addWidget(self.status_sub)
        head.addLayout(text, 1)
        head.addWidget(self.pause_btn, 0, Qt.AlignTop)
        banner = QFrame()
        banner.setProperty("role", "card")
        banner.setLayout(head)
        head.setContentsMargins(20, 18, 20, 18)
        lay.addWidget(banner)

        cards = QGridLayout()
        cards.setSpacing(12)
        self.nums = {}
        for i, (key, caption) in enumerate([("blocked", "CONNECTIONS BLOCKED"), ("allowed", "CONNECTIONS ALLOWED"),
                                            ("programs", "PROGRAMS LEARNED")]):
            card = QFrame()
            card.setProperty("role", "card")
            c = QVBoxLayout(card)
            c.setContentsMargins(18, 14, 18, 14)
            self.nums[key] = label("0", "num")
            c.addWidget(label(caption, "h2"))
            c.addWidget(self.nums[key])
            cards.addWidget(card, 0, i)
        lay.addLayout(cards)

        lay.addWidget(label("RECENTLY BLOCKED", "h2"))
        self.recent = table(["Program", "Tried to reach", "Why", "When"], 2)
        lay.addWidget(self.recent, 1)
        return w

    def _activity(self):
        w, lay = page("Activity", "Every destination each program has reached, newest first.")
        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search program or destination")
        self.search.setAccessibleName("Search activity")
        self.search.textChanged.connect(lambda: self.refresh(force=True))
        bar.addWidget(self.search, 1)
        group = QButtonGroup(w)
        for key, text in (("all", "All"), ("block", "Blocked"), ("allow", "Allowed")):
            b = button(text, "ghost", checkable=True)
            b.setChecked(key == "all")
            b.clicked.connect(lambda _, k=key: self._set_filter(k))
            group.addButton(b)
            bar.addWidget(b)
        lay.addLayout(bar)
        self.activity = table(["", "Program", "Destination", "Why", "Hits", "Last seen", ""], 3, {6: 150})
        lay.addWidget(self.activity, 1)
        return w

    def _threats(self):
        w, lay = page("Threats", "Programs caught acting like stealers or trojans: opening saved passwords, or "
                                 "reaching a place stolen data is sent, calling home on a timer, or adding "
                                 "themselves to startup. Hover a row for the full story.")
        self.threats = table(["Program", "Why it was flagged", "What it did", "Defender", ""], 2, {1: 170, 4: 200})
        lay.addWidget(self.threats, 1)
        return w

    def _blocklist(self):
        w, lay = page("Blocklist", "Sites you block here cannot be reached by any program on this PC, "
                                   "browsers included, until you unblock them.")
        bar = QHBoxLayout()
        self.site_input = QLineEdit()
        self.site_input.setPlaceholderText("Enter the link you want to block")
        self.site_input.setAccessibleName("Link to block")
        self.site_input.returnPressed.connect(self.add_site)
        bar.addWidget(self.site_input, 1)
        bar.addWidget(button("Block", None, self.add_site))
        lay.addLayout(bar)
        self.site_note = label("To block a program instead, use Block on the Programs tab.", "dim")
        lay.addWidget(self.site_note)
        self.sites = table(["Site", "Blocked since", ""], 0, {2: 110})
        lay.addWidget(self.sites, 1)
        return w

    def _folders(self):
        w, lay = page("Protected folders", "Folders that hold things you would not want stolen. An unsigned program "
                                           "or script that reads 20 or more files from one within 10 seconds is frozen.")
        bar = QHBoxLayout()
        self.folder_input = QLineEdit()
        self.folder_input.setPlaceholderText("Enter the folder you want to protect")
        self.folder_input.setAccessibleName("Folder to protect")
        self.folder_input.returnPressed.connect(self.add_folder)
        bar.addWidget(self.folder_input, 1)
        bar.addWidget(button("Browse", None, self.browse_folder))
        bar.addWidget(button("Protect", None, self.add_folder))
        lay.addLayout(bar)
        self.folder_note = label("Signed programs such as your editor, backup tool and antivirus are never stopped.", "dim")
        lay.addWidget(self.folder_note)
        self.folders = table(["Folder", "Protected since", ""], 0, {2: 110})
        lay.addWidget(self.folders, 1)
        return w

    def _programs(self):
        w, lay = page("Programs", "What Leash has learned about each program. "
                                  "Automatic follows the rules; Allowed and Blocked are your own choices.")
        self.programs = table(["Program", "Publisher", "Connections", "Rule", ""], 1, {4: 190})
        lay.addWidget(self.programs, 1)
        return w

    def _settings_page(self):
        w, lay = page("Settings", "")
        inner = QWidget()
        col = QVBoxLayout(inner)
        col.setContentsMargins(0, 0, 10, 0)
        col.setSpacing(0)
        self.rows = {}
        for heading, options in (("PROTECTION", PROTECTION_OPTIONS), ("APP", APP_OPTIONS)):
            col.addSpacing(8)
            col.addWidget(label(heading, "h2"))
            for key, title, desc in options:
                row = OptionRow(key, title, desc, bool(self.settings.get(key)), self.change_setting)
                self.rows[key] = row
                col.addWidget(row)
                col.addWidget(line())
        col.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(inner)
        lay.addWidget(scroll, 1)
        return w

    # -- actions --
    def _go(self, i):
        self.stack.setCurrentIndex(i)
        fade_in(self.stack.currentWidget(), 160)
        self.refresh(force=True)

    def _set_filter(self, key):
        self._filter = key
        self.refresh(force=True)

    def change_setting(self, key, value):
        self.settings[key] = value
        save_settings(self.settings)
        if key in ("strict", "lockdown", "block_bare_ip", "watch_creds", "watch_procs", "watch_startup"):
            self.engine.restart()      # these change what is captured or watched
        elif key == "autostart":
            set_autostart(value)
        elif key == "high_priority":
            set_priority(value)

    def toggle_pause(self):
        self.settings["paused"] = not self.settings.get("paused")
        save_settings(self.settings)
        self.engine.stop() if self.settings["paused"] else self.engine.start()
        self.refresh(force=True)

    def set_rule(self, exe, rule):
        self.store.set_rule(exe, rule)
        self.refresh(force=True)

    def add_site(self):
        host = clean_host(self.site_input.text())
        if not host:
            self.site_note.setText("That is not a link or site name. Try something like example.com.")
            return
        self.store.set_site(host, True)
        self.site_input.clear()
        self.site_note.setText(f"{host} is blocked. Open pages on it stop working within a few seconds.")
        self.engine.restart()   # turns on the QUIC guard if this is the first site
        self.engine.cut_open_connections(host)
        self.refresh(force=True)

    def browse_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Folder to protect")
        if path:
            self.folder_input.setText(os.path.normpath(path))
            self.add_folder()

    def add_folder(self):
        path = os.path.normpath(os.path.expandvars(self.folder_input.text().strip().strip('"')))
        if not os.path.isdir(path):
            self.folder_note.setText("That folder does not exist. Use Browse to pick one.")
            return
        if len(path) <= 3 or path.lower() == os.environ.get("SystemRoot", "").lower():
            self.folder_note.setText("A whole drive or the Windows folder is too much to watch. Pick a folder inside it.")
            return
        self.store.set_folder(path, True)
        self.folder_input.clear()
        self.folder_note.setText(f"{path} is protected.")
        self.engine.restart()
        self.refresh(force=True)

    def remove_folder(self, path):
        from .credwatch import unprotect_folder
        self.store.set_folder(path, False)
        threading.Thread(target=unprotect_folder, args=(path,), daemon=True).start()
        self.folder_note.setText(f"{path} is no longer protected.")
        self.engine.restart()
        self.refresh(force=True)

    def remove_site(self, host):
        self.store.set_site(host, False)
        self.site_note.setText(f"{host} is unblocked.")
        self.engine.restart()
        self.refresh(force=True)

    def open_report(self, title, text, pages):
        win = ReportWindow(title, text, pages)
        self.reports.append(win)   # keep a reference so it is not collected while open
        win.destroyed.connect(lambda: self.reports.remove(win))
        win.show()

    def report_site(self, row):
        pages = [(name, url.format(host=row["host"])) for name, url in REPORT_PAGES]
        self.open_report("Report " + row["host"], site_report(row), pages)

    def report_threat(self, threat):
        self.open_report("Report " + threat["name"], threat_report(threat),
                         [("Microsoft", "https://www.microsoft.com/en-us/wdsi/filesubmission")])

    def kill(self, exe):
        kill_program(exe)
        self.refresh(force=True)

    def forgive(self, exe):
        """The user says this program is fine: allow it and drop the threat."""
        self.store.drop_threat(exe)
        self.set_rule(exe, "allow")
        self.engine.release(exe)

    def show_front(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, e):   # closing only hides; Leash keeps running in the tray
        e.ignore()
        self.hide()

    # -- drawing --
    def refresh(self, force=False):
        self._status()
        if not self.isVisible() or (self.store.version == self._seen and not force):
            return
        self._seen = self.store.version
        events, programs, rules, totals = self.store.snapshot()
        events.sort(key=lambda r: r["last"], reverse=True)
        current = self.nav.button(self.stack.currentIndex()).text()
        if current == "Overview":
            self.nums["blocked"].setText(f"{totals['blocked']:,}")
            self.nums["allowed"].setText(f"{totals['allowed']:,}")
            self.nums["programs"].setText(f"{len(programs):,}")
            rows = [r for r in events if r["action"] == "block"][:8]
            self.recent.setRowCount(len(rows))
            for i, r in enumerate(rows):
                self.recent.setItem(i, 0, cell(r["name"], tip=r["exe"]))
                self.recent.setItem(i, 1, cell(r["host"]))
                self.recent.setItem(i, 2, cell(r["reason"], DIM))
                self.recent.setItem(i, 3, cell(ago(r["last"]), DIM))
        elif current == "Activity":
            q = self.search.text().lower().strip()
            rows = [r for r in events
                    if (self._filter == "all" or r["action"] == self._filter)
                    and (not q or q in r["name"].lower() or q in r["host"].lower())][:MAX_ROWS]
            self.activity.setRowCount(len(rows))
            for i, r in enumerate(rows):
                blocked = r["action"] == "block"
                self.activity.setItem(i, 0, cell("BLOCKED" if blocked else "ALLOWED", RED if blocked else GREEN))
                self.activity.setItem(i, 1, cell(r["name"], tip=r["exe"]))
                self.activity.setItem(i, 2, cell(f"{r['host']}:{r['port']}"))
                why = r["reason"] or "No rule against it"
                self.activity.setItem(i, 3, cell(why, DIM, tip=why))
                self.activity.setItem(i, 4, cell(f"{r['count']:,}"))
                self.activity.setItem(i, 5, cell(ago(r["last"]), DIM))
                exe = r["exe"]
                pairs = [("Allow", lambda _=0, e=exe: self.set_rule(e, "allow")) if blocked
                         else ("Block", lambda _=0, e=exe: self.set_rule(e, "block"))]
                if r["category"] == "feed":
                    pairs.insert(0, ("Report", lambda _=0, row=r: self.report_site(row)))
                elif r["category"] == "site":
                    pairs = [("Unblock", lambda _=0, h=r["host"]: self.remove_site(h))]
                self.activity.setCellWidget(i, 6, cell_buttons(*pairs))
        elif current == "Threats":
            threats = sorted(self.store.extras()[1], key=lambda t: t["last"], reverse=True)
            self.threats.setRowCount(len(threats))
            for i, t in enumerate(threats):
                found = "THREAT" in t["defender"]
                self.threats.setItem(i, 0, cell(t["name"], RED, tip=t["exe"]))
                started = ("\nStarted by: " + "  >  ".join(t["chain"])) if t["chain"] else ""
                self.threats.setItem(i, 1, cell(", ".join(t["why"]), tip="\n".join(t["why"]) + started))
                did = sorted(t["acts"]) + ["Opened " + f for f in sorted(t["files"])] \
                    + ["Tried " + h for h in sorted(t["hosts"])]
                self.threats.setItem(i, 2, cell(", ".join(did), tip="\n".join(did)))
                self.threats.setItem(i, 3, cell(
                    t["defender"] or ("Scanning\u2026" if self.settings.get("defender") else "Not scanned"),
                    RED if found else DIM))
                self.threats.setCellWidget(i, 4, cell_buttons(
                    ("Report", lambda _=0, t=t: self.report_threat(t)),
                    ("Kill", lambda _=0, e=t["exe"]: self.kill(e)),
                    ("Allow", lambda _=0, e=t["exe"]: self.forgive(e))))
        elif current == "Blocklist":
            sites = sorted(self.store.extras()[0].items(), key=lambda kv: kv[1], reverse=True)
            self.sites.setRowCount(len(sites))
            for i, (host, since) in enumerate(sites):
                self.sites.setItem(i, 0, cell(host))
                self.sites.setItem(i, 1, cell(ago(since), DIM))
                self.sites.setCellWidget(i, 2, cell_buttons(("Unblock", lambda _=0, h=host: self.remove_site(h))))
        elif current == "Folders":
            folders = sorted(self.store.folders.items(), key=lambda kv: kv[1], reverse=True)
            self.folders.setRowCount(len(folders))
            for i, (path, since) in enumerate(folders):
                self.folders.setItem(i, 0, cell(path, tip=path))
                self.folders.setItem(i, 1, cell(ago(since), DIM))
                self.folders.setCellWidget(i, 2, cell_buttons(("Remove", lambda _=0, p=path: self.remove_folder(p))))
        elif current == "Programs":
            programs.sort(key=lambda p: p.get("last", 0), reverse=True)
            programs = programs[:MAX_ROWS]
            self.programs.setRowCount(len(programs))
            for i, p in enumerate(programs):
                rule = rules.get(p["exe"].lower())
                who = p.get("publisher") or "Unsigned"
                self.programs.setItem(i, 0, cell(p["name"], tip=p["exe"]))
                self.programs.setItem(i, 1, cell(who, None if p.get("signed") or p.get("system") else RED))
                blocked = f"  ({p['blocked']:,} blocked)" if p["blocked"] else ""
                self.programs.setItem(i, 2, cell(f"{p['conns']:,}{blocked}"))
                self.programs.setItem(i, 3, cell(
                    {"allow": "Allowed", "block": "Blocked", "cut": "Cut off"}.get(rule, "Automatic"),
                    {"allow": GREEN, "block": RED, "cut": RED}.get(rule, DIM)))
                exe = p["exe"]
                pairs = [(t, lambda _=0, e=exe, r=r_: self.set_rule(e, r))
                         for t, r_ in (("Allow", "allow"), ("Block", "block"), ("Automatic", None))
                         if r_ != rule]
                self.programs.setCellWidget(i, 4, cell_buttons(*pairs))

    def _status(self):
        if self.settings.get("paused"):
            state = ("Protection is paused.", "Nothing is being checked or blocked.", DIM, "Paused")
        elif self.engine.running:
            state = ("Your data is on a leash.",
                     "Leash is checking every new connection and blocking known ways out.", GREEN, "Protected")
        elif self.engine.error:
            state = ("Leash is not protecting you.",
                     "The network driver did not start: " + self.engine.error, RED, "Not protected")
        else:
            state = ("Starting\u2026", "", DIM, "Starting")
        self.status.setText(state[0])
        self.status.setStyleSheet(f"color: {state[2] if state[2] != DIM else TEXT};")
        self.status_sub.setText(state[1])
        self.pause_btn.setText("Resume" if self.settings.get("paused") else "Pause")
        self.side_status.setText(f"<span style='color:{state[2]}'>\u25cf</span>&nbsp; {state[3]}")


def already_running():
    """If a dashboard is already open, bring it forward and report True."""
    sock = QLocalSocket()
    sock.connectToServer(PIPE)
    if sock.waitForConnected(300):
        sock.write(b"show")
        sock.waitForBytesWritten(300)
        return True
    return False


def run(argv, store, settings, engine):
    """Start the tray app. Returns the process exit code."""
    app = QApplication.instance() or QApplication(argv)
    if already_running():
        return 0
    app.setQuitOnLastWindowClosed(False)
    app.setWindowIcon(app_icon())

    win = Dashboard(store, settings, engine)
    toast = Toast(lambda row: win.set_rule(row["exe"], "allow"))
    bridge = Bridge()
    bridge.blocked.connect(lambda row: settings.get("notify") and toast.show_block(row))
    engine.on_block = bridge.blocked.emit
    bridge.threat.connect(lambda t: toast.show_block(
        {"exe": t["exe"], "name": t["name"], "host": "flagged as a threat",
         "reason": ", ".join(t["why"]) + ". See the Threats tab."}, "SUSPECTED MALWARE"))
    engine.on_threat = bridge.threat.emit

    bridge.unblock.connect(win.remove_site)
    pages = BlockPages(lambda h: h in store.sites, bridge.unblock.emit)   # emit: hop to the UI thread
    opened = {}

    def site_blocked(row):
        mine = row["category"] == "site"
        # A tab per blocked page load would be a flood, and background programs
        # should not open tabs at all: browsers only, once per site per 10 minutes.
        host = row["host"].removeprefix("www.")
        site = next((s for s in store.sites if host == s or host.endswith("." + s)), host)
        if settings.get("block_page") and row["name"].lower() in BROWSERS \
                and time.time() - opened.get(site, 0) > 600:
            opened[site] = time.time()
            pages.open_in_browser(site, row["category"])
        toast.show_block(
            dict(row, name=row["host"], host="blocked",
                 reason="It is on your blocklist. Unblock it if you want to open it." if mine
                 else "It is listed as a phishing site."),
            "THIS SITE IS BLOCKED BY LEASH", "Unblock" if mine else None,
            lambda r, h=row["host"]: win.remove_site(h))
    bridge.site.connect(site_blocked)
    engine.on_site = bridge.site.emit

    server = QLocalServer(app)
    QLocalServer.removeServer(PIPE)
    server.listen(PIPE)
    server.newConnection.connect(win.show_front)

    tray = QSystemTrayIcon(app_icon(), app)
    tray.setToolTip(APP)
    menu = QMenu()
    for text, fn in (("Open Leash", win.show_front), ("Pause or resume", win.toggle_pause)):
        act = QAction(text, menu)
        act.triggered.connect(fn)
        menu.addAction(act)
    menu.addSeparator()
    quit_act = QAction("Quit Leash", menu)
    quit_act.triggered.connect(app.quit)
    menu.addAction(quit_act)
    tray.setContextMenu(menu)
    tray.activated.connect(lambda why: why == QSystemTrayIcon.Trigger and win.show_front())
    tray.show()

    saver = QTimer(app, interval=5000)
    saver.timeout.connect(lambda: (store.save(), engine.trust.save()))
    saver.start()

    set_priority(bool(settings.get("high_priority")))
    engine.start()
    if "--tray" not in argv:
        win.show_front()
    code = app.exec()
    engine.stop()
    store.save()
    engine.trust.save()
    return code
