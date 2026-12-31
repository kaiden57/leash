"""The look: colours, stylesheet, icon and the shared widgets."""
from PySide6.QtCore import Property, QEasingCurve, QPointF, QPropertyAnimation, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (QAbstractButton, QFrame, QGraphicsOpacityEffect, QHBoxLayout, QLabel,
                               QPushButton, QVBoxLayout, QWidget)

BG, PANEL, LINE = "#0a0a0b", "#111113", "#232326"
TEXT, DIM = "#f2f2f2", "#8b8b92"
GREEN, RED = "#3ddc84", "#ff5a5f"

QSS = f"""
* {{ font-family: 'Segoe UI'; font-size: 13px; color: {TEXT}; outline: none; }}
QWidget {{ background: {BG}; }}
QLabel {{ background: transparent; }}
QLabel[role="dim"] {{ color: {DIM}; }}
QLabel[role="h1"] {{ font-size: 22px; font-weight: 600; }}
QLabel[role="h2"] {{ font-size: 11px; font-weight: 600; color: {DIM}; letter-spacing: 2px; }}
QLabel[role="num"] {{ font-size: 30px; font-weight: 300; }}
QLabel[role="mono"] {{ font-family: 'Cascadia Mono', Consolas; font-size: 12px; }}
QFrame[role="card"] {{ background: {PANEL}; border: 1px solid {LINE}; border-radius: 4px; }}
QFrame[role="line"] {{ background: {LINE}; max-height: 1px; min-height: 1px; border: none; }}
QPushButton {{ background: {TEXT}; color: {BG}; border: 1px solid {TEXT}; border-radius: 3px;
              padding: 7px 18px; font-weight: 600; }}
QPushButton:hover {{ background: #ffffff; }}
QPushButton:pressed {{ background: #cfcfcf; }}
QPushButton:focus {{ border: 1px solid {GREEN}; }}
QPushButton[kind="ghost"] {{ background: transparent; color: {TEXT}; border: 1px solid {LINE}; }}
QPushButton[kind="ghost"]:hover {{ border: 1px solid {DIM}; }}
QPushButton[kind="ghost"]:checked {{ background: {TEXT}; color: {BG}; border: 1px solid {TEXT}; }}
QPushButton[kind="small"] {{ background: transparent; color: {TEXT}; border: 1px solid {LINE};
                            padding: 3px 10px; font-size: 12px; font-weight: 400; }}
QPushButton[kind="small"]:hover {{ border: 1px solid {DIM}; }}
QPushButton[kind="nav"] {{ background: transparent; color: {DIM}; border: none; border-radius: 0;
                          border-left: 2px solid transparent; text-align: left;
                          padding: 10px 18px; font-weight: 400; }}
QPushButton[kind="nav"]:hover {{ color: {TEXT}; }}
QPushButton[kind="nav"]:checked {{ color: {TEXT}; border-left: 2px solid {TEXT}; background: {PANEL}; }}
QPushButton[kind="chrome"] {{ background: transparent; color: {DIM}; border: none; padding: 6px 12px;
                             font-size: 14px; font-weight: 400; }}
QPushButton[kind="chrome"]:hover {{ color: {TEXT}; background: {PANEL}; }}
QLineEdit {{ background: {PANEL}; border: 1px solid {LINE}; border-radius: 3px; padding: 6px 10px;
            selection-background-color: {TEXT}; selection-color: {BG}; }}
QLineEdit:focus {{ border: 1px solid {DIM}; }}
QTableWidget {{ background: {BG}; border: 1px solid {LINE}; border-radius: 4px; gridline-color: {BG}; }}
QTableWidget::item {{ padding: 4px 8px; border-bottom: 1px solid #161618; }}
QTableWidget::item:selected {{ background: {PANEL}; color: {TEXT}; }}
QHeaderView::section {{ background: {BG}; color: {DIM}; border: none; border-bottom: 1px solid {LINE};
                       padding: 8px; font-size: 11px; font-weight: 600; }}
QTableCornerButton::section {{ background: {BG}; border: none; }}
QScrollArea {{ border: none; }}
QScrollBar:vertical {{ background: transparent; width: 8px; margin: 0; }}
QScrollBar::handle:vertical {{ background: {LINE}; min-height: 30px; border-radius: 4px; }}
QScrollBar::handle:vertical:hover {{ background: #3a3a3f; }}
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{
    background: transparent; height: 0; width: 0; }}
QScrollBar:horizontal {{ height: 0; }}
QMenu {{ background: {PANEL}; border: 1px solid {LINE}; padding: 4px; }}
QMenu::item {{ padding: 6px 22px; }}
QMenu::item:selected {{ background: {LINE}; }}
QProgressBar {{ background: {LINE}; border: none; max-height: 2px; min-height: 2px; }}
QProgressBar::chunk {{ background: {TEXT}; }}
QToolTip {{ background: {PANEL}; color: {TEXT}; border: 1px solid {LINE}; }}
"""


def label(text="", role=None, wrap=False):
    w = QLabel(text)
    if role:
        w.setProperty("role", role)
    w.setWordWrap(wrap)
    return w


def button(text, kind=None, on=None, checkable=False):
    b = QPushButton(text)
    if kind:
        b.setProperty("kind", kind)
    b.setCheckable(checkable)
    b.setCursor(Qt.PointingHandCursor)
    if on:
        b.clicked.connect(on)
    return b


def line():
    f = QFrame()
    f.setProperty("role", "line")
    return f


def _dot(p, cx, cy, rx, ry=None):
    p.drawEllipse(QRectF(cx - rx, cy - (ry or rx), rx * 2, (ry or rx) * 2))


def draw_bear(p, x, y, size, blink=False, head_only=False):
    """The Leash bear, drawn in a size x size box at (x, y). The full bear sits
    with one paw out to the right, which is where the leash starts."""
    p.save()
    p.translate(x, y)
    p.scale(size / 100, size / 100)
    white, dark = QColor(TEXT), QColor(BG)
    p.setPen(QPen(dark, 2.2))          # a dark edge keeps overlapping white parts readable
    p.setBrush(white)
    if head_only:
        ears, head, eyes, eye_r = ((25, 25), (75, 25)), (50, 56, 37), ((36, 51), (64, 51)), 4.6
        ear_r, muzzle, nose = 14, (50, 68, 15, 11), (50, 63, 6.2, 4.3)
    else:
        ears, head, eyes, eye_r = ((31, 17), (69, 17)), (50, 36, 24), ((41, 33), (59, 33)), 2.9
        ear_r, muzzle, nose = 10, (50, 45, 10, 7.5), (50, 42, 4.2, 2.9)
    for ex, ey in ears:
        _dot(p, ex, ey, ear_r)
    if not head_only:
        _dot(p, 50, 74, 27, 24)        # body
        _dot(p, 33, 93, 11, 7)         # feet
        _dot(p, 67, 93, 11, 7)
        _dot(p, 26, 70, 7.5, 13)       # resting arm
    _dot(p, *head)
    if not head_only:
        p.save()                       # the arm that holds the leash
        p.translate(78, 63)
        p.rotate(-28)
        _dot(p, 0, 0, 13, 7.5)
        p.restore()
    p.setPen(Qt.NoPen)
    p.setBrush(dark)
    for ex, ey in ears:
        _dot(p, ex, ey, ear_r * 0.4)
    p.setBrush(QColor("#dcdcdc"))
    _dot(p, *muzzle)
    p.setBrush(dark)
    _dot(p, *nose)
    if blink:
        p.setPen(QPen(dark, eye_r * 0.7, Qt.SolidLine, Qt.RoundCap))
        for ex, ey in eyes:
            p.drawLine(QPointF(ex - eye_r, ey), QPointF(ex + eye_r, ey))
    else:
        for ex, ey in eyes:
            _dot(p, ex, ey, eye_r)
    p.restore()


BEAR_PAW = (0.89, 0.57)   # where the leash leaves the paw, as a fraction of the bear's box


def icon_pixmap(size=64, tile=True):
    """The bear's head, on a black tile for the app icon."""
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    if tile:
        p.setBrush(QColor(BG))
        p.setPen(QPen(QColor("#3a3a3f"), max(1, size / 32)))
        p.drawRoundedRect(QRectF(1, 1, size - 2, size - 2), size * 0.2, size * 0.2)
    pad = size * (0.12 if tile else 0.0)
    draw_bear(p, pad, pad - size * 0.02, size - 2 * pad, head_only=True)
    p.end()
    return pm


def app_icon():
    ic = QIcon()
    for s in (16, 24, 32, 48, 64, 256):
        ic.addPixmap(icon_pixmap(s))
    return ic


def fade_in(widget, ms=260):
    eff = QGraphicsOpacityEffect(widget)
    widget.setGraphicsEffect(eff)
    anim = QPropertyAnimation(eff, b"opacity", widget)
    anim.setDuration(ms)
    anim.setStartValue(0.0)
    anim.setEndValue(1.0)
    anim.finished.connect(lambda: widget.setGraphicsEffect(None))  # effects slow down repaints
    anim.start()


class Toggle(QAbstractButton):
    """An on/off switch. Works with the keyboard: Tab to it, Space to flip."""

    def __init__(self, checked=False, name=""):
        super().__init__()
        self.setCheckable(True)
        self.setChecked(checked)
        self.setFixedSize(40, 22)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAccessibleName(name)
        self._pos = 1.0 if checked else 0.0
        self._anim = QPropertyAnimation(self, b"pos", self)
        self._anim.setDuration(140)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self.toggled.connect(self._slide)

    def _slide(self, on):
        self._anim.stop()
        self._anim.setEndValue(1.0 if on else 0.0)
        self._anim.start()

    def _get(self):
        return self._pos

    def _set(self, v):
        self._pos = v
        self.update()

    pos = Property(float, _get, _set)

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        on = self.isChecked()
        p.setPen(QPen(QColor(GREEN if self.hasFocus() else (TEXT if on else "#3a3a3f")), 1))
        p.setBrush(QColor(TEXT) if on else QColor(BG))
        p.drawRoundedRect(QRectF(0.5, 0.5, 39, 21), 10.5, 10.5)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(BG) if on else QColor(DIM))
        p.drawEllipse(QRectF(3 + self._pos * 18, 3, 16, 16))


class OptionRow(QWidget):
    """Title, one line of explanation, and a switch."""

    def __init__(self, key, title, desc, checked, on_change):
        super().__init__()
        self.key = key
        self.toggle = Toggle(checked, title)
        self.toggle.toggled.connect(lambda v: on_change(key, v))
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(label(title))
        text.addWidget(label(desc, "dim", wrap=True))
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 10, 4, 10)
        row.addLayout(text, 1)
        row.addSpacing(16)
        row.addWidget(self.toggle, 0, Qt.AlignVCenter)


class Window(QWidget):
    """A frameless black window with its own title strip. Drag it by the strip."""

    def __init__(self, title, width, height, minimize=True):
        super().__init__()
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.Window)
        self.setWindowTitle(title)
        self.setWindowIcon(app_icon())
        self.setFixedSize(width, height)
        self.setObjectName("root")
        self.setAttribute(Qt.WA_StyledBackground)
        self.setStyleSheet(f"#root {{ border: 1px solid {LINE}; }}")
        self.strip = QHBoxLayout()
        self.strip.setContentsMargins(0, 0, 0, 0)
        self.strip.setSpacing(0)
        self.strip.addStretch(1)
        if minimize:
            b = button("\u2013", "chrome", self.showMinimized)
            b.setAccessibleName("Minimize")
            self.strip.addWidget(b)
        b = button("\u2715", "chrome", self.close)
        b.setAccessibleName("Close")
        self.strip.addWidget(b)

    def mousePressEvent(self, e):
        if e.button() == Qt.LeftButton and e.position().y() < 40 and self.windowHandle():
            self.windowHandle().startSystemMove()
