"""Setup: the animated splash, the options, and the install itself. Also uninstall."""
import os
import shutil
import subprocess
import sys
import time
import winreg
import zipfile

from PySide6.QtCore import QEasingCurve, QFile, QPointF, QRectF, Qt, QThread, QTimer, QVariantAnimation, Signal
from PySide6.QtGui import QColor, QFont, QFontMetricsF, QPainter, QPainterPath, QPen, QRadialGradient
from PySide6.QtWidgets import (QApplication, QHBoxLayout, QProgressBar, QScrollArea, QStackedWidget,
                               QVBoxLayout, QWidget)

from . import APP, VERSION
from .core import APP_OPTIONS, DATA_DIR, PROTECTION_OPTIONS, load_settings, save_settings
from .system import (DESKTOP_LNK, INSTALL_DIR, INSTALLED_EXE, NO_WINDOW, START_MENU_LNK,
                     UNINSTALL_KEY, resource, run)
from .theme import BEAR_PAW, DIM, TEXT, OptionRow, Window, app_icon, button, draw_bear, fade_in, label, line

PAYLOAD = resource("payload.zip")


def _phase(t, start, length):
    """0..1 progress of one part of the animation."""
    return min(1.0, max(0.0, (t - start) / length))


class Splash(QWidget):
    """The bear pops in, a leash runs out of its paw and under the word as the
    letters rise, the collar ring closes the line, and the bear blinks."""
    done = Signal()

    def __init__(self):
        super().__init__()
        self.t = 0.0
        self.anim = QVariantAnimation(self, startValue=0.0, endValue=1.0, duration=3600)
        self.anim.valueChanged.connect(self._tick)
        self.anim.finished.connect(lambda: QTimer.singleShot(700, self.done.emit))

    def start(self):
        self.anim.start()

    def _tick(self, v):
        self.t = v
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHints(QPainter.Antialiasing | QPainter.TextAntialiasing)
        t = self.t
        out = QEasingCurve(QEasingCurve.OutCubic).valueForProgress
        back = QEasingCurve(QEasingCurve.OutBack).valueForProgress

        font = QFont("Segoe UI Light", 1)
        font.setPixelSize(76)
        font.setLetterSpacing(QFont.AbsoluteSpacing, 6)
        fm = QFontMetricsF(font)
        widths = [fm.horizontalAdvance(c) for c in APP]
        bear, gap = 150.0, 30.0
        left = (self.width() - (bear + gap + sum(widths))) / 2
        base = self.height() / 2 + 22          # text baseline
        bear_y = base - bear + 46
        line_y = base + 36

        # soft glow behind the bear, so it does not sit flat on the black
        k = out(_phase(t, 0.0, 0.3))
        glow = QRadialGradient(QPointF(left + bear / 2, bear_y + bear / 2), bear * 0.95)
        glow.setColorAt(0, QColor(255, 255, 255, int(26 * k)))
        glow.setColorAt(1, QColor(255, 255, 255, 0))
        p.fillRect(self.rect(), glow)

        # the bear: fades in and settles with a small overshoot
        if k > 0:
            scale = 0.7 + 0.3 * back(_phase(t, 0.0, 0.3))
            p.save()
            p.setOpacity(k)
            p.translate(left + bear / 2, bear_y + bear / 2)
            p.scale(scale, scale)
            draw_bear(p, -bear / 2, -bear / 2, bear, blink=0.86 < t < 0.90)
            p.restore()

        # the word
        p.setFont(font)
        x = word_left = left + bear + gap
        for i, ch in enumerate(APP):
            k = out(_phase(t, 0.30 + i * 0.07, 0.26))
            c = QColor(TEXT)
            c.setAlphaF(k)
            p.setPen(c)
            p.drawText(QRectF(x, base - 96 + (1 - k) * 26, widths[i] + 8, 116),
                       Qt.AlignLeft | Qt.AlignBottom, ch)
            x += widths[i]
        word_right = x - 6

        # the leash: out of the paw, down in a curve, then along under the word
        k = out(_phase(t, 0.24, 0.5))
        if k > 0:
            paw = QPointF(left + bear * BEAR_PAW[0], bear_y + bear * BEAR_PAW[1])
            path = QPainterPath(paw)
            path.cubicTo(QPointF(paw.x() + 26, paw.y() + 8), QPointF(word_left - 22, line_y),
                         QPointF(word_left + 10, line_y))
            path.lineTo(word_right, line_y)
            steps = max(2, int(90 * k))
            drawn = QPainterPath(paw)
            for i in range(1, steps + 1):
                drawn.lineTo(path.pointAtPercent(k * i / steps))
            p.setBrush(Qt.NoBrush)
            p.setPen(QPen(QColor(TEXT), 2.0, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
            p.drawPath(drawn)
            ring = back(_phase(t, 0.72, 0.12))         # the collar snaps onto the end
            if ring > 0:
                r = 8 * ring
                p.drawEllipse(QPointF(word_right + 4 + 8, line_y), r, r)

        k = _phase(t, 0.82, 0.18)
        if k > 0:
            small = QFont("Segoe UI", 1)
            small.setPixelSize(12)
            small.setLetterSpacing(QFont.AbsoluteSpacing, 4)
            p.setFont(small)
            c = QColor(DIM)
            c.setAlphaF(k)
            p.setPen(c)
            p.drawText(QRectF(word_left + 2, line_y + 20, 400, 22), Qt.AlignLeft, "KEEPS YOUR DATA ON A LEASH")


class InstallJob(QThread):
    progress = Signal(int, str)
    failed = Signal(str)

    def __init__(self, options):
        super().__init__()
        self.options = options

    def run(self):
        try:
            self._install()
        except Exception as e:
            self.failed.emit(f"{type(e).__name__}: {e}")

    def _install(self):
        o = self.options
        self.progress.emit(4, "Stopping the running copy")
        run(["taskkill", "/F", "/IM", APP + ".exe", "/FI", f"PID ne {os.getpid()}"])
        run(["sc", "stop", "WinDivert"])   # an earlier copy's driver keeps its .sys file locked
        time.sleep(1.0)

        with zipfile.ZipFile(PAYLOAD) as z:
            names = z.namelist()
            for i, name in enumerate(names):
                try:
                    z.extract(name, INSTALL_DIR)
                except PermissionError:
                    # Still in use. Windows lets a locked file be renamed, so move
                    # it aside and write the new one; the old copy goes next time.
                    target = os.path.join(INSTALL_DIR, name)
                    aside = target + ".old"
                    if os.path.exists(aside):
                        os.remove(aside)
                    os.replace(target, aside)
                    z.extract(name, INSTALL_DIR)
                if i % 20 == 0:
                    self.progress.emit(8 + int(72 * i / len(names)), "Copying files")

        self.progress.emit(84, "Saving your choices")
        settings = load_settings()
        settings.update({k: v for k, v in o.items() if k in settings})
        save_settings(settings)

        self.progress.emit(88, "Creating shortcuts")
        for lnk, wanted in ((START_MENU_LNK, True), (DESKTOP_LNK, o.get("desktop"))):
            if os.path.exists(lnk):
                os.remove(lnk)
            if wanted:
                QFile.link(INSTALLED_EXE, lnk)

        self.progress.emit(92, "Adding Leash to installed apps")
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0,
                                winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as k:
            for name, value in (("DisplayName", APP), ("DisplayVersion", VERSION), ("Publisher", APP),
                                ("InstallLocation", INSTALL_DIR), ("DisplayIcon", INSTALLED_EXE),
                                ("UninstallString", f'"{INSTALLED_EXE}" --uninstall')):
                winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)
            winreg.SetValueEx(k, "NoModify", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "NoRepair", 0, winreg.REG_DWORD, 1)

        self.progress.emit(96, "Setting up startup")
        if o.get("autostart"):
            run(["schtasks", "/Create", "/F", "/TN", APP, "/SC", "ONLOGON", "/RL", "HIGHEST",
                 "/TR", f'"{INSTALLED_EXE}" --tray'])
        else:
            run(["schtasks", "/Delete", "/F", "/TN", APP])
        self.progress.emit(100, "Done")


class Installer(Window):
    def __init__(self, dry=False):
        super().__init__(APP + " Setup", 700, 500, minimize=False)
        self.dry = dry   # dry: walk the screens without touching the system
        self.options = {k: v for k, v in load_settings().items()}
        self.options["desktop"] = True
        self.job = None

        self.stack = QStackedWidget()
        self.splash = Splash()
        self.splash.done.connect(lambda: self.go(1))
        for w in (self.splash, self._options_page(), self._progress_page(), self._done_page()):
            self.stack.addWidget(w)
        root = QVBoxLayout(self)
        root.setContentsMargins(1, 1, 1, 1)
        root.setSpacing(0)
        root.addLayout(self.strip)
        root.addWidget(self.stack, 1)
        self.splash.start()

    def go(self, i):
        self.stack.setCurrentIndex(i)
        fade_in(self.stack.currentWidget())

    def _options_page(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(34, 0, 34, 24)
        lay.setSpacing(8)
        lay.addWidget(label("Set up Leash", "h1"))
        lay.addWidget(label("Choose what Leash blocks and how it runs. You can change all of it later in Settings.",
                            "dim", wrap=True))
        inner = QWidget()
        col = QVBoxLayout(inner)
        col.setContentsMargins(0, 0, 10, 0)
        col.setSpacing(0)
        extra = [("desktop", "Desktop shortcut", "Put a Leash icon on the desktop.")]
        for heading, options in (("BLOCK", PROTECTION_OPTIONS), ("APP", APP_OPTIONS + extra)):
            col.addSpacing(10)
            col.addWidget(label(heading, "h2"))
            for key, title, desc in options:
                col.addWidget(OptionRow(key, title, desc, bool(self.options.get(key)), self.options.__setitem__))
                col.addWidget(line())
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(inner)
        lay.addWidget(scroll, 1)
        foot = QHBoxLayout()
        foot.addWidget(label("Installs to " + INSTALL_DIR, "dim"), 1)
        self.install_btn = button("Install", None, self.install)
        self.install_btn.setDefault(True)
        foot.addWidget(self.install_btn)
        lay.addSpacing(6)
        lay.addLayout(foot)
        return w

    def _progress_page(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(90, 0, 90, 60)
        lay.addStretch(1)
        lay.addWidget(label("Installing Leash", "h1"), 0, Qt.AlignHCenter)
        self.step = label("Getting ready", "dim")
        lay.addWidget(self.step, 0, Qt.AlignHCenter)
        lay.addSpacing(18)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        lay.addWidget(self.bar)
        lay.addStretch(1)
        return w

    def _done_page(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(90, 0, 90, 60)
        lay.addStretch(1)
        self.done_title = label("Leash is installed.", "h1")
        self.done_text = label("Open it now, or find it in the Start menu and the tray.", "dim", wrap=True)
        self.done_text.setAlignment(Qt.AlignHCenter)
        lay.addWidget(self.done_title, 0, Qt.AlignHCenter)
        lay.addWidget(self.done_text)
        lay.addSpacing(20)
        row = QHBoxLayout()
        row.addStretch(1)
        self.open_btn = button("Open Leash", None, self.launch)
        row.addWidget(self.open_btn)
        row.addWidget(button("Close", "ghost", self.close))
        row.addStretch(1)
        lay.addLayout(row)
        lay.addStretch(1)
        return w

    def install(self):
        self.go(2)
        if self.dry:
            return
        if not os.path.exists(PAYLOAD):
            return self._failed("This setup file has no app inside it. Build it with build.py.")
        self.job = InstallJob(dict(self.options))
        self.job.progress.connect(self._progress)
        self.job.failed.connect(self._failed)
        self.job.start()

    def _progress(self, pct, text):
        self.bar.setValue(pct)
        self.step.setText(text)
        if pct >= 100:
            QTimer.singleShot(400, lambda: self.go(3))

    def _failed(self, message):
        self.done_title.setText("Leash could not be installed.")
        self.done_text.setText(message)
        self.open_btn.hide()
        self.go(3)

    def launch(self):
        subprocess.Popen([INSTALLED_EXE], cwd=INSTALL_DIR)
        self.close()

    def closeEvent(self, e):
        if self.job and self.job.isRunning():   # never quit halfway through copying files
            e.ignore()


class Uninstaller(Window):
    def __init__(self):
        super().__init__("Uninstall " + APP, 460, 220, minimize=False)
        self.title = label("Remove Leash?", "h1")
        self.text = label("This removes Leash, its settings and everything it has learned. "
                          "Your connections will no longer be checked.", "dim", wrap=True)
        self.yes = button("Uninstall", None, self.remove)
        self.no = button("Cancel", "ghost", self.close)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(self.no)
        row.addWidget(self.yes)
        body = QVBoxLayout()
        body.setContentsMargins(28, 0, 28, 22)
        body.addWidget(self.title)
        body.addWidget(self.text, 1)
        body.addLayout(row)
        root = QVBoxLayout(self)
        root.setContentsMargins(1, 1, 1, 1)
        root.addLayout(self.strip)
        root.addLayout(body, 1)

    def remove(self):
        run(["taskkill", "/F", "/IM", APP + ".exe", "/FI", f"PID ne {os.getpid()}"])
        run(["schtasks", "/Delete", "/F", "/TN", APP])
        run(["sc", "stop", "WinDivert"])     # the capture driver Leash loaded
        run(["sc", "delete", "WinDivert"])
        run(["auditpol", "/set", "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}", "/success:disable"])
        for path in (START_MENU_LNK, DESKTOP_LNK):
            if os.path.exists(path):
                os.remove(path)
        try:
            winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, winreg.KEY_WOW64_64KEY)
        except OSError:
            pass
        shutil.rmtree(DATA_DIR, ignore_errors=True)
        # This exe cannot delete its own folder while running, so a detached
        # command does it a moment after we exit.
        if os.path.normcase(os.path.dirname(sys.executable)) == os.path.normcase(INSTALL_DIR):
            subprocess.Popen(f'cmd /c ping -n 3 127.0.0.1 >nul & rmdir /s /q "{INSTALL_DIR}"',
                             creationflags=NO_WINDOW, cwd=os.environ.get("SystemRoot", "C:\\"))
        self.title.setText("Leash has been removed.")
        self.text.setText("")
        self.yes.hide()
        self.no.setText("Close")


def run_window(cls, argv):
    app = QApplication.instance() or QApplication(argv)
    app.setWindowIcon(app_icon())
    win = cls()
    win.show()
    return app.exec()
