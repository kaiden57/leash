"""Windows chores: admin rights, startup task, priority, install paths."""
import ctypes
import os
import subprocess
import sys

from . import APP

FROZEN = getattr(sys, "frozen", False)
INSTALL_DIR = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), APP)
INSTALLED_EXE = os.path.join(INSTALL_DIR, APP + ".exe")
START_MENU_LNK = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                              r"Microsoft\Windows\Start Menu\Programs", APP + ".lnk")
DESKTOP_LNK = os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"), "Desktop", APP + ".lnk")
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall" + "\\" + APP
NO_WINDOW = 0x08000000


def resource(name):
    """A file bundled into the exe (or sitting in assets/ when run from source)."""
    base = getattr(sys, "_MEIPASS", os.path.join(os.path.dirname(os.path.dirname(__file__)), "assets"))
    return os.path.join(base, name)


def run(cmd):
    return subprocess.run(cmd, capture_output=True, creationflags=NO_WINDOW)


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def relaunch_as_admin():
    """Ask Windows for admin rights by starting this program again. True if it started."""
    args = sys.argv[1:] if FROZEN else [os.path.abspath(sys.argv[0])] + sys.argv[1:]
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable,
                                             subprocess.list2cmdline(args), None, 1)
    return rc > 32


def set_autostart(enabled):
    """A logon task with highest privileges: starts elevated with no UAC prompt."""
    if not FROZEN:
        return   # never register a task that points at a development checkout
    if enabled:
        run(["schtasks", "/Create", "/F", "/TN", APP, "/SC", "ONLOGON", "/RL", "HIGHEST",
             "/TR", f'"{sys.executable}" --tray'])
    else:
        run(["schtasks", "/Delete", "/F", "/TN", APP])


def set_priority(high):
    import psutil
    try:
        psutil.Process().nice(psutil.HIGH_PRIORITY_CLASS if high else psutil.NORMAL_PRIORITY_CLASS)
    except psutil.Error:
        pass
