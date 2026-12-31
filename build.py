"""Builds dist/Leash-Setup.exe. Run from the Leash folder: .venv/Scripts/python build.py"""
import os
import subprocess
import sys

os.chdir(os.path.dirname(os.path.abspath(__file__)))

# The icon is drawn by the same code the app uses.
from PySide6.QtGui import QGuiApplication
from leash.theme import icon_pixmap

app = QGuiApplication([])
os.makedirs("assets", exist_ok=True)
os.makedirs("build", exist_ok=True)
assert icon_pixmap(256).save("assets/leash.ico"), "could not write the icon"

subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "build.spec"], check=True)
# The harmless fake stealer used to prove the defences work. Unsigned on purpose.
subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--onefile", "--console",
                "--name", "LeashTest", "--specpath", "build", "tools/leash_test.py"], check=True)
print(f"\nBuilt dist/Leash-Setup.exe ({os.path.getsize('dist/Leash-Setup.exe') / 1e6:.0f} MB)")
