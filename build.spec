# Builds the app folder, zips it, then wraps the zip in a one-file Setup exe.
# Run through build.py, which draws the icon first.
import shutil

from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs

# Qt ships far more than a widgets app needs. None of these are used by Leash.
DROP = ("opengl32sw", "translations", "qt6svg", "qsvg", "qdirect2d", "qminimal", "qoffscreen",
        "qtuiotouch", "qopensslbackend", "libcrypto-3-x64", "libssl-3-x64",
        "qgif", "qicns", "qjpeg", "qtga", "qtiff", "qwbmp", "qwebp")


def slim(toc):
    return [e for e in toc if not any(d in e[0].lower() for d in DROP)]


def analyse(excludes, binaries=(), datas=()):
    a = Analysis(["main.py"], binaries=list(binaries), datas=list(datas),
                 excludes=["tkinter", "pydivert.tests", *excludes])
    a.binaries, a.datas = slim(a.binaries), slim(a.datas)
    return a, PYZ(a.pure)


a, pyz = analyse([], collect_dynamic_libs("pydivert"), collect_data_files("pydivert"))
exe = EXE(pyz, a.scripts, exclude_binaries=True, name="Leash", console=False, icon="assets/leash.ico")
COLLECT(exe, a.binaries, a.datas, name="Leash")
shutil.make_archive("build/payload", "zip", "dist/Leash")

s, spyz = analyse(["pydivert", "psutil"], datas=[("build/payload.zip", ".")])
EXE(spyz, s.scripts, s.binaries, s.datas, name="Leash-Setup", console=False, icon="assets/leash.ico")
