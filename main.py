"""Leash entry point. One program, four jobs: the app, setup, uninstall, self-test."""
import os
import sys


def main(argv):
    if "--selftest" in argv:
        # A windowed exe has no console, so the result goes to a file when one is named.
        from leash.selftest import run
        out = argv[argv.index("--selftest") + 1:]
        try:
            result = run()
        except Exception as e:
            result = f"selftest FAILED: {type(e).__name__}: {e}"
        if out:
            with open(out[0], "w", encoding="utf-8") as f:
                f.write(result)
        elif sys.stdout:
            print(result)
        return 0 if result == "selftest ok" else 1

    if "--check" in argv:   # build check: does this exe start, and is its payload intact?
        import zipfile
        from leash import installer
        note = "no payload"
        if os.path.exists(installer.PAYLOAD):
            with zipfile.ZipFile(installer.PAYLOAD) as z:
                bad = z.testzip()
                note = f"payload {len(z.namelist())} files, {'CORRUPT ' + bad if bad else 'intact'}"
        with open(argv[argv.index("--check") + 1], "w", encoding="utf-8") as f:
            f.write("ok, " + note)
        return 0

    if "--shots" in argv:   # development: render every screen to PNG files
        from leash.shots import run
        return run(argv[argv.index("--shots") + 1])

    from PySide6.QtWidgets import QApplication
    from leash.system import is_admin, relaunch_as_admin, resource
    from leash.theme import QSS

    # Everything below changes the system or captures packets, so it needs admin.
    if not is_admin() and "--demo" not in argv:
        relaunch_as_admin()
        return 0

    app = QApplication(argv)
    app.setStyleSheet(QSS)

    from leash import installer
    if "--uninstall" in argv:
        return installer.run_window(installer.Uninstaller, argv)
    if os.path.exists(resource("payload.zip")) or "--setup" in argv:
        return installer.run_window(installer.Installer, argv)

    from leash import app as ui
    from leash.core import Store, load_settings
    from leash.engine import Engine
    store, settings = Store(), load_settings()
    return ui.run(argv, store, settings, Engine(store, settings))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
