"""Development tool: draw every screen with sample data and save PNGs.
Run: python main.py --shots <folder>. Touches nothing on the system."""
import os
import tempfile
import time


def run(out):
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication
    from .app import Dashboard, Toast
    from .core import DEFAULT_SETTINGS, Store, Trust, decide, suspicion
    from .engine import Engine
    from .installer import Installer, Uninstaller
    from .theme import QSS

    app = QApplication([])
    app.setStyleSheet(QSS)
    os.makedirs(out, exist_ok=True)

    def settle(ms=450):
        end = time.time() + ms / 1000
        while time.time() < end:
            app.processEvents()

    def snap(widget, name):
        settle()
        widget.grab().save(os.path.join(out, name + ".png"))

    settings = dict(DEFAULT_SETTINGS, strict=True)
    store = Store(os.path.join(tempfile.mkdtemp(), "state.json"))
    sample = [
        (r"C:\Users\you\AppData\Local\Temp\free_nitro.exe", "discord.com", Trust(False, "", False), 14),
        (r"C:\Users\you\Downloads\cheat_loader.exe", "api.telegram.org", Trust(False, "", False), 3),
        (r"C:\Users\you\AppData\Roaming\svhost.exe", "gofile.io", Trust(False, "", False), 2),
        (r"C:\Windows\System32\curl.exe", "pastebin.com", Trust(True, "Microsoft Corporation", True), 1),
        (r"C:\Users\you\Desktop\indie_game.exe", "203.0.113.50", Trust(False, "", False), 5),
        (r"C:\Users\you\AppData\Local\Discord\app-1.0\Discord.exe", "discord.com", Trust(True, "Discord Inc.", False), 212),
        (r"C:\Program Files\Google\Chrome\Application\chrome.exe", "pastebin.com", Trust(True, "Google LLC", False), 9),
        (r"C:\Program Files\Epic Games\Launcher\EpicGamesLauncher.exe", "epicgames.com", Trust(True, "Epic Games Inc.", False), 480),
        (r"C:\Program Files\Steam\steam.exe", "steampowered.com", Trust(True, "Valve Corp.", False), 1260),
    ]
    for exe, host, trust, n in sample:
        v = decide(settings, {}, exe, host, trust)
        for _ in range(n):
            row, _new = store.record(exe, host, 443, v, trust)
    engine = Engine(store, settings)
    engine.running = True
    for exe, host, trust, n in sample[:3]:
        store.flag_threat(exe, host, decide(settings, {}, exe, host, trust).reason, suspicion(exe, trust), True)
    store.flag_threat(sample[0][0], "Brave saved passwords", r"C:\Users\you\AppData\Local\BraveSoftware\Login Data",
                      ["Opened Brave saved passwords without being the browser"], True, kind="files",
                      chain=["explorer.exe", "chrome.exe", "free_nitro.exe"])
    store.flag_threat(sample[1][0], "Calls 185.220.101.4 every 30 seconds", "",
                      ["Contacts one server on a fixed timer"], False, kind="acts")
    store.set_folder(r"C:\Users\you\Documents", True)
    store.update_threat(sample[0][0], defender="THREAT FOUND")
    store.update_threat(sample[1][0], defender="No threat found")
    store.sites.update({"sketchy-giveaway.net": time.time() - 4000, "free-robux-now.com": time.time() - 90000})
    phish = decide(settings, {}, sample[6][0], "login-verify.vercel.app", sample[6][2], feed={"login-verify.vercel.app"})
    store.record(sample[6][0], "login-verify.vercel.app", 443, phish, sample[6][2])

    win = Dashboard(store, settings, engine)
    win.setAttribute(Qt.WA_DontShowOnScreen)   # real fonts, but nothing appears on the desktop
    win.show()
    for i, name in enumerate(("1_overview", "2_activity", "2b_threats", "2c_blocklist", "2e_folders", "3_programs", "4_settings")):
        win.nav.button(i).setChecked(True)
        win._go(i)
        snap(win, name)

    from .app import ReportWindow
    from .core import threat_report
    rep = ReportWindow("Report free_nitro.exe", threat_report(store.extras()[1][0]), [("Microsoft", "")])
    rep.setAttribute(Qt.WA_DontShowOnScreen)
    rep.show()
    snap(rep, "2d_report")
    toast = Toast(lambda row: None)
    toast.setAttribute(Qt.WA_DontShowOnScreen)
    toast.show_block(store.snapshot()[0][0])
    snap(toast, "5_popup")

    toast.show_block({"exe": "", "name": "sketchy-giveaway.net", "host": "blocked",
                      "reason": "It is on your blocklist. Unblock it if you want to open it."},
                     "THIS SITE IS BLOCKED BY LEASH", "Unblock", lambda r: None)
    snap(toast, "5b_popup_site")
    from .blockpage import render
    with open(os.path.join(out, "block_page.html"), "w", encoding="utf-8") as f:
        f.write(render("site", "sketchy-giveaway.net", "#"))
    setup = Installer(dry=True)
    setup.splash.anim.stop()
    setup.setAttribute(Qt.WA_DontShowOnScreen)
    setup.show()
    for t in (0.15, 0.45, 0.88, 1.0):
        setup.splash._tick(t)
        snap(setup, f"6_setup_splash_{int(t * 100)}")
    setup.go(1)
    snap(setup, "7_setup_options")
    setup.go(2)
    setup._progress(62, "Copying files")
    snap(setup, "8_setup_progress")
    setup.go(3)
    snap(setup, "9_setup_done")
    from .theme import icon_pixmap
    for size in (256, 32, 16):
        icon_pixmap(size).save(os.path.join(out, f"icon_{size}.png"))
    un = Uninstaller()
    un.setAttribute(Qt.WA_DontShowOnScreen)
    un.show()
    snap(un, "10_uninstall")
    return 0
