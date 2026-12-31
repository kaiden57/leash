"""Guards the files every stealer has to open: browser passwords, cookies and keys.

How: Windows can audit reads of chosen files. Leash turns that on for exactly
these files, then listens for the audit event (4663), which names the program
that did the reading. Nothing else on the PC is audited, so the cost is nil
until one of these files is opened.
"""
import ctypes
import glob
import os
import re
import subprocess
import threading
import time
from ctypes import wintypes as wt

from .core import log

FILE_SYSTEM_AUDIT = "{0CCE921D-69AE-11D9-BED3-505054503030}"   # the "File System" audit subcategory
PROCESS_AUDIT = "{0CCE922B-69AE-11D9-BED3-505054503030}"       # the "Process Creation" audit subcategory

# Audits reads of everything inside each folder given on stdin, now and later.
FOLDER_SCRIPT = (
    "$sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0');"
    "$rule = New-Object System.Security.AccessControl.FileSystemAuditRule("
    "$sid,'ReadData','ContainerInherit,ObjectInherit','InheritOnly','Success');"
    "foreach ($d in @($input)) { try { $f = New-Object System.IO.DirectoryInfo($d);"
    " $acl = $f.GetAccessControl('Audit'); $acl.%s($rule); $f.SetAccessControl($acl) }"
    " catch { Write-Output ('FAILED ' + $d + ' ' + $_.Exception.Message) } }")


def _powershell(script, paths):
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       input="\n".join(paths).encode("utf-8"), capture_output=True, creationflags=NO_WINDOW)
    return (r.stdout + r.stderr).decode(errors="replace").strip()


def unprotect_folder(path):
    """Take the audit rule off a folder the user no longer wants protected."""
    out = _powershell(FOLDER_SCRIPT % "RemoveAuditRuleAll", [path])
    if out:
        log("protected folders: " + out[:300])
NO_WINDOW = 0x08000000

# Adds "audit successful reads by anyone" to each path given on stdin, and to
# its folder as a rule that new files inherit. Browsers save by writing a new
# file over the old one, which would otherwise drop the rule within minutes.
# Only the audit list changes; who may open the files is untouched.
ARM_SCRIPT = (
    "$paths = @($input);"
    "$sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0');"
    "$rule = New-Object System.Security.AccessControl.FileSystemAuditRule($sid,'ReadData','Success');"
    "$inherit = New-Object System.Security.AccessControl.FileSystemAuditRule("
    "$sid,'ReadData','ObjectInherit','InheritOnly,NoPropagateInherit','Success');"
    "foreach ($d in ($paths | Split-Path | Sort-Object -Unique)) { try {"
    " $f = New-Object System.IO.DirectoryInfo($d);"
    " $acl = $f.GetAccessControl('Audit'); $acl.SetAuditRule($inherit); $f.SetAccessControl($acl) }"
    " catch { Write-Output ('FAILED ' + $d + ' ' + $_.Exception.Message) } }"
    "foreach ($p in $paths) { try { $f = New-Object System.IO.FileInfo($p);"
    " $acl = $f.GetAccessControl('Audit'); $acl.SetAuditRule($rule); $f.SetAccessControl($acl) }"
    " catch { Write-Output ('FAILED ' + $p + ' ' + $_.Exception.Message) } }")


def targets():
    """{file path: what it holds}, for the browsers and apps installed here."""
    local, roam = os.environ.get("LOCALAPPDATA", ""), os.environ.get("APPDATA", "")
    found = {}
    chromium = {"Chrome": (local, r"Google\Chrome\User Data"), "Brave": (local, r"BraveSoftware\Brave-Browser\User Data"),
                "Edge": (local, r"Microsoft\Edge\User Data"), "Vivaldi": (local, r"Vivaldi\User Data"),
                "Opera": (roam, r"Opera Software\Opera Stable"), "Opera GX": (roam, r"Opera Software\Opera GX Stable")}
    for name, (base, sub) in chromium.items():
        root = os.path.join(base, sub)
        found[os.path.join(root, "Local State")] = f"{name} encryption key"
        for profile in [root] + glob.glob(os.path.join(root, "Default")) + glob.glob(os.path.join(root, "Profile *")):
            found[os.path.join(profile, "Login Data")] = f"{name} saved passwords"
            found[os.path.join(profile, "Network", "Cookies")] = f"{name} cookies"
            found[os.path.join(profile, "Web Data")] = f"{name} saved cards and autofill"
    for profile in glob.glob(os.path.join(roam, r"Mozilla\Firefox\Profiles\*")):
        for file, what in (("logins.json", "saved passwords"), ("key4.db", "encryption key"),
                           ("cookies.sqlite", "cookies")):
            found[os.path.join(profile, file)] = "Firefox " + what
    for app in ("discord", "discordcanary", "discordptb"):
        found[os.path.join(roam, app, "Local State")] = "Discord encryption key"
    found[os.path.join(roam, r"Telegram Desktop\tdata\key_datas")] = "Telegram login key"
    for wallet, pattern in (("Exodus", r"Exodus\exodus.wallet\*.seco"), ("Electrum", r"Electrum\wallets\*"),
                            ("Atomic", r"atomic\Local Storage\leveldb\*.ldb")):
        for p in glob.glob(os.path.join(roam, pattern)):
            found[p] = wallet + " crypto wallet"
    return {p: what for p, what in found.items() if os.path.isfile(p)}


def _field(xml, name):
    m = re.search(r"<Data Name=['\"]%s['\"]>([^<]*)</Data>" % name, xml)
    return m.group(1) if m else ""


def parse_start(xml):
    """(pid, program, parent pid, parent program) from a process-creation event, or None."""
    try:
        pid, ppid = int(_field(xml, "NewProcessId"), 16), int(_field(xml, "ProcessId"), 16)
    except ValueError:
        return None
    exe = _field(xml, "NewProcessName")
    return (pid, exe, ppid, _field(xml, "ParentProcessName")) if exe else None


def parse_event(xml):
    """(pid, program path, file path) from an audit event's XML, or None."""
    def field(name):
        return _field(xml, name)
    try:
        pid = int(field("ProcessId"), 16)
    except ValueError:
        return None
    exe, path = field("ProcessName"), field("ObjectName")
    return (pid, exe, path) if exe and path else None


_wevt = ctypes.WinDLL("wevtapi", use_last_error=True)
_CALLBACK = ctypes.WINFUNCTYPE(wt.DWORD, ctypes.c_int, ctypes.c_void_p, wt.HANDLE)
_wevt.EvtSubscribe.restype = wt.HANDLE
_wevt.EvtSubscribe.argtypes = [wt.HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, wt.HANDLE, ctypes.c_void_p,
                               _CALLBACK, wt.DWORD]
_wevt.EvtRender.argtypes = [wt.HANDLE, wt.HANDLE, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                            ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD)]
_wevt.EvtClose.argtypes = [wt.HANDLE]


def render(event):
    """An event handle as XML text."""
    used, props = wt.DWORD(0), wt.DWORD(0)
    size = 16384
    for _ in range(2):
        buf = ctypes.create_unicode_buffer(size // 2)
        if _wevt.EvtRender(None, event, 1, size, buf, ctypes.byref(used), ctypes.byref(props)):
            return buf.value
        size = used.value + 2   # too small: the call said how much it needs
    return ""


def subscribe(channel, query, on_xml, from_start=False):
    """Call on_xml(text) for each matching event. Returns (handle, callback);
    keep both alive, and EvtClose the handle to stop."""
    def deliver(action, _context, event):
        if action == 1:   # EvtSubscribeActionDeliver
            try:
                on_xml(render(event))
            except Exception as e:   # never let an error escape into Windows' thread
                log(f"credential watch: {type(e).__name__}: {e}")
        return 0
    cb = _CALLBACK(deliver)
    handle = _wevt.EvtSubscribe(None, None, channel, query, None, None, cb, 2 if from_start else 1)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    return handle, cb


class CredWatch:
    def __init__(self, on_read=None, on_start=None, on_folder=None, folders=()):
        """on_read(pid, program, what the file holds, file path): a guarded file was opened.
        on_start(pid, program, parent pid, parent program): a program started.
        on_folder(pid, program, folder, file path): a file in a protected folder was opened."""
        self.on_read, self.on_start, self.on_folder = on_read, on_start, on_folder
        self.folders = [f.lower().rstrip("\\") + "\\" for f in folders] if on_folder else []
        self._folder_paths = list(folders) if on_folder else []
        self.files = {}          # lower-case path -> what it holds
        self.handle = self.cb = None
        self._stop = threading.Event()

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self):
        self._stop.set()
        if self.handle:
            _wevt.EvtClose(self.handle)
            self.handle = None

    def _arm(self):
        if self.on_start and not self._armed:
            subprocess.run(["auditpol", "/set", f"/subcategory:{PROCESS_AUDIT}", "/success:enable"],
                           capture_output=True, creationflags=NO_WINDOW)
        if self._folder_paths and not self._armed:
            out = _powershell(FOLDER_SCRIPT % "SetAuditRule", self._folder_paths)
            log(f"protected folders: guarding {len(self._folder_paths)}" + (": " + out[:500] if out else ""))
        if not self.on_read:
            if not self._armed and self._folder_paths:
                subprocess.run(["auditpol", "/set", f"/subcategory:{FILE_SYSTEM_AUDIT}", "/success:enable"],
                               capture_output=True, creationflags=NO_WINDOW)
            self._armed = True
            return
        found = targets()
        new = [p for p in found if p.lower() not in self.files]
        self.files = {p.lower(): what for p, what in found.items()}
        if not new and self._armed:
            return
        self._armed = True
        r = subprocess.run(["auditpol", "/set", f"/subcategory:{FILE_SYSTEM_AUDIT}", "/success:enable"],
                           capture_output=True, creationflags=NO_WINDOW)
        if r.returncode:
            log("credential watch: could not enable file auditing: " + r.stdout.decode(errors="replace").strip())
        # Re-arm everything, not just new files: a browser update can replace a file and drop the audit rule.
        out = _powershell(ARM_SCRIPT, found)
        log(f"credential watch: guarding {len(found)} files" + (": " + out[:500] if out else ""))

    _armed = False

    def _event(self, xml):
        if "<EventID>4688</EventID>" in xml:
            hit = parse_start(xml)
            if hit and self.on_start:
                self.on_start(*hit)
            return
        hit = parse_event(xml)
        if not hit or hit[0] == os.getpid():
            return
        pid, exe, path = hit
        low = path.lower()
        what = self.files.get(low)
        if what:
            self.on_read(pid, exe, what, path)
            return
        for folder in self.folders:
            if low.startswith(folder):
                self.on_folder(pid, exe, folder.rstrip("\\"), path)
                return

    def _run(self):
        try:
            self._arm()
            self.handle, self.cb = subscribe("Security", "*[System[(EventID=4663 or EventID=4688)]]", self._event)
            log("credential watch: listening")
        except Exception as e:
            log(f"credential watch: not running: {type(e).__name__}: {e}")
            return
        last = time.time()
        while not self._stop.wait(30):
            if time.time() - last > 600:   # new browser profiles appear, files get replaced
                last = time.time()
                try:
                    self._armed = False
                    self._arm()
                except Exception as e:
                    log(f"credential watch: re-arm failed: {e}")
