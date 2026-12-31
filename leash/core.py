"""Settings, rules, verdicts and the activity store. No Qt and no driver, so it is all testable."""
import json
import os
import struct
import threading
import time
from collections import namedtuple
from urllib.parse import urlsplit

from . import APP

DATA_DIR = os.environ.get("LEASH_DATA") or os.path.join(
    os.environ.get("PROGRAMDATA", r"C:\ProgramData"), APP)
SETTINGS_PATH = os.path.join(DATA_DIR, "settings.json")
STATE_PATH = os.path.join(DATA_DIR, "state.json")
FEED_PATH = os.path.join(DATA_DIR, "feed.txt")
FEED_URL = "https://openphish.com/feed.txt"   # community list of live phishing pages

# Each category is a set of hosts malware uses to get data out. "owners" are
# publishers whose signed programs may always talk to those hosts.
CATEGORIES = {
    "discord": {
        "title": "Discord webhooks",
        "desc": "Stops programs other than Discord and your browser from reaching Discord.",
        "hosts": ["discord.com", "discordapp.com", "discord.gg"],
        "owners": ["discord"],
    },
    "telegram": {
        "title": "Telegram bots",
        "desc": "Stops programs other than Telegram and your browser from reaching the Telegram bot API.",
        "hosts": ["api.telegram.org"],
        "owners": ["telegram"],
    },
    "paste": {
        "title": "Paste sites",
        "desc": "Pastebin and similar sites, often used to fetch commands or dump stolen text.",
        "hosts": ["pastebin.com", "hastebin.com", "paste.ee", "rentry.co", "pastes.io",
                  "controlc.com", "ghostbin.com", "dpaste.com"],
        "owners": [],
    },
    "filedrop": {
        "title": "Anonymous file hosts",
        "desc": "Upload sites that need no account, used to carry off stolen files.",
        "hosts": ["gofile.io", "anonfiles.com", "transfer.sh", "file.io", "catbox.moe",
                  "0x0.st", "bashupload.com", "temp.sh", "pixeldrain.com"],
        "owners": [],
    },
    "tunnels": {
        "title": "Tunnels and request catchers",
        "desc": "ngrok, Cloudflare quick tunnels and webhook catchers that hide a remote-control server.",
        "hosts": ["ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "loca.lt",
                  "serveo.net", "portmap.io", "playit.gg", "webhook.site", "pipedream.net",
                  "requestcatcher.com", "interact.sh", "oast.fun"],
        "owners": [],
    },
}

# (settings key, title, description), in the order the installer and Settings show them.
PROTECTION_OPTIONS = [("block_" + k, c["title"], c["desc"]) for k, c in CATEGORIES.items()] + [
    ("block_feed", "Known phishing sites",
     "Blocks sites on the OpenPhish list for every program, browsers included. Updated every few hours."),
    ("quarantine", "Freeze and cut off suspected malware",
     "A program caught acting like a stealer is frozen and loses all internet access until you decide."),
    ("defender", "Scan suspects with Microsoft Defender",
     "Asks Defender to scan a suspected program's file and shows its verdict."),
    ("lockdown", "Lock down risky downloads",
     "An unsigned program running from Downloads, Temp or AppData cannot go online until you allow it."),
    ("block_bare_ip", "Block raw IP addresses for unsigned programs",
     "Stops an unsigned program connecting to a bare IP address with no site name, a sign of a control server."),
    ("watch_creds", "Guard saved passwords",
     "Freezes any program other than your browser that opens saved passwords, cookies or Discord's key."),
    ("watch_procs", "Watch how programs are started",
     "Freezes a script that was started by a document app such as Word, a common way malware gets in."),
    ("watch_startup", "Watch startup entries",
     "Flags an unsigned program or a script that sets itself to run every time Windows starts."),
    ("watch_beacons", "Spot beaconing",
     "Flags an unsigned program that calls the same server on a fixed timer, as remote-control malware does."),
    ("strict", "Block unsigned programs",
     "Strict mode. A program with no verified publisher cannot go online until you allow it."),
]
APP_OPTIONS = [
    ("notify", "Show a popup when something is blocked", "A small card in the corner with an Allow button."),
    ("block_page", "Open a block page in the browser",
     "When your browser hits a blocked site, a tab opens saying it is blocked by Leash, with an Unblock button."),
    ("autostart", "Start with Windows", "Leash starts in the tray when you sign in."),
    ("high_priority", "High priority", "Gives Leash more CPU priority so its checks never wait."),
]
DEFAULT_SETTINGS = {k: True for k, _, _ in PROTECTION_OPTIONS + APP_OPTIONS}
DEFAULT_SETTINGS.update(strict=False, paused=False)

# Browser file name -> text its publisher's name must contain.
BROWSERS = {
    "chrome.exe": "google", "msedge.exe": "microsoft", "firefox.exe": "mozilla",
    "brave.exe": "brave", "opera.exe": "opera", "vivaldi.exe": "vivaldi",
}

# Programs that run other people's code. Signed by their vendor, but a stealer
# script runs inside them, so their signature says nothing about what they do.
INTERPRETERS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "python.exe", "pythonw.exe", "node.exe", "rundll32.exe", "regsvr32.exe",
                "certutil.exe", "curl.exe", "bitsadmin.exe"}

# Apps that open documents. One of these starting a script host is how macro malware begins.
DOC_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe",
            "acrord32.exe", "acrobat.exe"}

Trust = namedtuple("Trust", "signed publisher system")
Verdict = namedtuple("Verdict", "action category reason")
UNKNOWN = Trust(False, "", False)


LOG_PATH = os.path.join(DATA_DIR, "leash.log")


def log(message):
    """One line in leash.log, for things that go wrong where no one is watching."""
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 1_000_000:
            os.replace(LOG_PATH, LOG_PATH + ".old")
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S  ") + message + "\n")
    except OSError:
        pass


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)  # atomic, so a crash never leaves half a file


def load_settings():
    s = dict(DEFAULT_SETTINGS)
    saved = load_json(SETTINGS_PATH, {})
    s.update({k: v for k, v in saved.items() if k in s})
    return s


def save_settings(s):
    save_json(SETTINGS_PATH, s)


def host_in(host, hosts):
    return any(host == h or host.endswith("." + h) for h in hosts)


def category_of(host):
    host = (host or "").lower().rstrip(".")
    for key, cat in CATEGORIES.items():
        if host_in(host, cat["hosts"]):
            return key
    return None


def is_browser(exe, trust):
    want = BROWSERS.get(os.path.basename(exe).lower())
    return bool(want and trust.signed and want in trust.publisher.lower())


def clean_host(text):
    """The host name in whatever the user typed or a feed listed: a link, a
    bare domain, with or without a path. None if there is no usable name."""
    text = (text or "").strip().lower()
    if not text:
        return None
    host = urlsplit(text if "//" in text else "//" + text).hostname or ""
    host = host.rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    ok = "." in host and all(part and all(c.isalnum() or c == "-" for c in part) for part in host.split("."))
    return host if ok else None


def parse_feed(text):
    """Hosts from a list of phishing URLs. A page on a shared host (a link
    shortener, a two-part domain with a path) is skipped: blocking the whole
    host would block everyone else's pages on it too."""
    hosts = set()
    for line in text.splitlines():
        host = clean_host(line)
        if not host:
            continue
        path = urlsplit(line.strip()).path.strip("/")
        if host.count(".") >= 2 or not path:
            hosts.add(host)
    return hosts


def risky_location(exe):
    """Where most malware is run from, as a phrase, or None."""
    low = exe.lower()
    for mark, text in (("\\appdata\\local\\temp\\", "the Temp folder"), ("\\appdata\\", "AppData"),
                       ("\\downloads\\", "Downloads")):
        if mark in low:
            return text
    return None


def beacon_interval(times):
    """Seconds between calls when they come on a fixed timer, else None. Needs
    six calls, at least 5 s apart, each gap within 10% of the middle one."""
    if len(times) < 6:
        return None
    gaps = sorted(b - a for a, b in zip(times, times[1:]))
    mid = gaps[len(gaps) // 2]
    if mid < 5 or gaps[0] < mid * 0.9 or gaps[-1] > mid * 1.1:
        return None
    return round(mid)


def startup_target(command):
    """The program a startup entry runs, from its command line. '' if unclear."""
    command = os.path.expandvars(command.strip())
    if command.startswith('"'):
        return command[1:].split('"', 1)[0]
    low = command.lower()
    for ext in (".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".scr", ".com"):
        at = low.find(ext + " ")
        if at < 0 and low.endswith(ext):
            at = len(low) - len(ext)
        if at >= 0:
            return command[:at + len(ext)]
    return ""


SCRIPT_TYPES = (".bat", ".cmd", ".vbs", ".js", ".ps1", ".scr", ".com", ".hta", ".wsf")


def suspicion(exe, trust):
    """Why a program looks like malware, as short reasons. Empty for signed software."""
    if trust.signed or trust.system:
        return []
    why = ["No publisher signature"]
    where = risky_location(exe)
    if where:
        why.append("Runs from " + where)
    return why


def decide(settings, rules, exe, host, trust, sites=(), feed=(), bare=False):
    """The whole policy. Returns a Verdict; action is 'allow' or 'block'."""
    if sites and host_in((host or "").lower(), sites):
        return Verdict("block", "site", "On your blocklist")
    rule = rules.get(exe.lower())
    if rule == "allow":
        return Verdict("allow", "user", "You allowed this program")
    if rule == "block":
        return Verdict("block", "user", "You blocked this program")
    if rule == "cut":
        return Verdict("block", "cut", "Cut off: suspected malware")

    name = (host or "").lower()
    if feed and settings.get("block_feed") and (name in feed or name.removeprefix("www.") in feed):
        return Verdict("block", "feed", "Listed by OpenPhish as a live phishing site")

    key = category_of(host)
    if key and settings.get("block_" + key):
        cat = CATEGORIES[key]
        pub = trust.publisher.lower()
        if is_browser(exe, trust) or (trust.signed and any(o in pub for o in cat["owners"])):
            return Verdict("allow", key, "Trusted app for this service")
        return Verdict("block", key, cat["title"] + ": not a trusted app for this")

    if not (trust.signed or trust.system):
        if settings.get("strict"):
            return Verdict("block", "unsigned", "Unsigned program with no verified publisher")
        where = risky_location(exe)
        if where and settings.get("lockdown"):
            return Verdict("block", "lockdown", f"Unsigned program running from {where}")
        if bare and settings.get("block_bare_ip"):   # bare: a public IP address with no site name
            return Verdict("block", "bareip", "Unsigned program calling a raw IP address")
    return Verdict("allow", "", "")


# ---- reading the destination name out of the first packet -----------------

def sni_from_client_hello(data):
    """Server name from a TLS ClientHello, or None. Tolerates a hello cut off by
    the packet boundary: it reads as far as the bytes go."""
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 43                                   # record(5) + handshake(4) + version(2) + random(32)
        p += 1 + data[p]                         # session id
        p += 2 + struct.unpack_from(">H", data, p)[0]   # cipher suites
        p += 1 + data[p]                         # compression methods
        end = min(len(data), p + 2 + struct.unpack_from(">H", data, p)[0])
        p += 2
        while p + 4 <= end:
            etype, elen = struct.unpack_from(">HH", data, p)
            p += 4
            if etype == 0:                       # server_name
                n = struct.unpack_from(">H", data, p + 3)[0]
                name = bytes(data[p + 5:p + 5 + n])
                return name.decode("ascii").lower() if len(name) == n else None
            p += elen
    except (IndexError, struct.error, UnicodeDecodeError):
        pass
    return None


def host_from_http(data):
    """Host header from a plain HTTP request, or None."""
    head = bytes(data[:2048]).lower()
    i = head.find(b"\r\nhost:")
    if i < 0:
        return None
    line = head[i + 7:head.find(b"\r\n", i + 7)].strip()
    try:
        return line.decode("ascii").rsplit(":", 1)[0] if line.count(b":") == 1 else line.decode("ascii")
    except UnicodeDecodeError:
        return None


def dns_answers(data):
    """(queried name, [ip bytes, ...]) from a DNS response, or (None, [])."""
    try:
        qd, an = struct.unpack_from(">HH", data, 4)
        p, labels = 12, []
        while data[p]:
            labels.append(bytes(data[p + 1:p + 1 + data[p]]).decode("ascii"))
            p += 1 + data[p]
        p += 5                                   # root label + qtype + qclass
        if qd != 1:
            return None, []
        ips = []
        for _ in range(an):
            while data[p] and data[p] < 0xC0:    # skip an uncompressed name
                p += 1 + data[p]
            p += 2 if data[p] >= 0xC0 else 1
            rtype, _, _, rlen = struct.unpack_from(">HHIH", data, p)
            p += 10
            if rtype in (1, 28) and rlen in (4, 16):
                ips.append(bytes(data[p:p + rlen]))
            p += rlen
        return ".".join(labels).lower(), ips
    except (IndexError, struct.error, UnicodeDecodeError):
        return None, []


# ---- activity store --------------------------------------------------------

class Store:
    """What Leash has seen and learned. Shared by the engine thread and the UI."""
    MAX_EVENTS = 1500

    def __init__(self, path=STATE_PATH):
        self.path = path
        self.lock = threading.Lock()
        d = load_json(path, {})
        self.events = d.get("events", {})        # "exe|host|action" -> row
        self.programs = d.get("programs", {})    # exe -> row
        self.rules = d.get("rules", {})          # exe -> "allow" | "block"
        self.sites = d.get("sites", {})          # host -> time added: the user's own blocklist
        self.threats = d.get("threats", {})      # exe -> row: programs that look like malware
        self.folders = d.get("folders", {})      # folder path -> time added: protected folders
        self.totals = d.get("totals", {"blocked": 0, "allowed": 0})
        self.version = 0                         # bumps on change, so the UI knows to redraw
        self._saved = 0

    def record(self, exe, host, port, verdict, trust):
        """Count one connection. Returns the row and whether it is a new block."""
        now = time.time()
        key = f"{exe.lower()}|{host}|{verdict.action}"
        name = os.path.basename(exe) or "Unknown program"
        with self.lock:
            row = self.events.get(key)
            fresh = row is None
            if fresh:
                row = self.events[key] = {
                    "exe": exe, "name": name, "host": host, "port": port,
                    "action": verdict.action, "category": verdict.category,
                    "reason": verdict.reason, "count": 0, "first": now, "last": now}
                if len(self.events) > self.MAX_EVENTS:
                    for k in sorted(self.events, key=lambda k: self.events[k]["last"])[:200]:
                        del self.events[k]
            row["count"] += 1
            row["last"] = now
            row["reason"] = verdict.reason
            prog = self.programs.setdefault(exe.lower(), {
                "exe": exe, "name": name, "first": now, "conns": 0, "blocked": 0})
            prog.update(publisher=trust.publisher, signed=trust.signed, system=trust.system, last=now)
            prog["conns"] += 1
            blocked = verdict.action == "block"
            prog["blocked"] += blocked
            self.totals["blocked" if blocked else "allowed"] += 1
            self.version += 1
            return dict(row), blocked and fresh

    def flag_threat(self, exe, what, detail, why, quarantine, kind="hosts", chain=None):
        """Remember a program caught doing what malware does. kind is "hosts"
        (it tried to reach `what`), "files" (it opened `what`) or "acts"
        (`what` is a sentence saying what it did). chain is the programs that
        led to it, oldest first. Returns the row when newly flagged, else None."""
        now = time.time()
        with self.lock:
            t = self.threats.get(exe.lower())
            fresh = t is None
            if fresh:
                t = self.threats[exe.lower()] = {
                    "exe": exe, "name": os.path.basename(exe), "first": now, "hosts": {}, "files": {},
                    "why": [], "defender": "", "cut_off": False}
            for key, empty in (("files", {}), ("acts", {}), ("events", []), ("chain", [])):
                t.setdefault(key, empty)
            t["last"] = now
            if what not in t[kind]:      # the timeline: each new thing it did, in order
                t["events"].append([now, {"hosts": "Tried to reach ", "files": "Opened ", "acts": ""}[kind] + what])
                del t["events"][:-60]
            t[kind][what] = detail
            if chain and not t["chain"]:
                t["chain"] = list(chain)
            t["why"] += [w for w in why if w not in t["why"]]
            if quarantine and not t["cut_off"] and self.rules.get(exe.lower()) != "allow":
                t["cut_off"] = True
                self.rules[exe.lower()] = "cut"
            self.version += 1
            return dict(t) if fresh else None

    def update_threat(self, exe, **fields):
        with self.lock:
            if exe.lower() in self.threats:
                self.threats[exe.lower()].update(fields)
                self.version += 1

    def drop_threat(self, exe):
        with self.lock:
            self.threats.pop(exe.lower(), None)
            self.version += 1

    def set_folder(self, path, protected):
        with self.lock:
            if protected:
                self.folders[path] = time.time()
            else:
                self.folders.pop(path, None)
            self.version += 1
        self.save()

    def set_site(self, host, blocked):
        with self.lock:
            if blocked:
                self.sites[host] = time.time()
            else:
                self.sites.pop(host, None)
            self.version += 1
        self.save()

    def set_rule(self, exe, rule):
        """rule is 'allow', 'block' or None (back to automatic)."""
        with self.lock:
            if rule:
                self.rules[exe.lower()] = rule
            else:
                self.rules.pop(exe.lower(), None)
            self.version += 1
        self.save()

    def extras(self):
        with self.lock:
            return dict(self.sites), [dict(t, hosts=dict(t["hosts"]), files=dict(t.get("files", {})),
                                           acts=dict(t.get("acts", {})), events=list(t.get("events", [])),
                                           chain=list(t.get("chain", [])))
                                      for t in self.threats.values()]

    def snapshot(self):
        with self.lock:
            return ([dict(r) for r in self.events.values()],
                    [dict(p) for p in self.programs.values()],
                    dict(self.rules), dict(self.totals))

    def save(self):
        with self.lock:
            if self._saved == self.version:
                return
            data = {"events": self.events, "programs": self.programs, "rules": self.rules,
                    "totals": self.totals, "sites": self.sites, "threats": self.threats,
                    "folders": self.folders}
            text_version = self.version
            try:
                save_json(self.path, data)
                self._saved = text_version
            except OSError:
                pass


# ---- reports ---------------------------------------------------------------

def _private(path):
    """A file path with the Windows user name taken out, safe to send to a stranger."""
    home = os.environ.get("USERPROFILE", "")
    return path.replace(home, "%USERPROFILE%") if home and path.lower().startswith(home.lower()) else path


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))


def threat_report(t):
    lines = ["SUSPECTED MALWARE REPORT", "Generated by Leash on " + _when(time.time()), "",
             "Program:   " + t["name"], "Location:  " + _private(t["exe"]),
             "First seen " + _when(t["first"]) + ", last seen " + _when(t["last"]), "",
             "Why it was flagged:"]
    lines += ["  - " + w for w in t["why"]]
    if t.get("chain"):
        lines += ["", "How it was started:", "  " + "  ->  ".join(t["chain"])]
    if t.get("acts"):
        lines += ["", "What else it did:"]
        lines += ["  - " + what + (f"  ({_private(detail)})" if detail else "")
                  for what, detail in sorted(t["acts"].items())]
    if t.get("files"):
        lines += ["", "Credential files it opened:"]
        lines += [f"  - {what}  ({_private(path)})" for what, path in sorted(t["files"].items())]
    if t["hosts"]:
        lines += ["", "Destinations it tried to reach (all blocked):"]
        lines += [f"  - {host}  ({why})" for host, why in sorted(t["hosts"].items())]
    if t.get("events"):
        lines += ["", "Timeline:"]
        lines += [f"  {_when(when)}  {text}" for when, text in t["events"]]
    lines += ["", "Microsoft Defender: " + (t["defender"] or "not scanned"),
              "Internet access: " + ("cut off by Leash" if t["cut_off"] else "blocked per destination"), "",
              "How this was detected: Leash inspects the first packet of each new connection,",
              "identifies the program that opened it, and checks that program's Authenticode",
              "signature. It also audits reads of browser password, cookie and key files",
              "and of protected folders, records which program started which, watches",
              "startup entries, and looks for connections made on a fixed timer."]
    return "\n".join(lines)


def site_report(row):
    return "\n".join([
        "MALICIOUS WEBSITE REPORT", "Generated by Leash on " + _when(time.time()), "",
        "Site:      " + row["host"], "Port:      " + str(row["port"]),
        "Reason:    " + row["reason"],
        f"Seen:      {row['count']} connection attempt(s), last on " + _when(row["last"]),
        "Reached by: " + row["name"], "",
        "This site was blocked on the reporter's computer. Please review it for phishing",
        "or malware and take it down if confirmed."])


# Where a person can ask for a site to be reviewed and taken down. {host} is filled in.
REPORT_PAGES = [
    ("Google Safe Browsing", "https://safebrowsing.google.com/safebrowsing/report_phish/?url=http://{host}/"),
    ("Microsoft", "https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site-guest"),
    ("Cloudflare abuse", "https://abuse.cloudflare.com/phishing"),
]
