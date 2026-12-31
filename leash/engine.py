"""The blocking engine. Captures only the first packet of each connection, so
normal traffic never passes through Python."""
import ctypes
import ipaddress
import os
import socket
import struct
import subprocess
import threading
import time
import urllib.request

import psutil

from .core import (DOC_APPS, SCRIPT_TYPES, beacon_interval, startup_target)
from .core import (CATEGORIES, FEED_PATH, FEED_URL, INTERPRETERS, Trust, UNKNOWN, Verdict, decide,
                   dns_answers, log, host_from_http, is_browser, parse_feed, sni_from_client_hello, suspicion)
from .trust import TrustCache

_iphlpapi = ctypes.WinDLL("iphlpapi")
SYSTEM = Trust(True, "Windows", True)
DEFENDER = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe")
ECH_OUTER = "cloudflare-ech.com"   # the decoy name sent when the real one is encrypted


def defender_verdict(path):
    """Ask Microsoft Defender to scan one file. Returns a short sentence."""
    if not os.path.exists(DEFENDER):
        return "Defender is not available"
    if not os.path.exists(path):
        return "File is gone"
    try:
        rc = subprocess.run([DEFENDER, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"],
                            capture_output=True, timeout=180, creationflags=0x08000000).returncode
    except (OSError, subprocess.TimeoutExpired):
        return "Scan did not finish"
    return {0: "No threat found", 2: "THREAT FOUND"}.get(rc, f"Scan failed (code {rc})")


def kill_program(exe):
    """Stop every running copy of a program. Returns how many were stopped."""
    n = 0
    for proc in psutil.process_iter(["exe"]):
        try:
            if (proc.info["exe"] or "").lower() == exe.lower():
                proc.kill()
                n += 1
        except psutil.Error:
            pass
    return n


def tcp_owner(port, v6=False):
    """PID that owns a local TCP port, from the kernel's connection table."""
    size = ctypes.c_ulong(0)
    family = socket.AF_INET6 if v6 else socket.AF_INET
    for _ in range(3):  # the table can grow between the size call and the read
        buf = ctypes.create_string_buffer(size.value or 1)
        if _iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, family, 5, 0) == 0:
            break
    else:
        return None
    raw = buf.raw
    count = struct.unpack_from("<I", raw, 0)[0]
    want = socket.htons(port)
    if v6:   # MIB_TCP6ROW_OWNER_PID: addr16 scope4 port4 addr16 scope4 port4 state4 pid4
        for off in range(4, 4 + count * 56, 56):
            if struct.unpack_from("<I", raw, off + 20)[0] & 0xFFFF == want:
                return struct.unpack_from("<I", raw, off + 52)[0]
    else:    # MIB_TCPROW_OWNER_PID: state4 addr4 port4 addr4 port4 pid4
        for off in range(4, 4 + count * 24, 24):
            if struct.unpack_from("<I", raw, off + 8)[0] & 0xFFFF == want:
                return struct.unpack_from("<I", raw, off + 20)[0]
    return None


def reset_packets(pkt):
    """TCP resets that end a blocked connection at once, built from the packet
    that was blocked: one for the program (as if from the server) and, when the
    connection was already open, one for the server."""
    import pydivert
    tcp = pkt.tcp
    v6 = ":" in pkt.dst_addr
    sent = len(pkt.payload or b"") + (1 if tcp.syn else 0)   # sequence space the packet used

    def make(src, sport, dst, dport, seq, ack, direction):
        b = pydivert.PacketBuilder()
        b = b.ipv6(src, dst) if v6 else b.ipv4(src, dst)
        r = b.tcp(sport, dport).build()
        r.tcp.seq_num, r.tcp.rst = seq, True
        if ack is not None:
            r.tcp.ack_num, r.tcp.ack = ack, True
        r.direction, r.interface = direction, pkt.interface
        r.recalculate_checksums()
        return r

    here, there = (pkt.src_addr, pkt.src_port), (pkt.dst_addr, pkt.dst_port)
    to_program = make(*there, *here, 0 if tcp.syn else tcp.ack_num,
                      (tcp.seq_num + sent) & 0xFFFFFFFF, pydivert.Direction.INBOUND)
    if tcp.syn:
        return [to_program]              # the server never heard of this connection
    return [to_program, make(*here, *there, tcp.seq_num, None, pydivert.Direction.OUTBOUND)]


BLOCK_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Blocked by Leash</title><meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{{margin:0;height:100vh;display:flex;align-items:center;justify-content:center;
background:#0a0a0b;color:#f2f2f2;font-family:Segoe UI,system-ui,sans-serif;text-align:center}}
h1{{font-weight:300;font-size:34px;margin:0 0 14px}}p{{color:#8b8b92;margin:6px 0;font-size:15px}}
b{{color:#f2f2f2;font-weight:600}}</style></head><body><main>
<h1>This site is blocked by Leash</h1>
<p><b>{host}</b> {why}</p>
<p>{how}</p></main></body></html>"""


def block_page_packets(pkt, host, on_blocklist):
    """Answer a plain-HTTP request with Leash's own page, then close both ends.
    Only possible for http://: an https:// page cannot be replaced without
    breaking the encryption that protects it."""
    import pydivert
    tcp = pkt.tcp
    safe = "".join(c for c in host if c.isalnum() or c in ".-:")
    body = BLOCK_PAGE.format(
        host=safe, why="is on your blocklist." if on_blocklist else "is listed as a phishing site.",
        how="To unblock it, open Leash and go to Blocklist." if on_blocklist
        else "To allow it, turn off Known phishing sites in Leash Settings.").encode()
    head = (f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n").encode()
    b = pydivert.PacketBuilder()
    b = b.ipv6(pkt.dst_addr, pkt.src_addr) if ":" in pkt.dst_addr else b.ipv4(pkt.dst_addr, pkt.src_addr)
    page = b.tcp(pkt.dst_port, pkt.src_port).payload(head + body).build()
    page.tcp.seq_num, page.tcp.ack_num = tcp.ack_num, (tcp.seq_num + len(pkt.payload)) & 0xFFFFFFFF
    page.tcp.ack = page.tcp.psh = page.tcp.fin = True
    page.tcp.window = 65535
    page.direction, page.interface = pydivert.Direction.INBOUND, pkt.interface
    page.recalculate_checksums()
    return [page, reset_packets(pkt)[1]]   # the page for the browser, a reset for the server


def build_filter(settings):
    parts = ["(tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01)",  # TLS hello
             "(tcp.DstPort == 80 and tcp.PayloadLength > 0)"]                                   # plain HTTP
    if settings.get("strict") or settings.get("lockdown") or settings.get("block_bare_ip"):
        parts.append("(tcp.Syn and !tcp.Ack)")   # every new connection: these rules judge programs, not sites
    return "outbound and !loopback and tcp and (" + " or ".join(parts) + ")"


class Engine:
    def __init__(self, store, settings, on_block=None):
        self.store = store
        self.settings = settings
        self.on_block = on_block or (lambda row: None)
        self.on_threat = lambda row: None
        self.on_site = lambda row: None      # a blocked site was visited (blocklist or phishing list)
        self._told = {}                      # host -> time, so one page load makes one popup
        self._page = None                    # (host, on_blocklist) when the blocked packet can get a block page
        self.cut_pids = {}                   # pid -> reason: running processes with no internet at all
        self.watch = None                    # the Windows audit watch: files, folders, program starts
        self.procs = {}                      # pid -> (program, parent pid, parent program), from start events
        self._reads = {}                     # pid -> {file: time}: recent reads inside protected folders
        self._beats = {}                     # (program, host) -> recent connection times
        self._beaconed = set()               # programs already flagged for beaconing
        self.feed = set()            # hosts on the phishing list
        self.feed_time = 0
        self.trust = TrustCache(os.path.join(os.path.dirname(store.path), "trust.json"))
        self.error = None            # why the engine is not running, for the UI
        self.running = False
        self._stop = threading.Event()
        self._threads = []
        self._seeding = False
        self._dns = {}               # packed ip -> host name
        self._exe = {}               # pid -> (exe, time)
        self._dropped = {}           # flow -> time, so retransmits are not counted again

    # -- lifecycle --
    def start(self):
        if self._threads or self.settings.get("paused"):
            return
        self._stop.clear()
        self._threads = [threading.Thread(target=f, daemon=True)
                         for f in (self._capture, self._sniff_dns, self._guard_quic)]
        for t in self._threads:
            t.start()
        s, folders = self.settings, list(self.store.folders)
        if (s.get("watch_creds") or s.get("watch_procs") or folders) and not self.watch:
            from .credwatch import CredWatch
            self.watch = CredWatch(self.credential_read if s.get("watch_creds") else None,
                                   self.process_started if s.get("watch_procs") else None,
                                   self.folder_read, folders)
            self.watch.start()
        if s.get("watch_startup"):
            t = threading.Thread(target=self._watch_startup, args=(self._stop,), daemon=True)
            self._threads.append(t)
            t.start()
        if not self._seeding:   # one seeder for the life of the process, across restarts
            self._seeding = True
            threading.Thread(target=self._seed_dns, daemon=True).start()
            threading.Thread(target=self._keep_feed, daemon=True).start()

    def stop(self):
        self._stop.set()
        if self.watch:
            self.watch.stop()
            self.watch = None
        for t in self._threads:
            t.join(2)
        self._threads = []
        self.running = False

    def restart(self):
        self.stop()
        self.start()

    # -- helpers --
    def exe_of(self, pid):
        """(exe path, trust) for a PID."""
        if pid in (0, 4):
            return "System", SYSTEM
        if pid is None:
            return "", UNKNOWN
        hit = self._exe.get(pid)
        if not hit or time.time() - hit[1] > 30:   # PIDs get reused
            try:
                exe = psutil.Process(pid).exe()
            except psutil.AccessDenied:
                return "Protected system process", SYSTEM
            except psutil.Error:
                exe = ""
            # trust is cached with the PID too: it saves a disk stat on every connection
            hit = self._exe[pid] = (exe, time.time(), self.trust.get(exe))
            if len(self._exe) > 2000:
                self._exe.clear()
        return hit[0], hit[2]

    def freeze(self, exe=None, pid=None):
        """Suspend a program so it cannot keep collecting or try another way out."""
        for proc in psutil.process_iter(["exe", "pid"]):
            try:
                if proc.info["pid"] == pid or (exe and (proc.info["exe"] or "").lower() == exe.lower()):
                    if proc.info["pid"] != os.getpid():
                        proc.suspend()
            except psutil.Error:
                pass

    def release(self, exe):
        """The user allowed it: wake the program and give its internet back."""
        for proc in psutil.process_iter(["exe", "pid"]):
            try:
                if (proc.info["exe"] or "").lower() == exe.lower():
                    self.cut_pids.pop(proc.info["pid"], None)
                    proc.resume()
            except psutil.Error:
                pass

    def chain(self, pid):
        """The programs that led to this one, oldest first: 'who started whom'."""
        try:
            proc = psutil.Process(pid)
            names = [p.name() for p in reversed(proc.parents())] + [proc.name()]
        except psutil.Error:
            names = []
            while pid in self.procs and len(names) < 8:   # it has exited: fall back to what was recorded
                exe, pid, parent = self.procs[pid]
                names[:0] = [os.path.basename(exe)]
                if pid not in self.procs and parent:
                    names[:0] = [os.path.basename(parent)]
        return names[-6:]

    def _untrusted(self, exe):
        """(trust, is a script host) when this program deserves suspicion, else None."""
        trust = self.trust.get(exe)
        script_host = os.path.basename(exe).lower() in INTERPRETERS
        if ((trust.signed or trust.system) and not script_host) or self.store.rules.get(exe.lower()) == "allow":
            return None
        return trust, script_host

    def _contain(self, pid, reason):
        """Freeze one running process and cut its internet, if the user has that turned on."""
        if self.settings.get("quarantine"):
            self.cut_pids[pid] = reason
            self.freeze(pid=pid)
            return True
        return False

    def process_started(self, pid, exe, ppid, parent):
        """Called for every program start. Records it, and catches a document app starting a script."""
        if len(self.procs) > 5000:
            self.procs.clear()
        self.procs[pid] = (exe, ppid, parent)
        name, parent_name = os.path.basename(exe).lower(), os.path.basename(parent).lower()
        if name not in INTERPRETERS or parent_name not in DOC_APPS \
                or self.store.rules.get(exe.lower()) == "allow":
            return False
        log(f"process watch: {parent_name} started {name} (pid {pid})")
        self._contain(pid, "Cut off: started by " + parent_name)
        threat = self.store.flag_threat(
            exe, "Was started by " + os.path.basename(parent), "",
            ["Started by a document app, which should not run scripts",
             "Is a script host, which can run any code"], False, kind="acts", chain=self.chain(pid))
        if threat:
            self._new_threat(threat)
        return True

    def folder_read(self, pid, exe, folder, path):
        """Called when a file in a protected folder is opened. One file is normal;
        a burst of them from an untrusted program is data being collected."""
        who = self._untrusted(exe)
        if not who:
            return False
        now = time.time()
        seen = self._reads.setdefault(pid, {})
        seen[path.lower()] = now
        for p in [p for p, t in seen.items() if now - t > 10]:
            del seen[p]
        if len(self._reads) > 500:
            self._reads = {pid: seen}
        if len(seen) < 20:
            return False
        self._reads.pop(pid, None)
        trust, script_host = who
        log(f"protected folders: {os.path.basename(exe)} (pid {pid}) read {len(seen)} files in {folder}")
        contained = self._contain(pid, "Cut off: bulk read of a protected folder")
        threat = self.store.flag_threat(
            exe, "Read many files from the protected folder " + os.path.basename(folder), folder,
            suspicion(exe, trust) + ["Read 20 or more files from a protected folder within 10 seconds"],
            contained and not script_host, kind="acts", chain=self.chain(pid))
        if threat:
            self._new_threat(threat)
        return True

    def _beat(self, pid, exe, trust, host):
        """Notes one allowed connection and flags a program that calls on a fixed timer."""
        if trust.signed or trust.system or not exe or exe.lower() in self._beaconed \
                or self.store.rules.get(exe.lower()) == "allow":
            return
        now = time.time()
        times = self._beats.setdefault((exe.lower(), host), [])
        if times and now - times[-1] < 1:     # the same connection seen twice (its SYN, then its first data)
            return
        times.append(now)
        del times[:-8]
        if len(self._beats) > 3000:
            self._beats.clear()
        every = beacon_interval(times)
        if every:
            self._beaconed.add(exe.lower())
            threat = self.store.flag_threat(
                exe, f"Calls {host} every {every} seconds", "",
                suspicion(exe, trust) + ["Contacts one server on a fixed timer"], False, kind="acts",
                chain=self.chain(pid) if pid else None)
            if threat:
                self._new_threat(threat)

    def startup_entries(self):
        """{(place, name): command} for everything set to run when Windows starts."""
        import winreg
        found = {}
        for hive, hive_name in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            for key in (r"Software\Microsoft\Windows\CurrentVersion\Run",
                        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"):
                try:
                    with winreg.OpenKey(hive, key) as k:
                        for i in range(winreg.QueryInfoKey(k)[1]):
                            name, value, _ = winreg.EnumValue(k, i)
                            found[(hive_name + "\\" + key, name)] = str(value)
                except OSError:
                    pass
        for base in (os.environ.get("APPDATA", ""), os.environ.get("PROGRAMDATA", "")):
            folder = os.path.join(base, r"Microsoft\Windows\Start Menu\Programs\Startup")
            try:
                for name in os.listdir(folder):
                    if name.lower() != "desktop.ini":
                        found[("Startup folder", name)] = os.path.join(folder, name)
            except OSError:
                pass
        return found

    def startup_added(self, place, name, command):
        """Judge one new startup entry. Returns True when it was flagged."""
        target = command if place == "Startup folder" else startup_target(command)
        if target.lower().endswith(".lnk"):
            from PySide6.QtCore import QFileInfo
            target = QFileInfo(target).symLinkTarget().replace("/", "\\") or target
        if not target:
            return False
        script = target.lower().endswith(SCRIPT_TYPES) or os.path.basename(target).lower() in INTERPRETERS
        trust = self.trust.get(target)
        if ((trust.signed or trust.system) and not script) or self.store.rules.get(target.lower()) == "allow":
            return False
        log(f"startup watch: new entry {name!r} in {place} runs {target}")
        why = suspicion(target, trust) + ["Set to run every time Windows starts"]
        if script:
            why.append("The startup entry runs a script")
        threat = self.store.flag_threat(target, f"Added the startup entry \"{name}\"", place, why, False,
                                        kind="acts")
        if threat:
            self._new_threat(threat)
        return True

    def _watch_startup(self, stop):
        known = self.startup_entries()     # what is already there is not news
        while not stop.wait(15):
            try:
                now = self.startup_entries()
                for key in now.keys() - known.keys():
                    self.startup_added(key[0], key[1], now[key])
                known = now
            except Exception as e:
                log(f"startup watch: {type(e).__name__}: {e}")

    def credential_read(self, pid, exe, what, path):
        """Called by the credential watch when a program opens a guarded file."""
        trust = self.trust.get(exe)
        script_host = os.path.basename(exe).lower() in INTERPRETERS
        owner = is_browser(exe, trust) or (trust.signed and "discord" in trust.publisher.lower())
        # Signed software that is not a script host is left alone: backup tools,
        # antivirus and password managers read these files for honest reasons.
        if owner or ((trust.signed or trust.system) and not script_host) \
                or self.store.rules.get(exe.lower()) == "allow":
            return False
        log(f"credential watch: {os.path.basename(exe)} (pid {pid}) opened {what}")
        why = suspicion(exe, trust) + ["Opened " + what + " without being the browser"]
        if script_host:
            why.append("Is a script host, which can run any code")
        quarantine = bool(self.settings.get("quarantine"))
        if quarantine:
            self.cut_pids[pid] = "Cut off: opened " + what
            self.freeze(pid=pid)
        # A script host is cut off per process. Cutting off powershell.exe itself would break Windows.
        threat = self.store.flag_threat(exe, what, path, why, quarantine and not script_host, kind="files",
                                        chain=self.chain(pid))
        if threat:
            self._new_threat(threat)
        return True

    def _new_threat(self, threat):
        self.on_threat(threat)
        if self.settings.get("defender"):
            exe = threat["exe"]
            threading.Thread(target=lambda: self.store.update_threat(
                exe, defender=defender_verdict(exe)), daemon=True).start()

    def judge(self, exe, trust, host, port, quiet_allow=False, pid=None, bare=False):
        """Decide, record and notify. Returns True to let the packet through."""
        if pid in self.cut_pids:
            v = Verdict("block", "cut", self.cut_pids[pid])
        else:
            v = decide(self.settings, self.store.rules, exe, host, trust, self.store.sites, self.feed, bare)
        if v.action == "allow" and self.settings.get("watch_beacons"):
            self._beat(pid, exe, trust, host)
        if v.action == "allow" and quiet_allow:
            return True
        row, new_block = self.store.record(exe, host, port, v, trust)
        if v.category in ("site", "feed"):
            if port == 80:
                self._page = (host, v.category == "site")
            if time.time() - self._told.get(host, 0) > 20:
                self._told[host] = time.time()
                self.on_site(row)
        elif new_block:
            self.on_block(row)
        # An unsigned program reaching an exfiltration sink or a phishing site is
        # what a stealer looks like from the network.
        if v.action == "block" and (v.category in CATEGORIES or v.category == "feed") and exe \
                and suspicion(exe, trust):
            quarantine = bool(self.settings.get("quarantine"))
            threat = self.store.flag_threat(exe, host, v.reason, suspicion(exe, trust), quarantine,
                                            chain=self.chain(pid) if pid else None)
            if threat:
                if quarantine:
                    self.freeze(exe=exe)
                self._new_threat(threat)
        return v.action == "allow"

    # -- threads --
    def _capture(self):
        import pydivert
        for attempt in range(6):
            try:
                w = pydivert.WinDivert(build_filter(self.settings), priority=0)
                w.open()
                break
            except Exception as e:  # no admin rights, or the driver was refused
                # Right after an install the old driver is still unloading and Windows
                # refuses to start it (error 1058) for a second or two, so try again.
                if attempt == 5 or getattr(e, "winerror", None) != 1058 or self._stop.wait(1.5):
                    self.error = str(e) or type(e).__name__
                    log("engine: capture did not start: " + self.error)
                    return
        self.error, self.running = None, True
        try:
            while not self._stop.is_set():
                try:
                    pkt = w.recv(timeout=0.5)
                except TimeoutError:
                    continue
                self._page = None
                try:
                    ok = self._allow(pkt)
                except Exception:
                    ok = True                                 # never break the network on a bug
                if ok:
                    w.send(pkt, recalculate_checksum=False)
                elif ok is False:
                    try:    # fail fast: without this the program waits for a timeout
                        show_page = self._page and not pkt.tcp.syn and pkt.payload
                        for r in (block_page_packets(pkt, *self._page) if show_page else reset_packets(pkt)):
                            w.send(r, recalculate_checksum=False)
                    except Exception:
                        pass
        except OSError as e:
            self.error = str(e)
        finally:
            self.running = False
            w.close()

    def _allow(self, pkt):
        tcp = pkt.tcp
        dst, port = pkt.dst_addr, pkt.dst_port
        flow = (pkt.src_port, dst, port)
        now = time.time()
        if now - self._dropped.get(flow, 0) < 120:
            return None                               # a retransmit of something already blocked: drop quietly
        v6 = ":" in dst
        pid = tcp_owner(pkt.src_port, v6)
        exe, trust = self.exe_of(pid)
        if tcp.syn:
            host = self._dns.get(socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, dst), dst)
            # On web ports the next packet names the site, so "no name" is judged there instead.
            bare = host == dst and port not in (80, 443) and ipaddress.ip_address(dst).is_global
            ok = self.judge(exe, trust, host, port, quiet_allow=True, pid=pid, bare=bare)
        else:
            data = pkt.payload
            host = sni_from_client_hello(data) if data[0] == 0x16 else host_from_http(data)
            if host and host != ECH_OUTER:      # remember which address served which name
                self._dns[socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, dst)] = host
            if not host or host == ECH_OUTER:   # name hidden: fall back to what DNS said about this address
                host = self._dns.get(socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, dst), dst)
            ok = self.judge(exe, trust, host, port, pid=pid,
                            bare=host == dst and ipaddress.ip_address(dst).is_global)
        if not ok:
            self._dropped[flow] = now
            if len(self._dropped) > 5000:
                self._dropped = {f: t for f, t in self._dropped.items() if now - t < 120}
        return ok

    def _sniff_dns(self):
        """Learn ip -> name from DNS replies. Sniff only, so nothing is delayed."""
        import pydivert
        try:
            w = pydivert.WinDivert("inbound and udp.SrcPort == 53",
                                   flags=pydivert.Flag.SNIFF | pydivert.Flag.RECV_ONLY)
            w.open()
        except Exception:
            return
        try:
            while not self._stop.is_set():
                try:
                    pkt = w.recv(timeout=0.5)
                except TimeoutError:
                    continue
                name, ips = dns_answers(pkt.payload or b"")
                if name:
                    if len(self._dns) > 20000:
                        self._dns.clear()
                    for ip in ips:
                        self._dns[ip] = name
        except OSError:
            pass
        finally:
            w.close()

    def _seed_dns(self):
        """Resolve the blocked hosts up front, so they are known even when a
        program's own DNS lookup happened before Leash started."""
        while True:
            for cat in CATEGORIES.values():
                for host in cat["hosts"]:
                    try:
                        for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
                            self._dns.setdefault(socket.inet_pton(info[0], info[4][0]), host)
                    except OSError:
                        pass
            time.sleep(900)

    def _site_ips(self, sites):
        """Current addresses of some sites, looked up now."""
        ips = set()
        for host in sites:
            for name in (host, "www." + host):
                try:
                    for info in socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP):
                        ips.add(info[4][0])
                        self._dns.setdefault(socket.inet_pton(info[0], info[4][0]), host)
                except OSError:
                    pass
        return ips

    def _guard_quic(self):
        """Browsers reach many sites over QUIC (UDP), where the site name is
        encrypted and this engine cannot read it. While any site-level block is
        on, the kernel drops outbound QUIC, so browsers fall back to TCP, where
        the block applies. Browsers do this silently and quickly."""
        import pydivert
        handle = None
        try:
            while not self._stop.is_set():
                wanted = bool(self.store.sites) or bool(self.settings.get("block_feed"))
                if wanted and not handle:
                    try:
                        handle = pydivert.WinDivert("outbound and !loopback and udp.DstPort == 443",
                                                    flags=pydivert.Flag.DROP)
                        handle.open()
                    except Exception:
                        handle = None
                elif handle and not wanted:
                    handle.close()
                    handle = None
                self._stop.wait(5)
        finally:
            if handle:
                handle.close()

    def cut_open_connections(self, site):
        """Blocking only inspects new connections, so a page that is already
        open would keep working. For a few seconds, reset every connection to
        the site's known addresses; whatever reconnects meets the block."""
        threading.Thread(target=self._cut, args=(site,), daemon=True).start()

    def _cut(self, site):
        import pydivert
        ips = self._site_ips([site])
        for packed, name in list(self._dns.items()):      # addresses seen in DNS answers and TLS hellos
            if name == site or name.endswith("." + site):
                ips.add(socket.inet_ntop(socket.AF_INET6 if len(packed) == 16 else socket.AF_INET, packed))
        if not ips:
            return
        tests = " or ".join(("ipv6" if ":" in ip else "ip") + f".DstAddr == {ip}" for ip in sorted(ips)[:150])
        try:
            w = pydivert.WinDivert(f"outbound and tcp and !tcp.Syn and !tcp.Rst and ({tests})", priority=100)
            w.open()
        except Exception:
            return
        end = time.time() + 6
        try:
            while time.time() < end:
                try:
                    pkt = w.recv(timeout=0.5)
                except TimeoutError:
                    continue
                for r in reset_packets(pkt):
                    w.send(r, recalculate_checksum=False)
        except Exception:
            pass
        finally:
            w.close()

    def _keep_feed(self):
        """Load the phishing list from disk, and refresh it every four hours."""
        try:
            with open(FEED_PATH, encoding="utf-8") as f:
                self.feed = parse_feed(f.read())
            self.feed_time = os.path.getmtime(FEED_PATH)
        except OSError:
            pass
        while True:
            if self.settings.get("block_feed") and time.time() - self.feed_time > 4 * 3600:
                try:
                    req = urllib.request.Request(FEED_URL, headers={"User-Agent": "Leash"})
                    text = urllib.request.urlopen(req, timeout=20).read(5_000_000).decode("utf-8", "replace")
                    hosts = parse_feed(text)
                    if hosts:   # never replace a good list with an empty or broken download
                        self.feed, self.feed_time = hosts, time.time()
                        os.makedirs(os.path.dirname(FEED_PATH), exist_ok=True)
                        with open(FEED_PATH, "w", encoding="utf-8") as f:
                            f.write(text)
                except (OSError, ValueError):
                    pass
            time.sleep(600)
