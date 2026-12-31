"""Checks for the parts that decide what gets blocked. Run: python main.py --selftest"""
import os
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time

from .core import (DEFAULT_SETTINGS, Store, Trust, Verdict, category_of, decide, dns_answers,
                   host_from_http, sni_from_client_hello)


def _client_hello(host):
    """A real ClientHello from this machine's TLS library."""
    out = ssl.MemoryBIO()
    conn = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), out, server_hostname=host)
    try:
        conn.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def run():
    s = dict(DEFAULT_SETTINGS)
    unsigned = Trust(False, "", False)
    chrome = Trust(True, "Google LLC", False)
    discord = Trust(True, "Discord Inc.", False)
    ms = Trust(True, "Microsoft Corporation", False)

    # hosts
    assert category_of("discord.com") == "discord"
    assert category_of("canary.discord.com") == "discord"
    assert category_of("notdiscord.com") is None          # suffix match needs a dot
    assert category_of("epicgames.com") is None

    # policy
    d = lambda exe, host, trust, rules=None, st=s: decide(st, rules or {}, exe, host, trust).action
    assert d(r"C:\x\stealer.exe", "discord.com", unsigned) == "block"
    assert d(r"C:\x\Discord.exe", "discord.com", discord) == "allow"
    assert d(r"C:\x\chrome.exe", "discord.com", chrome) == "allow"
    assert d(r"C:\x\chrome.exe", "discord.com", unsigned) == "block"      # fake chrome
    assert d(r"C:\x\chrome.exe", "discord.com", discord) == "allow"       # owner, any name
    assert d(r"C:\x\curl.exe", "discord.com", ms) == "block"              # signed, but not its business
    assert d(r"C:\x\curl.exe", "pastebin.com", ms) == "block"
    assert d(r"C:\x\game.exe", "epicgames.com", unsigned) == "allow"      # strict is off
    strict = dict(s, strict=True)
    assert d(r"C:\x\game.exe", "epicgames.com", unsigned, st=strict) == "block"
    assert d(r"C:\x\EpicGamesLauncher.exe", "epicgames.com",
             Trust(True, "Epic Games Inc.", False), st=strict) == "allow"
    assert d(r"C:\Windows\x.exe", "example.com", Trust(False, "Windows", True), st=strict) == "allow"
    assert d(r"C:\x\stealer.exe", "discord.com", unsigned, {r"c:\x\stealer.exe": "allow"}) == "allow"
    assert d(r"C:\x\chrome.exe", "example.com", chrome, {r"c:\x\chrome.exe": "block"}) == "block"
    assert d(r"C:\x\stealer.exe", "discord.com", unsigned, st=dict(s, block_discord=False)) == "allow"

    # stealer rules: risky location and raw IP addresses, for unsigned programs only
    risky = r"C:\Users\u\Downloads\setup.exe"
    assert d(risky, "example.com", unsigned) == "block"
    assert decide(s, {}, risky, "example.com", unsigned).category == "lockdown"
    assert d(risky, "example.com", chrome) == "allow"                              # signed: fine anywhere
    assert d(risky, "example.com", unsigned, {risky.lower(): "allow"}) == "allow"   # the user's allow wins
    assert d(risky, "example.com", unsigned, st=dict(s, lockdown=False)) == "allow"
    assert decide(s, {}, r"C:\x\tool.exe", "203.0.113.5", unsigned, bare=True).category == "bareip"
    assert decide(s, {}, r"C:\x\tool.exe", "203.0.113.5", chrome, bare=True).action == "allow"
    assert decide(s, {}, r"C:\x\tool.exe", "example.com", unsigned, bare=False).action == "allow"

    # the user's blocklist beats everything, browsers and allowed programs included
    from .core import clean_host, parse_feed, site_report, suspicion, threat_report
    sites = {"evil.com": 1}
    d2 = lambda exe, host, trust, rules=None, feed=(): decide(s, rules or {}, exe, host, trust, sites, feed)
    assert d2(r"C:\x\chrome.exe", "www.evil.com", chrome).category == "site"
    assert d2(r"C:\x\chrome.exe", "evil.com", chrome, {r"c:\x\chrome.exe": "allow"}).action == "block"
    assert d2(r"C:\x\chrome.exe", "notevil.com", chrome).action == "allow"
    assert d2(r"C:\x\chrome.exe", "www.phish.example.net", chrome, feed={"phish.example.net"}).category == "feed"
    assert d2(r"C:\x\a.exe", "ok.com", unsigned, {r"c:\x\a.exe": "cut"}).category == "cut"
    assert clean_host("https://www.Evil.com/a?b=1") == "evil.com" and clean_host("evil.com") == "evil.com"
    assert clean_host("") is None and clean_host("not a site") is None and clean_host("javascript:x") is None
    feed = parse_feed("https://a.vercel.app/x\nhttps://tinyurl.com/abc\nhttp://bad.com/\nhttps://bad2.com/login\n\n")
    assert feed == {"a.vercel.app", "bad.com"}, feed            # shared hosts with a path are skipped
    assert suspicion(r"C:\Users\u\AppData\Local\Temp\a.exe", unsigned) == \
        ["No publisher signature", "Runs from the Temp folder"]
    assert suspicion(r"C:\x\a.exe", chrome) == []

    # parsers
    hello = _client_hello("canary.discord.com")
    assert sni_from_client_hello(hello) == "canary.discord.com"
    assert sni_from_client_hello(hello[:200]) in ("canary.discord.com", None)   # cut off: no crash
    for n in range(0, len(hello), 7):
        sni_from_client_hello(hello[:n])                                        # never raises
    assert sni_from_client_hello(b"GET / HTTP/1.1\r\n") is None
    assert host_from_http(b"POST /x HTTP/1.1\r\nHost: Pastebin.com:80\r\n\r\n") == "pastebin.com"
    assert host_from_http(b"GET / HTTP/1.1\r\n\r\n") is None
    q = b"\x07discord\x03com\x00"
    dns = (struct.pack(">HHHHHH", 1, 0x8180, 1, 2, 0, 0) + q + b"\x00\x01\x00\x01"
           + b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x02\xc0\x0c"          # CNAME
           + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xa2\x9f\x80\xe9")  # A
    assert dns_answers(dns) == ("discord.com", [socket.inet_aton("162.159.128.233")])
    assert dns_answers(b"junk") == (None, [])

    # store
    path = os.path.join(tempfile.mkdtemp(), "state.json")
    st = Store(path)
    v = Verdict("block", "discord", "r")
    row, new = st.record(r"C:\x\stealer.exe", "discord.com", 443, v, unsigned)
    assert new and row["count"] == 1
    row, new = st.record(r"C:\x\stealer.exe", "discord.com", 443, v, unsigned)
    assert not new and row["count"] == 2 and st.totals["blocked"] == 2
    st.set_rule(r"C:\x\stealer.exe", "allow")
    assert Store(path).rules == {r"c:\x\stealer.exe": "allow"}
    assert Store(path).events                                                   # survived a reload
    st2 = Store(os.path.join(tempfile.mkdtemp(), "state.json"))
    home = os.environ.get("USERPROFILE", r"C:\Users\me")
    bad = home + r"\AppData\Local\Temp\free_nitro.exe"
    t_ = st2.flag_threat(bad, "discord.com", "r", suspicion(bad, unsigned), True)
    assert t_ and st2.rules[bad.lower()] == "cut"                               # cut off at once
    assert st2.flag_threat(bad, "gofile.io", "r", [], True) is None             # second sighting: not new
    st2.flag_threat(bad, "Brave saved passwords", home + r"\AppData\Local\X\Login Data",
                    ["Opened Brave saved passwords without being the browser"], True, kind="files")
    st2.set_rule(bad, "allow")
    st2.flag_threat(bad, "x.io", "r", [], True)
    assert st2.rules[bad.lower()] == "allow"                                    # the user's allow is never undone
    text = threat_report(st2.extras()[1][0])
    assert "free_nitro.exe" in text and "discord.com" in text and "%USERPROFILE%" in text
    assert "Brave saved passwords" in text and "Credential files it opened" in text
    assert home not in text                                                     # no user name leaves the PC
    st2.set_site("evil.com", True)
    assert "evil.com" in Store(st2.path).sites
    assert "evil.com" in site_report({"host": "evil.com", "port": 443, "reason": "r", "count": 2,
                                      "last": 0, "name": "chrome.exe"})

    # the local block page: only the right token may unblock, and only for real blocked sites
    import urllib.error
    import urllib.request
    from .blockpage import BlockPages
    blocked, undone = {"evil.com"}, []
    bp = BlockPages(lambda h: h in blocked, undone.append)

    def get(path, host_header=None):
        req = urllib.request.Request(f"http://127.0.0.1:{bp.port}{path}")
        if host_header:
            req.add_header("Host", host_header)
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, ""

    code, page = get(bp.url("evil.com", "site")[len(f"http://127.0.0.1:{bp.port}"):])
    assert code == 200 and "This site is blocked by Leash" in page and "Unblock" in page and "evil.com" in page
    assert get("/unblock?site=evil.com&t=wrong")[0] == 403 and not undone          # no token, no unblock
    assert get(f"/unblock?site=evil.com&t={bp.token}", "attacker.example")[0] == 403 and not undone
    assert get(f"/blocked?site=<script>&t={bp.token}")[0] == 403                    # not a host name
    assert get(f"/unblock?site=other.com&t={bp.token}")[0] == 200 and not undone    # not blocked: nothing to do
    code, page = get(f"/unblock?site=evil.com&t={bp.token}")
    assert code == 200 and undone == ["evil.com"] and "Unblocked" in page
    assert "Unblock" not in get(bp.url("phish.example.net", "feed")[len(f"http://127.0.0.1:{bp.port}"):])[1]
    bp.server.shutdown()

    # credential watch: event parsing, who gets flagged, and the Windows event plumbing
    from . import credwatch
    xml = ("<Event><System><EventID>4663</EventID></System><EventData>"
           "<Data Name='ObjectName'>C:\\Users\\u\\AppData\\Local\\X\\Login Data</Data>"
           "<Data Name='ProcessId'>0x1a2c</Data><Data Name='ProcessName'>C:\\Users\\u\\Downloads\\s.exe</Data>"
           "</EventData></Event>")
    assert credwatch.parse_event(xml) == (0x1a2c, r"C:\Users\u\Downloads\s.exe", r"C:\Users\u\AppData\Local\X\Login Data")
    assert credwatch.parse_event("<Event/>") is None
    assert all(os.path.isfile(p) for p in credwatch.targets())
    got = []
    done = threading.Event()
    h, cb = credwatch.subscribe("Application", "*", lambda x: (got.append(x), done.set()), from_start=True)
    assert done.wait(10) and "<Event" in got[0], "no event delivered"       # the same code path as the real watch
    credwatch._wevt.EvtClose(h)

    from .engine import Engine
    st3 = Store(os.path.join(tempfile.mkdtemp(), "state.json"))
    eng = Engine(st3, dict(s, defender=False, quarantine=False))                 # quarantine off: freeze nothing here
    flagged = []
    eng.on_threat = flagged.append
    class _T:                                                                    # a fixed trust table for the test
        table = {}
        def get(self, exe): return self.table.get(exe, unsigned)
        def save(self): pass
    eng.trust = _T()
    _T.table = {"brave.exe": Trust(True, "Brave Software, Inc.", False), "backup.exe": Trust(True, "Acme", False),
                "powershell.exe": Trust(True, "Microsoft Windows", True)}
    assert not eng.credential_read(1, "brave.exe", "Brave saved passwords", "p")     # the browser itself
    assert not eng.credential_read(2, "backup.exe", "Brave saved passwords", "p")    # signed, not a script host
    assert eng.credential_read(3, "powershell.exe", "Brave saved passwords", "p")    # script host: flagged
    assert eng.credential_read(4, r"C:\x\steal.exe", "Brave cookies", "p")           # unsigned: flagged
    assert [t["name"] for t in flagged] == ["powershell.exe", "steal.exe"]
    assert "powershell.exe" not in st3.rules                                         # never cut off by name
    st3.set_rule(r"C:\x\steal.exe", "allow")
    assert not eng.credential_read(5, r"C:\x\steal.exe", "Brave cookies", "p")       # the user's allow wins
    eng.cut_pids[77] = "Cut off: opened Brave cookies"
    assert not eng.judge("chrome.exe", chrome, "example.com", 443, pid=77)          # a cut process gets nothing
    assert eng.judge("chrome.exe", chrome, "example.com", 443, pid=78)

    # EDR / NDR / DLP rules
    from .core import beacon_interval, startup_target
    assert beacon_interval([0, 30, 60.4, 90, 120.5, 150]) == 30
    assert beacon_interval([0, 30, 60, 90, 120]) is None                      # too few calls
    assert beacon_interval([0, 3, 31, 40, 95, 150]) is None                   # a person clicking around
    assert beacon_interval([0, 1, 2, 3, 4, 5]) is None                        # too fast to be a timer
    assert startup_target(r'"C:\Program Files\A B\a.exe" --tray') == r"C:\Program Files\A B\a.exe"
    assert startup_target(r"C:\Tools\a.exe /min") == r"C:\Tools\a.exe"
    assert startup_target(r"C:\Tools\run.vbs") == r"C:\Tools\run.vbs"
    assert startup_target("nonsense") == ""
    start = ("<Event><System><EventID>4688</EventID></System><EventData><Data Name='NewProcessId'>0x2f0</Data>"
             "<Data Name='NewProcessName'>C:\\Windows\\System32\\cmd.exe</Data><Data Name='ProcessId'>0x1c</Data>"
             "<Data Name='ParentProcessName'>C:\\Office\\WINWORD.EXE</Data></EventData></Event>")
    assert credwatch.parse_start(start) == (0x2f0, r"C:\Windows\System32\cmd.exe", 0x1c, r"C:\Office\WINWORD.EXE")

    st4 = Store(os.path.join(tempfile.mkdtemp(), "state.json"))
    eng = Engine(st4, dict(s, defender=False, quarantine=False))
    flagged = []
    eng.on_threat = flagged.append
    eng.trust = _T()
    assert not eng.process_started(10, "explorer.exe", 1, r"C:\Windows\explorer.exe")
    assert not eng.process_started(11, "powershell.exe", 10, r"C:\Windows\explorer.exe")   # a person opening a shell
    assert eng.process_started(12, "powershell.exe", 9, r"C:\Office\WINWORD.EXE")          # Word starting a shell
    assert st4.threats["powershell.exe"]["acts"] == {"Was started by WINWORD.EXE": ""}
    spy = r"C:\x\spy.exe"
    for i in range(19):
        assert not eng.folder_read(20, spy, r"C:\docs", rf"C:\docs\f{i}.txt")
    assert not eng.folder_read(21, "backup.exe", r"C:\docs", r"C:\docs\f.txt")           # signed: never counted
    assert eng.folder_read(20, spy, r"C:\docs", r"C:\docs\f19.txt")                       # the 20th file
    assert "Read many files from the protected folder docs" in st4.threats[spy.lower()]["acts"]
    clock = [1000.0]
    real_time, time.time = time.time, lambda: clock[0]
    try:
        for _ in range(6):
            eng.judge(r"C:\x\rat.exe", unsigned, "c2.example", 443, pid=None)
            eng.judge(r"C:\x\rat.exe", unsigned, "c2.example", 443, pid=None)         # SYN + data: counted once
            eng.judge("chrome.exe", chrome, "c2.example", 443, pid=None)               # signed: never flagged
            clock[0] += 30
    finally:
        time.time = real_time
    assert st4.threats[r"c:\x\rat.exe"]["acts"] == {"Calls c2.example every 30 seconds": ""}
    assert "chrome.exe" not in st4.threats
    assert eng.startup_added("HKCU\\Run", "Updater", r"C:\x\upd.exe --quiet")              # unsigned
    assert eng.startup_added("HKCU\\Run", "Sync", "powershell.exe -enc AAAA")               # a script host
    assert not eng.startup_added("HKCU\\Run", "Backup", "backup.exe")                       # signed
    assert isinstance(eng.startup_entries(), dict)
    assert [t["name"] for t in flagged] == ["powershell.exe", "spy.exe", "rat.exe", "upd.exe"]
    text = threat_report(next(t for t in st4.extras()[1] if t["name"] == "rat.exe"))
    assert "Timeline:" in text and "Calls c2.example every 30 seconds" in text
    st4.set_folder(r"C:\docs", True)
    assert Store(st4.path).folders == st4.folders

    # Windows pieces: signature check and the port -> program lookup
    from .engine import build_filter, reset_packets, tcp_owner
    from .trust import TrustCache
    t = TrustCache().get(os.path.join(os.environ["SystemRoot"], "System32", "curl.exe"))
    assert t.system
    with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
        f.write(b"MZ not signed")
    t = TrustCache().get(f.name)
    assert not t.signed and not t.system and t.publisher == ""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    cli = socket.create_connection(srv.getsockname())
    assert tcp_owner(cli.getsockname()[1]) == os.getpid()
    cli.close(), srv.close()
    import pydivert
    ok, _, msg = pydivert.WinDivert.check_filter(
        "outbound and tcp and !tcp.Syn and !tcp.Rst and (ip.DstAddr == 1.2.3.4 or ipv6.DstAddr == 2606:4700::1)")
    assert ok, msg
    ok, _, msg = pydivert.WinDivert.check_filter("outbound and !loopback and udp.DstPort == 443")
    assert ok, msg
    # a reset built from a bare ACK (no payload) must still be valid: this is what cutting open connections sends
    bare = pydivert.PacketBuilder().ipv4("10.0.0.5", "128.116.44.3").tcp(50300, 443).build()
    bare.tcp.seq_num, bare.tcp.ack_num, bare.tcp.ack = 42, 77, True
    r1, r2 = reset_packets(bare)
    assert r1.tcp.rst and r1.tcp.seq_num == 77 and r1.tcp.ack_num == 42 and r2.tcp.seq_num == 42
    for st_ in (s, strict):
        ok, _, msg = pydivert.WinDivert.check_filter(build_filter(st_))
        assert ok, msg
    # the resets that make a blocked connection fail at once
    hello_pkt = pydivert.PacketBuilder().ipv4("10.0.0.5", "162.159.128.233").tcp(50123, 443).payload(hello).build()
    hello_pkt.tcp.seq_num, hello_pkt.tcp.ack_num, hello_pkt.tcp.ack = 1000, 7000, True
    hello_pkt.interface = (7, 0)
    to_prog, to_srv = reset_packets(hello_pkt)
    assert (to_prog.src_addr, to_prog.src_port, to_prog.dst_addr, to_prog.dst_port) == \
        ("162.159.128.233", 443, "10.0.0.5", 50123)
    assert to_prog.tcp.rst and to_prog.tcp.seq_num == 7000 and to_prog.tcp.ack_num == 1000 + len(hello)
    assert to_prog.is_inbound and to_prog.interface == (7, 0) and not to_prog.payload
    assert to_srv.is_outbound and to_srv.tcp.rst and to_srv.tcp.seq_num == 1000 and to_srv.dst_port == 443
    syn = pydivert.PacketBuilder().ipv6("fd00::5", "2606:4700::1").tcp(50124, 443).build()
    syn.tcp.seq_num, syn.tcp.syn = 0xFFFFFFFF, True
    (refuse,) = reset_packets(syn)
    assert refuse.tcp.rst and refuse.tcp.ack and refuse.tcp.ack_num == 0 and refuse.dst_addr == "fd00::5"
    # the block page that answers a plain-HTTP request to a blocked site
    from .engine import block_page_packets
    req = b"GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n"
    get = pydivert.PacketBuilder().ipv4("10.0.0.5", "203.0.113.9").tcp(50200, 80).payload(req).build()
    get.tcp.seq_num, get.tcp.ack_num, get.tcp.ack = 500, 900, True
    page, rst = block_page_packets(get, "evil.com<script>", True)
    text = bytes(page.payload).decode()
    assert text.startswith("HTTP/1.1 403") and "This site is blocked by Leash" in text
    assert "evil.comscript" in text and "<script>" not in text                 # the host cannot inject markup
    assert page.is_inbound and page.tcp.fin and page.tcp.seq_num == 900 and page.tcp.ack_num == 500 + len(req)
    assert int(text.split("Content-Length: ")[1].split("\r\n")[0]) == len(text.split("\r\n\r\n", 1)[1].encode())
    assert rst.is_outbound and rst.tcp.rst and len(bytes(page.raw)) < 1400     # fits in one packet
    # checksum of the built reset must verify: sum over pseudo-header + segment is 0xFFFF
    raw = bytes(to_prog.raw)
    seg = raw[20:]
    pseudo = raw[12:20] + struct.pack(">BBH", 0, 6, len(seg))
    data_ = pseudo + seg + (b"\x00" if len(seg) % 2 else b"")
    total = sum(struct.unpack(f">{len(data_) // 2}H", data_))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    assert total == 0xFFFF, hex(total)
    return "selftest ok"


if __name__ == "__main__":
    print(run())
    sys.exit(0)
