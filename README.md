# Leash

Keeps your data on a leash. Leash checks the first packet of every new connection
and blocks programs from reaching the places malware sends stolen data: Discord
webhooks, the Telegram bot API, paste sites, anonymous file hosts and tunnels.

![Leash dashboard](screenshots/1_overview.png)

## Install

Download `Leash-Setup.exe` from the Releases page, or build it yourself (see Build). It asks for administrator rights, plays the intro,
lets you pick what to block, and installs to `C:\Program Files\Leash`.
Uninstall from Windows "Installed apps".

## How it decides

1. **Your own rule wins.** Allow or Block a program in the dashboard and that is final.
2. **Known ways out.** If the destination is on a blocked list, only that service's
   own signed app (Discord for Discord) or a real, signed browser may go there.
3. **Strict mode (off by default).** A program with no verified publisher cannot go
   online at all until you allow it.

"Learning" means two things: Leash verifies each program's publisher signature with
Windows and remembers the result, and it remembers every Allow or Block you choose.
It does not trust a program just because it runs often; malware runs often too.

## Blocklist, threats and reports

- **Blocklist tab.** Type a link and that site is blocked for every program, browsers
  included, until you unblock it. To block a program, use Block on the Programs tab.
- **Known phishing sites.** Leash downloads the OpenPhish community list every four
  hours and blocks the sites on it.
- **Threats tab.** An unsigned program caught reaching an exfiltration destination or
  a phishing site is flagged as suspected malware, cut off from the internet, and
  scanned with Microsoft Defender. You can kill it, allow it, or report it.
- **Reports.** Report builds a plain-text report (your Windows user name is removed).
  "Send to ..." copies it and opens the official review page; you paste and submit.
  Leash never submits a report by itself.

## Stealer defences

- **Guard saved passwords.** Windows audits reads of browser password, cookie and key
  files (and Discord's key). Any program that is not the browser, and is unsigned or a
  script host such as PowerShell, is frozen and cut off the moment it opens one.
- **Lock down risky downloads.** An unsigned program running from Downloads, Temp or
  AppData gets no internet until you allow it.
- **Raw IP addresses.** An unsigned program connecting to a bare IP with no site name
  is blocked.
- **Freeze.** A flagged program is suspended, not just blocked. Allow wakes it; Kill ends it.

## Endpoint, network and data watching

- **Who started whom (EDR).** Every threat records the chain of programs that led to it.
  A script host started by a document app such as Word is frozen.
- **Startup watch (EDR).** A new startup entry that runs an unsigned program or a script is flagged.
- **Beaconing (NDR).** An unsigned program that calls one server on a fixed timer is flagged.
- **Protected folders (DLP).** An untrusted program that reads 20 or more files from a folder
  you protect within 10 seconds is frozen.
- **Timeline.** Each threat report lists what the program did, in order.

Leash runs in user mode on one PC. Malware that already has admin rights can stop it, and it
cannot see inside encrypted traffic or inside a trusted program that has been injected into.

`dist/LeashTest.exe` is a harmless fake stealer for trying these out. It sends only
the text "LEASH TEST" and throws away the 16 bytes it reads.

Leash is not an antivirus: it does not scan files or memory. It catches malware by
what it does, and asks Defender for a verdict on the file. A stealer that injects into
a trusted, signed program is not caught.

## Why it is fast

The driver filter passes only the first packet of each connection (the TLS hello or
HTTP request) to Leash. Everything after that never leaves the kernel. Verdicts for
a program already seen are a dictionary lookup.

## Known limits

- TCP only. A program using QUIC (UDP) to a blocked host is not stopped.
- Encrypted Client Hello hides the host name; Leash then falls back to DNS answers
  it has seen, which DNS-over-HTTPS also hides.
- Malware that injects into a trusted program (a browser, Discord) inherits its trust.
- The setup exe is not code-signed, so SmartScreen will warn on other PCs.

## Develop

```powershell
.venv\Scripts\python main.py --selftest
.venv\Scripts\python main.py --shots screenshots
.venv\Scripts\python build.py
```

`leash/core.py` holds the rules, `engine.py` the packet capture, `trust.py` the
signature check, `app.py` the dashboard, `installer.py` setup and uninstall.
