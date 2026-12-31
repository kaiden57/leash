"""The "This site is blocked by Leash" page, served from this PC only.

A browser cannot be shown a custom page on an https:// address, so Leash opens
its own page in a new tab instead. The page lives on 127.0.0.1 and every link
carries a random token, so no website can press Unblock behind your back.
"""
import html
import secrets
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .core import clean_host

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Blocked by Leash</title><meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
background:#0a0a0b;color:#f2f2f2;font-family:Segoe UI,system-ui,sans-serif;text-align:center}}
main{{padding:24px;max-width:560px}}
.mark{{letter-spacing:.5em;font-size:13px;color:#8b8b92;margin-bottom:28px}}
h1{{font-weight:300;font-size:36px;margin:0 0 14px}}
p{{color:#8b8b92;margin:8px 0;font-size:15px;line-height:1.5}}
b{{color:#f2f2f2;font-weight:600}}
a.btn{{display:inline-block;margin-top:26px;padding:10px 24px;border-radius:3px;font-weight:600;
font-size:14px;text-decoration:none;background:#f2f2f2;color:#0a0a0b;border:1px solid #f2f2f2}}
a.btn:hover{{background:#fff}}a.btn:focus-visible{{outline:2px solid #3ddc84;outline-offset:3px}}
</style></head><body><main>
<div class="mark">LEASH</div>
<h1>{title}</h1>
<p><b>{host}</b> {why}</p>
<p>{how}</p>
{button}
</main></body></html>"""


def render(kind, host, link=""):
    host = html.escape(host)
    if kind == "site":
        return PAGE.format(title="This site is blocked by Leash", host=host, why="is on your blocklist.",
                           how="Unblock it if you want to open it.",
                           button=f'<a class="btn" href="{html.escape(link)}">Unblock</a>')
    if kind == "feed":
        return PAGE.format(title="This site is blocked by Leash", host=host,
                           why="is listed as a phishing site.",
                           how="If you are sure it is safe, turn off Known phishing sites in Leash Settings.",
                           button="")
    return PAGE.format(title="Unblocked", host=host, why="is no longer blocked.", how="",
                       button=f'<a class="btn" href="https://{host}/">Open {host}</a>')


class BlockPages:
    def __init__(self, is_blocked, unblock):
        """is_blocked(host) -> bool; unblock(host) is called when the user presses Unblock."""
        self.token = secrets.token_urlsafe(24)
        self.is_blocked, self.unblock = is_blocked, unblock
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                url = urlsplit(self.path)
                q = parse_qs(url.query)
                host = clean_host(q.get("site", [""])[0])
                # The Host check stops a website reaching this server under another name;
                # the token stops one guessing its links.
                trusted = (self.headers.get("Host") == f"127.0.0.1:{outer.port}"
                           and secrets.compare_digest(q.get("t", [""])[0], outer.token))
                if not trusted or not host or url.path not in ("/blocked", "/unblock"):
                    return self._send(403, "<h1>Not allowed</h1>")
                if url.path == "/unblock":
                    if outer.is_blocked(host):
                        outer.unblock(host)
                    return self._send(200, render("done", host))
                kind = q.get("kind", ["site"])[0]
                self._send(200, render("feed" if kind == "feed" else "site", host,
                                       f"/unblock?site={host}&t={outer.token}"))

            def _send(self, code, body):
                data = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")   # the token never leaks to the site
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)   # this PC only, any free port
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def url(self, host, kind):
        return f"http://127.0.0.1:{self.port}/blocked?site={host}&kind={kind}&t={self.token}"

    def open_in_browser(self, host, kind):
        # Leash runs as administrator. Going through Explorer opens the tab in
        # the user's normal browser instead of starting a browser as admin.
        subprocess.Popen(["explorer.exe", self.url(host, kind)], creationflags=0x08000000)
