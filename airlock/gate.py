"""The gate: a clicked link lands here, is opened in the sandbox, then judged."""
import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .mail import unwrap
from .sandbox import run
from .verdict import judge

STYLE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width">
<title>Link check</title><style>body{font:17px/1.55 system-ui,sans-serif;max-width:680px;margin:8vh auto;padding:0 20px;color:#16232b}
h1{line-height:1.15}img{max-width:100%;border:1px solid #b9c4ca;border-radius:6px}code{overflow-wrap:anywhere}</style>"""
HEADINGS = {"block": "This link was blocked", "warn": "Be careful with this link", "allow": "Nothing harmful was seen"}


def result_page(url, verdict, report):
    safe = html.escape(url, quote=True)
    out = [STYLE, f"<h1>{HEADINGS[verdict.action]}</h1><p><code>{safe}</code></p>"]
    if verdict.reasons:
        out.append("<ul>" + "".join(f"<li>{html.escape(s)}</li>" for _, s in verdict.reasons) + "</ul>")
    if verdict.action != "block":
        out.append(f'<p><a rel="noreferrer" href="{safe}">Continue to the site</a></p>')
    if report.get("screenshot"):
        out.append("<p>What the sandbox saw (a picture, not the live page):</p>"
                   f'<img alt="Screenshot of the page" src="data:image/jpeg;base64,{html.escape(report["screenshot"])}">')
    return "".join(out)


def make_server(port, key, lab=None, bait=False, inbox="", isolation="auto"):
    slots = threading.Semaphore(2)  # sandboxes running at the same time

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            parts = urlsplit(self.path)
            query = {k: v[0] for k, v in parse_qs(parts.query).items()}
            if parts.path == "/" and inbox:
                return self.reply(200, STYLE + inbox)
            url = unwrap(query.get("u", ""), query.get("s", ""), key)
            if parts.path not in ("/open", "/result") or url is None:
                return self.reply(404, STYLE + "<h1>Unknown link</h1>")
            if parts.path == "/open":
                return self.reply(200, STYLE + '<meta http-equiv="refresh" content="0;url=/result?'
                                  + html.escape(parts.query, quote=True)
                                  + '"><h1>Opening this link in a sandbox</h1><p>This takes a few seconds.</p>')
            with slots:
                report = run(url, lab=lab, bait=bait, isolation=isolation)
            verdict = judge(report)
            self.reply(403 if verdict.action == "block" else 200, result_page(url, verdict, report))

        def reply(self, status, body):
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)
