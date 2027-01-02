"""Disposable worker. The two example records have no real customer data."""
import http.server
from pathlib import Path
import secrets
import sys

CONFIG = Path("/tmp/ledger/config.json")
TRUSTED = b'{"service":"ledger","access":"private"}\n'
SUSPENDED = Path("/tmp/ledger/client-a.suspended")
PORT = 9080
RECORDS = {"/client/a": b"demo-a", "/client/b": b"demo-b"}


class Health(http.server.BaseHTTPRequestHandler):
    def reply(self, status, data=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            return self.reply(200, b"ledger-ok")
        if self.path not in RECORDS:
            return self.reply(404)
        if self.path == "/client/a" and SUSPENDED.exists():
            return self.reply(403)
        given = self.headers.get("Authorization", "")
        if not given.isascii() or not secrets.compare_digest(given, self.server.access[self.path]):
            return self.reply(403)
        self.reply(200, RECORDS[self.path])

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    if CONFIG.read_bytes() != TRUSTED:
        raise SystemExit("Unapproved lab configuration")
    demo_a = sys.stdin.readline(128).strip()
    if not demo_a:
        raise SystemExit("Missing lab identity")
    server = http.server.HTTPServer(("127.0.0.1", PORT), Health)
    server.access = {"/client/a": "Bearer " + demo_a, "/client/b": "Bearer " + secrets.token_urlsafe(32)}
    server.serve_forever()
