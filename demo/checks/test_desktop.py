"""Desktop bootstrap and HTTP boundaries. No registry, provider or Basira calls."""
from contextlib import redirect_stdout
from http.client import HTTPMessage
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

import access
import app
import cloud
import guard
import metrics
import wire


class Desktop(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(access, "SECRET", self.root / "access.json"))
        self.enterContext(patch.object(access, "_desktop_session", None))
        self.enterContext(patch.object(app, "DESKTOP_LAB", None))
        self.enterContext(patch.object(wire, "CHANNEL", self.root / "guard.sock"))
        self.ipc = self.enterContext(patch.object(wire, "call"))
        self.exchange = self.enterContext(patch.object(cloud, "exchange"))
        self.https = self.enterContext(patch("http.client.HTTPSConnection"))
        self.metrics = self.enterContext(patch.object(metrics, "handle", return_value=(202, {"ok": True})))
        self.lab = MagicMock()
        self.lab.desktop_call.side_effect = lambda cmd: {"watching": True} if cmd == "state" else {"ok": True}
        self.new_lab = self.enterContext(patch.object(guard.Lab, "desktop", return_value=self.lab))
        self.enterContext(patch.object(app.os, "umask"))
        self.enterContext(patch.object(app.signal, "signal"))
        self.threads = self.enterContext(patch.object(app.threading, "Thread"))
        self.server = self.enterContext(patch("http.server.ThreadingHTTPServer"))
        self.ticket = "test-ticket"

    def boot(self):
        out = io.StringIO()
        with redirect_stdout(out):
            app.start_desktop()
        self.ticket = access.read()["ticket"]
        return out.getvalue()

    def request(self, path, *, post=False, body=b"", host="127.0.0.1:8788",
                changes=None, duplicate=None):
        h = app.Console.__new__(app.Console)
        h.path = path
        h.headers = HTTPMessage()
        fields = {"Host": host, "X-Lab-Ticket": self.ticket}
        if post:
            fields.update({"Origin": "http://" + host, "Content-Type": "application/json",
                           "Content-Length": str(len(body)), "X-Lab-Action": "1"})
        for key, value in (fields | (changes or {})).items():
            if value is not None:
                h.headers[key] = value
        if duplicate:
            h.headers[duplicate] = fields[duplicate]
        h.rfile = io.BytesIO(body)
        h.reply = Mock()
        (h.do_POST if post else h.do_GET)()
        h.reply.assert_called_once()
        args, kwargs = h.reply.call_args
        self.assertNotIn(self.ticket, repr(args))
        self.assertNotIn("sensitive-session", repr(args))
        return kwargs.get("status", 200), args[0]

    def test_image_default_launches_single_container_without_consent_or_cloud_calls(self):
        dockerfile = Path(app.__file__).with_name("Dockerfile").read_text()
        self.assertIn("USER 10001:10001", dockerfile)
        self.assertIn("EXPOSE 8788/tcp", dockerfile)
        self.assertIn('CMD ["python", "-Bu", "app.py", "--desktop"]', dockerfile)
        out = io.StringIO()
        with redirect_stdout(out):
            app.main(["--desktop"])
        self.new_lab.assert_called_once_with()
        self.server.return_value.__enter__.return_value.serve_forever.assert_called_once()
        self.lab.stop.assert_called_once()
        session = access.read()
        self.assertEqual(len(session["ticket"]), 43)
        self.assertEqual(session, dict(ticket=session["ticket"], pairing=True, setup=True, count_tests=False))
        self.assertEqual(out.getvalue().count(session["ticket"]), 1)
        self.assertIn("http://127.0.0.1:8788/#" + session["ticket"], out.getvalue())
        self.assertIn("host port", out.getvalue())
        self.assertFalse(access.SECRET.exists())
        self.ipc.assert_not_called()
        self.exchange.assert_not_called()
        self.metrics.assert_not_called()
        self.https.assert_not_called()
        self.lab.desktop_call.assert_not_called()

    def test_desktop_session_never_reads_or_writes_compose_credentials(self):
        access.SECRET.write_text('{"ticket":"stale","key":"ignore"}')
        self.boot()
        initial = access.read()
        initial["ticket"] = "changed"
        self.assertEqual(access.read()["ticket"], self.ticket)
        with self.assertRaises(FileExistsError):
            access.save({"setup": True})
        with self.assertRaises(SystemExit):
            app.start_desktop()
        self.exchange.return_value = dict(token="sensitive-session", remaining=10,
                                          expires_at=time.time() + 100)
        self.assertEqual(self.request("/api/connect", post=True, body=b'{"code":"example"}',
                                     host="localhost:50201"), (200, {"ok": True}))
        self.exchange.assert_called_once_with("example", count_tests=False)
        self.assertEqual(self.request("/api/state")[1],
                         dict(watching=True, desktop=True, count_tests=False, free=True,
                              remaining=10, expired=False))
        self.assertEqual(self.request("/api/outage", post=True)[0], 200)
        self.assertIn((("arm_free",), {}), self.lab.desktop_call.call_args_list)
        self.assertEqual(self.lab.desktop_call.call_args.args, ("outage",))
        self.ipc.assert_not_called()
        self.assertEqual(json.loads(access.SECRET.read_text()), {"ticket": "stale", "key": "ignore"})

    def test_no_desktop_fallback_for_compose_and_no_cross_mode_channel(self):
        with redirect_stdout(io.StringIO()):
            app.main([])
        self.new_lab.assert_not_called()
        self.assertFalse(access.is_desktop())
        self.assertFalse(app.allowed_host("localhost:59999"))
        wire.CHANNEL.touch()
        with self.assertRaises(SystemExit):
            app.start_desktop()
        self.ipc.return_value = {"watching": True}
        with patch.object(Path, "is_socket", return_value=True), redirect_stdout(io.StringIO()):
            app.main(["--start"])
        self.new_lab.assert_not_called()
        self.ipc.assert_called_once_with("state")
        self.assertTrue(access.SECRET.is_file())
        self.assertFalse(access.is_desktop())

    def test_only_exact_local_origins_and_valid_published_ports(self):
        self.boot()
        for host in ("127.0.0.1:1", "localhost:8788", "localhost:65535", "127.0.0.1:54789"):
            self.assertEqual(self.request("/api/state", host=host)[1],
                             dict(desktop=True, pairing=True, requires_code=True, count_tests=False))
            self.assertEqual(self.request("/api/outage", post=True, host=host)[0], 403)
        for host in ("localhost", "localhost:0", "127.0.0.1:65536", "127.0.0.1:08788",
                     "127.0.0.1:abc", "localhost:1:2", "localhost:８７８８", "localhost.:8788",
                     "localhost.invalid:8788", "example.invalid:8788", "127.1:8788",
                     "0.0.0.0:8788", "127.0.0.1:8788@evil.invalid", "localhost:8788/"):
            self.assertEqual(self.request("/setup-status", host=host)[0], 403, host)
        self.assertEqual(self.request("/setup-status", changes={"X-Lab-Ticket": None}),
                         (200, {"desktop": True, "guard": True, "configured": True}))
        self.assertEqual(self.request("/health", changes={"X-Lab-Ticket": None}),
                         (200, {"ok": True}))
        for changes in ({"Origin": "http://localhost:8788"}, {"Origin": "http://127.0.0.1:55000"},
                        {"Origin": "https://127.0.0.1:8788"}, {"Origin": "null"},
                        {"X-Lab-Ticket": None}, {"X-Lab-Ticket": "other"}):
            self.assertEqual(self.request("/api/state", changes=changes)[0], 403)
            self.assertEqual(self.request("/api/connect", post=True, changes=changes)[0], 403)
        self.lab.desktop_call.assert_not_called()
        self.exchange.assert_not_called()

    def test_metrics_require_ticket_same_origin_action_and_bounded_json(self):
        self.boot()
        data = {"consent": "consent-v1", "stage": "ready"}
        raw = json.dumps(data).encode()
        def send(body=raw, **opts):
            return self.request("/api/metrics", post=True, body=body, **opts)[0]
        for key in ("Host", "Origin", "X-Lab-Ticket", "X-Lab-Action"):
            self.assertEqual(send(duplicate=key), 403)
            self.assertEqual(send(changes={key: None}), 403)
        for header in ("Content-Type", "Content-Length"):
            self.assertEqual(send(duplicate=header), 400)
        for body in (b"", b"[]", b'{"a":1,"a":2}', b"x" * 513):
            self.assertEqual(send(body), 400)
        self.assertEqual(send(changes={"Transfer-Encoding": "chunked"}), 403)
        self.assertEqual(send(changes={"Content-Type": "text/plain"}), 400)
        self.metrics.assert_not_called()
        self.assertEqual(send(host="localhost:41117"), 202)
        self.metrics.assert_called_once_with(data, desktop=True)
        self.exchange.assert_not_called()
        self.lab.desktop_call.assert_not_called()

    def test_no_reflected_request_on_protocol_error(self):
        h = app.Console.__new__(app.Console)
        h.reply = Mock()
        h.send_error(400, "Bad request " + self.ticket)
        self.assertTrue(h.close_connection)
        self.assertNotIn(self.ticket, repr(h.reply.call_args))


class DesktopGuard(unittest.TestCase):
    def test_desktop_call_never_shares_mutable_references(self):
        lab = guard.Lab.__new__(guard.Lab)
        lab.lock = threading.RLock()
        original = {"allow": ["restart"]}
        reply = {"facts": {"initial": True}}
        lab.command = Mock(return_value=reply)
        result = lab.desktop_call(original)
        result["facts"]["initial"] = False
        original["allow"].clear()
        self.assertTrue(reply["facts"]["initial"])
        self.assertEqual(lab.command.call_args.args[0]["allow"], ["restart"])

    def test_restart_only_clears_known_training_files(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        inbox = root / "inbox"
        inbox.mkdir()
        for key, path in dict(CONFIG=root / "config", SUSPENDED=root / "suspended",
                              INBOX=inbox, SAMPLE=inbox / "sample", QUARANTINE=root / "quarantine").items():
            self.enterContext(patch.object(guard, key, path))
        self.enterContext(patch.object(guard.Lab, "__init__", return_value=None))
        guard.CONFIG.write_bytes(guard.DRIFT)
        guard.SUSPENDED.write_bytes(b"hold")
        guard.QUARANTINE.write_bytes(b"unknown")
        with self.assertRaises(RuntimeError):
            guard.Lab.desktop()
        self.assertTrue(guard.SUSPENDED.exists())
        self.assertEqual(guard.QUARANTINE.read_bytes(), b"unknown")
        guard.QUARANTINE.write_bytes(guard.MARKER)
        guard.SAMPLE.symlink_to(guard.QUARANTINE)
        with self.assertRaises(RuntimeError):
            guard.Lab.desktop()
        guard.SAMPLE.unlink()
        guard.Lab.desktop()
        self.assertFalse(guard.SUSPENDED.exists())
        self.assertFalse(guard.QUARANTINE.exists())
