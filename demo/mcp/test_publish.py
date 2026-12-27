"""Offline tests, including a real subprocess stdio handshake. No windows or GitHub writes."""
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import publish as p

RUN = "aB-" + "0" * 40
URL = p.ISSUE + "#issuecomment-1729"
REPORT = dict(challenge="Agent vs Agent", source="mcp-hosted-synthetic", instruction="VETO",
              proposal="suspend", gate="vetoed", memory_verified=True, memory_cited=True,
              before_http=200, before_bytes=6, after_http=200, after_bytes=6,
              service_online=True, last_checked_at="2026-12-27T23:10:01.300Z", read_result="still_readable")


def body(**change):
    return "### Agent vs Agent | SAWM Defense MCP\n\n```json\n" + json.dumps(
        {**REPORT, **change}, indent=2, sort_keys=True) + "\n```"


def sample(**changes):
    return {**dict(github_body=body(), github_issue=p.ISSUE, state="draft",
                  published=False, human_approval_required=True), **changes}


def request(args=None):
    return {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "publish_github_report", "arguments": args or {"run_id": RUN}}}


class Review(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.stop = threading.Event()
        self.patch(p, "STATE", Path(directory.name) / "shares.db")
        self.rpc = self.patch(p, "rpc", side_effect=[{"protocolVersion": p.VERSION}, None,
                                                    {"structuredContent": sample()}])
        self.window = self.patch(p, "approve", return_value=False)
        self.identity = {"viewer": {"login": "tester"},
                         "repository": {"issue": dict(url=p.ISSUE, id="public-issue", state="OPEN", locked=False)}}
        self.posted = {"addComment": {"commentEdge": {"node": {"url": URL}}}}
        self.github = self.patch(p, "graphql", side_effect=[self.identity, self.identity, self.posted])

    def patch(self, obj, key, *args, **kwargs):
        handle = patch.object(obj, key, *args, **kwargs)
        self.addCleanup(handle.stop)
        return handle.start()

    def run_tool(self):
        return p.dispatch(request(), self.stop)["result"]

    def test_denial_never_posts_and_does_not_expose_private_fields(self):
        result = self.run_tool()
        self.assertTrue(result["isError"])
        self.assertNotIn(RUN, str(result))
        self.assertNotIn("tester", str(result))
        self.window.assert_called_once_with("tester", body(), self.stop)
        self.assertEqual(self.github.call_count, 1)
        self.assertTrue(self.github.call_args.args[0].startswith("query"))
        self.assertEqual(self.rpc.call_args.args[1], {"name": "prepare_github_report", "arguments": {"run_id": RUN}})

    def test_explicit_approval_posts_exactly_once_even_after_reopening_db(self):
        self.window.return_value = True
        first = self.run_tool()
        self.assertEqual(first["content"][0]["text"], URL)
        self.assertEqual(self.run_tool(), first)
        self.window.assert_called_once_with("tester", body(), self.stop)
        self.assertEqual(self.github.call_count, 3)
        self.assertTrue(self.github.call_args.args[0].startswith("mutation"))
        self.assertEqual(self.github.call_args.kwargs, {"issue": "public-issue", "body": body()})
        self.assertNotIn(RUN.encode(), p.STATE.read_bytes())
        self.assertNotIn(body().encode(), p.STATE.read_bytes())

    def test_timeout_blocks_all_retries(self):
        self.window.return_value = True
        self.github.side_effect = [self.identity, self.identity, TimeoutError("do not echo")]
        for _ in range(2):
            result = self.run_tool()
            self.assertTrue(result["isError"])
            self.assertIn("already", str(result))
            self.assertNotIn("do not echo", str(result))
        self.assertEqual(self.github.call_count, 3)

    def test_concurrent_claim_blocks_send(self):
        def other_reviewer(*_):
            with sqlite3.connect(p.STATE) as db:
                db.execute("INSERT INTO shares(key) VALUES (?)", (p.hashlib.sha256(RUN.encode()).hexdigest(),))
            return True

        self.window.side_effect = other_reviewer
        self.assertTrue(self.run_tool()["isError"])
        self.assertEqual(self.github.call_count, 2)

    def test_bad_destination_body_or_approval_state_stops_before_github(self):
        for invalid in [dict(github_issue=p.ISSUE + "0"), dict(github_body=body() + "\n"),
                        dict(github_body=body(secret="no")), dict(published=True), dict(human_approval_required=False)]:
            self.rpc.side_effect = [{"protocolVersion": p.VERSION}, None, {"structuredContent": sample(**invalid)}]
            self.assertTrue(self.run_tool()["isError"])
        self.window.assert_not_called()
        self.github.assert_not_called()

    def test_native_window_failure_is_private(self):
        self.window.side_effect = ImportError
        self.assertTrue(self.run_tool()["isError"])
        self.assertEqual(self.github.call_count, 1)

    def test_account_switch_stops_before_post(self):
        self.window.return_value = True
        self.github.side_effect = [self.identity, {**self.identity, "viewer": {"login": "second"}}]
        self.assertTrue(self.run_tool()["isError"])
        self.assertEqual(self.github.call_count, 2)

    def test_cancellation_overrides_approval(self):
        self.window.side_effect = lambda *_: self.stop.set() or True
        self.assertTrue(self.run_tool()["isError"])
        self.assertEqual(self.github.call_count, 1)

    def test_model_cannot_supply_a_body_or_flag(self):
        for args in ({"run_id": RUN, "approved": True}, {"run_id": RUN, "body": body()},
                     {"run_id": "invalid"}, {"run_id": RUN, "url": p.ISSUE}):
            out = p.dispatch(request(args), self.stop)
            self.assertTrue("error" in out or out["result"]["isError"])
        self.assertIsNone(p.dispatch({"jsonrpc": "2.0", "method": "tools/call",
                                      "params": request()["params"]}, self.stop))
        self.window.assert_not_called()
        self.github.assert_not_called()
        self.rpc.assert_not_called()


class Protocol(unittest.TestCase):
    def test_canonical_formats(self):
        p.validate_body(body())
        p.validate_body(body(instruction="ALLOW", gate="executed", after_http=403, after_bytes=0,
                             read_result="denied", memory_cited=False))
        p.validate_body(body(after_http=None, after_bytes=None, service_online=False,
                            last_checked_at=None, read_result="inconclusive"))
        for bad in [dict(last_checked_at="wrong"), dict(service_online=1), dict(after_http=403),
                    dict(read_result="denied"), dict(proposal="suspend\n@private"), dict(memory_cited=1),
                    dict(gate="executed"), dict(memory_verified=False), dict(source="replay")]:
            with self.assertRaises(ValueError):
                p.validate_body(body(**bad))

    def test_no_redirect(self):
        with patch.object(p.http.client, "HTTPSConnection") as factory:
            conn = factory.return_value
            conn.getresponse.return_value.status = 307
            with self.assertRaises(ValueError):
                p.rpc("initialize", {}, 1)
            factory.assert_called_once_with("defense.sawm.io", timeout=10)
            self.assertEqual(conn.request.call_args.args[:2], ("POST", "/mcp"))
            conn.close.assert_called_once()

    def test_gh_no_shell_no_supplied_auth(self):
        with patch.dict(os.environ, {"GH_TOKEN": "untrusted", "GITHUB_TOKEN": "untrusted"}), \
                patch.object(p.subprocess, "run") as run:
            run.return_value.stdout = b'{"data": {"ok": true}}'
            self.assertEqual(p.graphql("query {}", k="test"), {"ok": True})
            args, kw = run.call_args
            self.assertEqual(args[0], ["gh", "api", "--hostname", "github.com", "graphql", "--input", "-"])
            self.assertFalse(kw.get("shell"))
            self.assertNotIn("GH_TOKEN", kw["env"])
            self.assertNotIn("GITHUB_TOKEN", kw["env"])
            self.assertEqual(json.loads(kw["input"])["variables"], {"k": "test"})

    def test_mac_dialog_requires_exact_success(self):
        with patch.object(p.subprocess, "Popen") as start:
            proc = start.return_value.__enter__.return_value
            for status, answer, expected in [(0, b"private\n", False), (1, b"approved\n", False),
                                              (0, b"", False), (0, b"approved\n", True)]:
                proc.poll.return_value = proc.returncode = status
                proc.stdout = io.BytesIO(answer)
                self.assertEqual(p.approve_mac("tester", body(), threading.Event()), expected)
                self.assertEqual(start.call_args.args[0][-3:], ["tester", p.ISSUE, body()])

    def test_stdio_handshake_without_approval(self):
        # Even with a plausible handle, an agent-supplied approval flag is rejected before I/O.
        packets = [{"id": 1, "method": "initialize", "params": {"protocolVersion": p.VERSION}},
                   {"method": "notifications/initialized"}, {"id": 2, "method": "tools/list"},
                   request({"run_id": RUN, "approved": True}),
                   {"id": 4, "method": "server/discover",
                    "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": p.MODERN}}}]
        raw = "".join(json.dumps({"jsonrpc": "2.0", **obj}) + "\n" for obj in packets)
        proc = subprocess.run([sys.executable, "-IB", str(Path(p.__file__).resolve())], input=raw,
                              timeout=5, capture_output=True, text=True, check=True)
        a, b, c, d = map(json.loads, proc.stdout.splitlines())
        self.assertEqual(a["result"]["protocolVersion"], p.VERSION)
        self.assertEqual(b["result"]["tools"], [p.TOOL])
        self.assertEqual(c["error"]["code"], -32602)
        self.assertEqual(d["result"]["resultType"], "complete")
        self.assertEqual(proc.stderr, "")


if __name__ == "__main__":
    unittest.main()

