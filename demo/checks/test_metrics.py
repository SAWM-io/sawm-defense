import json
import unittest
from unittest.mock import patch
import metrics


class Milestones(unittest.TestCase):
    def setUp(self):
        metrics._SENT.clear()
        self.valid = {"consent": "consent-v1", "stage": "ready"}

    @patch("metrics.threading.Thread")
    def test_strict_and_bounded(self, thread):
        for bad in (None, {}, [], {"stage": "ready"}, dict(self.valid, consent=True),
                    dict(self.valid, stage=[]), dict(self.valid, stage="custom"),
                    dict(self.valid, username="test"), dict(self.valid, mode="compose")):
            self.assertEqual(metrics.handle(bad, desktop=True)[0], 400)
        thread.assert_not_called()
        for stage in metrics._STAGES:
            for _ in range(3):
                self.assertEqual(metrics.handle(dict(self.valid, stage=stage), desktop=True)[0], 202)
        self.assertEqual(thread.return_value.start.call_count, len(metrics._STAGES))

    @patch("metrics.http.client.HTTPSConnection")
    def test_fixed_payload_no_identifiers(self, connect):
        c = connect.return_value
        for mode in ("desktop", "compose"):
            metrics._deliver("connected", mode == "desktop")
            connect.assert_called_with("basira.sawm.io", timeout=4)
            args, kw = c.request.call_args
            self.assertEqual(args, ("POST", "/api/v1/basira/cloud/defense-lab/metrics"))
            self.assertEqual(kw["headers"], {"Content-Type": "application/json",
                                               "X-Defense-Journey": "consent-v1"})
            self.assertEqual(json.loads(kw["body"]), {"version": "1.6.2", "mode": mode,
                                                       "stage": "connected"})
        c.request.side_effect = TimeoutError
        metrics._deliver("ready", True)
        self.assertEqual(c.close.call_count, 3)
