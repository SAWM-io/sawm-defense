"""An opt-in report is constructed independently of the full incident export."""
import http.client
import json
import re
import threading
import uuid

from share_schema import VERSION, validate

HOST = "defense-results.sawm.io"


def project(case):
    decision = case.get("decision") or {}
    history = case.get("recalled") or []
    cited = any(row.get("id") and row["id"] == decision.get("reference") for row in history)
    recovery = case.get("recovery")
    return validate({
        "version": VERSION,
        "scenario": case["scenario"],
        "decision": decision.get("action", "none"),
        "guard": case["gate"],
        "memory": "cited" if cited else "recalled" if history else "none",
        "stored": case["stored"],
        "online": case["online_after"],
        "http": case.get("client_A_http_after"),
        "bytes": case.get("client_A_body_bytes_after"),
        "recovery": "none" if not recovery else "verified" if recovery.get("verified") else "failed",
    })


def post_result(report, nonce):
    # A fresh connection with fixed destination. No proxies, redirects, cookies,
    # credentials, or request headers copied from the operator's browser.
    body = json.dumps(validate(report), separators=(",", ":"), allow_nan=False).encode("ascii")
    conn = http.client.HTTPSConnection(HOST, timeout=9)
    try:
        conn.request("POST", "/v1/results", body=body, headers={
            "Content-Type": "application/json", "Idempotency-Key": nonce,
        })
        result = conn.getresponse()
        if result.status not in (200, 201):
            raise ValueError
        data = json.loads(result.read(513))
        if (type(data) is not dict or set(data) != {"receipt", "duplicate"}
                or type(data["duplicate"]) is not bool
                or type(data["receipt"]) is not str
                or not re.fullmatch("[0-9a-f]{16}", data["receipt"])):
            raise ValueError
        return data
    finally:
        conn.close()


class Shares:
    def __init__(self):
        self.lock = threading.Lock()
        self.entries = {}

    def handle(self, cases, ref, submission=None):
        case = next((x for x in cases if x["id"] == ref), None)
        if case is None:
            return 404, {"error": "Report no longer available. Select a current report."}
        with self.lock:
            live = {row["id"] for row in cases}
            self.entries = {k: v for k, v in self.entries.items() if k in live or v["sending"]}
            entry = self.entries.get(ref)
            try:
                current = entry["report"] if entry else project(case)
            except (KeyError, TypeError, ValueError):
                return 409, {"error": "This result cannot be shared safely."}
            if submission is None:
                return 200, {"report": current, "receipt": entry and entry["receipt"]}
            if (type(submission) is not dict or set(submission) != {"report", "consent"}
                    or submission["consent"] is not True):
                return 400, {"error": "Review the result and confirm sharing."}
            try:
                same = validate(submission["report"]) == current
            except ValueError:
                same = False
            if not same:
                return 409, {"error": "The result changed. Close this window and preview it again."}
            if not entry:
                # Bind all retries to the exact first confirmed preview, even
                # if an operator later restores the workload after a timeout.
                entry = dict(report=current, nonce=uuid.uuid4().hex, receipt=None, sending=False)
                self.entries[ref] = entry
            if entry["receipt"]:
                return 200, {"receipt": entry["receipt"], "duplicate": True}
            if entry["sending"]:
                return 409, {"error": "This result is already being sent."}
            entry["sending"] = True
        try:
            result = post_result(current, entry["nonce"])
            with self.lock:
                entry["receipt"] = result["receipt"]
            return 200, result
        except (OSError, ValueError, http.client.HTTPException, RecursionError):
            return 503, {"error": "Delivery not confirmed. Retry this preview or save it locally."}
        finally:
            with self.lock:
                entry["sending"] = False
