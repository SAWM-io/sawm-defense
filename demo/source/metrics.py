"""Optional, bounded startup milestones. Deliberately separate from accounts and reports."""
import http.client
import json
import threading

_STAGES = frozenset(("ready", "start", "popup_blocked", "connect_failed", "connected",
                     "test_started", "test_failed", "test_completed"))
_LOCK = threading.Lock()
_SENT = set()


def _deliver(stage, desktop):
    # Fixed endpoint, schema and destination. No redirects, retries, cookies, IDs,
    # account client, arbitrary text, timestamps, client logs or on-disk queue.
    body = json.dumps({"version": "1.6.2", "mode": "desktop" if desktop else "compose",
                       "stage": stage}, separators=(",", ":")).encode("ascii")
    conn = http.client.HTTPSConnection("basira.sawm.io", timeout=4)
    try:
        conn.request("POST", "/api/v1/basira/cloud/defense-lab/metrics", body=body,
                     headers={"Content-Type": "application/json", "X-Defense-Journey": "consent-v1"})
        conn.getresponse().read(128)
    except (OSError, http.client.HTTPException):
        pass
    finally:
        conn.close()


def handle(data, *, desktop):
    """At most one attempt per stage for this console process, even across tabs."""
    if (type(data) is not dict or set(data) != {"consent", "stage"}
            or data["consent"] != "consent-v1" or type(data["stage"]) is not str
            or data["stage"] not in _STAGES):
        return 400, {"error": "Unsupported lab milestone."}
    with _LOCK:
        stage = data["stage"]
        if stage not in _SENT:
            _SENT.add(stage)
            try:
                threading.Thread(target=_deliver, args=(stage, desktop), daemon=True).start()
            except RuntimeError:
                pass
    return 202, {"ok": True}
