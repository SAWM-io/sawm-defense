"""Basira and SAWM client for a single dedicated synthetic lab entity.

Grant its ACL v2 principal read and write on that entity only. API scopes:
events:write, tsst:recall, memory:recall (alternate lookup) and sawm:run.
The adapter accepts controller-generated data, never raw request bodies.
"""
import hashlib
import http.client
import json
import re
import secrets
import time
import personal_model

model_status = personal_model.model_status


class CloudError(Exception):
    """Only fixed, non-sensitive public messages go to the dashboard."""


class _ColdIndex(CloudError):
    pass


class _UseRecall(CloudError):
    pass


_HOST = "basira-api.sawm.io"
_FREE_HOST = "basira.sawm.io"
_FREE_PATH = "/api/v1/basira/cloud/defense-lab/"
_FREE_ROUTES = ("recall:tsst", "recall", "assertions", "sawm/responses", "personal-decision")
FREE_LINK = "https://basira.sawm.io/defense-lab?lang=en"
_NO_DECISIONS = "No free lab decisions remain. No paid fallback. Try again with a fresh code after the 24-hour renewal."
_EXPIRED = "This lab session expired or was revoked. Save your reports and restart with a new code."
_BAD_CODE = "Check your temporary code or request a new one in Basira."
_LAB_USER_AGENT = "SAWM-Defense-Lab/1"
_LIMIT = 192 * 1024
_INVALID = "Basira returned an unverifiable response. The lab did not accept it."
_MISSING = "No verified record for this run is visible yet. Retry after indexing."
_INCOMPLETE = "SAWM did not complete this decision. No recommendation was accepted."


def _matches(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise CloudError(_INVALID)
    return result


def _object(raw):
    try:
        value = json.loads(raw, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise CloudError(_INVALID) from None
    if not isinstance(value, dict):
        raise CloudError(_INVALID)
    return value


def _ids(case_id):
    if not _matches(r"[a-f0-9]{32}", case_id):
        raise CloudError("A valid lab run ID is required.")
    return "defense.case." + case_id, "defense.evidence." + case_id


def _digest(text):
    try:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
    except UnicodeError:
        raise CloudError(_INVALID) from None


def _read(response, conn, deadline):
    data = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        if conn.sock is not None:
            conn.sock.settimeout(remaining)
        chunk = response.read1(min(8192, _LIMIT + 1 - len(data)))
        if not chunk:
            if response.length:
                raise CloudError(_INVALID)
            return data.decode("utf-8")
        data.extend(chunk)
        if len(data) > _LIMIT:
            raise CloudError(_INVALID)


def exchange(code, *, count_tests=False):
    """Redeem a single-use code once. Only the scoped session survives this call."""
    if not isinstance(code, str) or not code.isascii():
        raise CloudError(_BAD_CODE)
    code = code.strip().upper()
    if not _matches(r"(?:[A-Z2-7]{20}|(?:[A-Z2-7]{4}-){4}[A-Z2-7]{4})", code):
        raise CloudError(_BAD_CODE)
    compact = code.replace("-", "")
    canonical = "-".join(compact[i:i+4] for i in range(0, 20, 4))
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if count_tests is True:
        headers["User-Agent"] = _LAB_USER_AGENT
    deadline = time.monotonic() + 15
    conn = http.client.HTTPSConnection(_FREE_HOST, timeout=15)
    try:
        conn.request("POST", _FREE_PATH + "exchange", headers=headers,
                     body=json.dumps({"code": canonical}).encode("ascii"))
        with conn.getresponse() as response:
            if response.status == 402:
                raise CloudError(_NO_DECISIONS)
            if response.status == 429:
                raise CloudError("Too many code attempts. Wait before requesting a new code.")
            if response.status in (400, 401, 403, 404, 409, 410, 422):
                raise CloudError(_BAD_CODE)
            if response.status != 200 or response.headers.get_content_type() != "application/json":
                raise CloudError("Basira could not confirm the code. Request a new code and try again.")
            session = _object(_read(response, conn, deadline))
    except (OSError, ValueError, http.client.HTTPException):
        raise CloudError("Connection interrupted. Request a fresh lab code in Basira.") from None
    finally:
        conn.close()
    fields = ("space", "entity", "token", "expires_at", "remaining")
    if not all(name in session for name in fields):
        raise CloudError(_INVALID)
    credentials = {name: session[name] for name in fields}
    client = Client.from_lab(credentials)
    if client.expires_at <= time.time():
        raise CloudError(_BAD_CODE)
    return credentials


def knowledge_ms(value):
    from datetime import datetime
    if type(value) is not str or len(value) > 40:
        raise CloudError(_INVALID)
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None or dt.microsecond % 1000:
            raise ValueError
        ms = round(dt.timestamp() * 1000)
        if not 0 < ms < 2**53:
            raise ValueError
        return ms
    except (ValueError, OverflowError, OSError):
        raise CloudError(_INVALID) from None


class Client:
    def __init__(self, space: str, entity: str, key: str, *, count_tests: bool = False,
                 free=False, expires_at=None, remaining=None):
        if not (_matches(r"mem_[A-Za-z0-9_-]{4,80}", space)
                and _matches(r"ent_[a-f0-9]{32}", entity)):
            raise CloudError(_INVALID if free else "Check the demo space, entity ID and Basira service key.")
        if free is True:
            if not (_matches(r"dlv1_[A-Za-z0-9_-]{43}", key) and type(expires_at) is int
                    and 0 <= expires_at < 2**53 and type(remaining) is int and 0 <= remaining <= 10):
                raise CloudError(_INVALID)
        elif free is not False or not _matches(r"bsr_(?:live|test)_[a-z0-9-]{12,64}_[A-Za-z0-9_-]{32,256}", key):
            raise CloudError("Check the demo space, entity ID and Basira service key.")
        self.free = free
        self.expires_at = expires_at
        self.remaining = remaining
        self.space = space
        self.entity = entity
        self._key = key
        self._count_tests = count_tests is True

    @classmethod
    def from_lab(cls, auth):
        return cls(auth.get("space"), auth.get("entity"), auth.get("token"),
                   count_tests=auth.get("count_tests") is True, free=True,
                   expires_at=auth.get("expires_at"), remaining=auth.get("remaining"))

    def _post(self, path, body, request_id=None, timeout=30):
        if timeout <= 0:
            raise CloudError("The Basira request timed out.")
        stream = path == "sawm/responses"
        if self.free:
            if path not in _FREE_ROUTES:
                raise CloudError(_INVALID)
            if self.expires_at <= time.time():
                raise CloudError(_EXPIRED)
            if (stream or path == "personal-decision") and self.remaining == 0:
                raise CloudError(_NO_DECISIONS)
            host, route = _FREE_HOST, _FREE_PATH + path
        else:
            host, route = _HOST, f"/api/v1/basira/spaces/{self.space}/{path}"
        accept = "text/event-stream" if stream else "application/json"
        headers = {"Authorization": "Bearer " + self._key, "Content-Type": "application/json",
                   "Accept": accept}
        if self._count_tests and path in ("sawm/responses", "assertions", "personal-decision"):
            headers["User-Agent"] = _LAB_USER_AGENT
        if request_id:
            headers["Idempotency-Key"] = request_id
        payload = json.dumps({**body, "entity_id": self.entity}).encode("utf-8")
        deadline = time.monotonic() + timeout
        # Direct, verified TLS. No proxy environment or redirect handling.
        conn = http.client.HTTPSConnection(host, timeout=timeout)
        try:
            conn.request("POST", route, body=payload, headers=headers)
            with conn.getresponse() as response:
                if self.free:
                    if response.status in (401, 403):
                        self.expires_at = 0
                        raise CloudError(_EXPIRED)
                    if response.status == 402:
                        self.remaining = 0
                        raise CloudError(_NO_DECISIONS)
                    if response.status == 422:
                        raise CloudError("This request is outside the free lab scenario.")
                    if response.status == 429:
                        raise CloudError("The free lab is busy. Wait before trying again.")
                    remaining = response.getheader("X-Lab-Remaining")
                    if remaining is not None:
                        if not _matches(r"(?:[0-9]|10)", remaining):
                            raise CloudError(_INVALID)
                        self.remaining = int(remaining)
                    elif path == "personal-decision" and response.status == 200:
                        raise CloudError(_INVALID)
                    elif stream and response.status == 200:
                        self.remaining -= 1
                if path == "recall:tsst":
                    if response.status == 503:
                        raise _ColdIndex(_MISSING)
                    if response.status in (403, 404):
                        # /recall independently enforces ACLs on the same entity.
                        raise _UseRecall("Scoped temporal recall is unavailable.")
                if response.status in (401, 403):
                    raise CloudError("Check service key scopes and entity read/write grants.")
                if response.status == 429:
                    raise CloudError("Cloud usage limit reached. Check the demo account quota.")
                if response.status != 200:
                    raise CloudError("The cloud service did not confirm the request.")
                if response.headers.get_content_type() != accept:
                    raise CloudError(_INVALID)
                raw = _read(response, conn, deadline)
                return raw if stream else _object(raw)
        except (OSError, ValueError, http.client.HTTPException):
            raise CloudError("Cloud connection interrupted. Retry this run.") from None
        finally:
            conn.close()

    def _scope(self, data, schema):
        if (data.get("schema") != schema or data.get("memory_space_id") != self.space
                or data.get("entity_id") != self.entity):
            raise CloudError(_INVALID)

    def remember(self, case_id: str, text: str, *, provenance="synthetic-defense-lab") -> str:
        claim, candidate = _ids(case_id)
        if provenance not in ("synthetic-defense-lab", "server-defense"):
            raise CloudError("Unknown memory record source.")
        if (type(text) is not str or not 1 <= len(text) <= 1100 or text.strip() != text
                or self._key in text):
            raise CloudError("Provide a short, synthetic lab record without surrounding whitespace.")
        body = {"claim_key": claim, "candidate_id": candidate, "content": text,
                "epistemic_status": "reported", "confidence": 1.0,
                "provenance_key": provenance}
        receipt = self._post("assertions", body, self.entity + "." + claim)
        self._scope(receipt, "basira-assertion/v1")
        if not (receipt.get("status") == "completed" and receipt.get("claim_key") == claim
                and receipt.get("candidate_id") == candidate
                and type(receipt.get("revision")) is int and receipt["revision"] == 1
                and receipt.get("epistemic_status") == "reported"):
            raise CloudError(_INVALID)
        return candidate

    def _verify(self, page, route, case_id, expected, *, historical=False):
        claim, candidate = _ids(case_id)
        if route == "recall:tsst":
            self._scope(page, "basira-tsst-evidence/v1")
        else:
            self._scope(page, "basira-evidence/v1")
            if page.get("memory_engine") not in ("basira-v2-exact", "basira-v1-exact-fallback",
                                                "basira-authority-fallback"):
                raise CloudError(_INVALID)
        rows = page.get("evidence")
        if not (page.get("flashback") is historical and isinstance(rows, list)
                and all(isinstance(row, dict) for row in rows)
                and type(page.get("count")) is int and page["count"] == len(rows) <= 10):
            raise CloudError(_INVALID)
        matches = [row for row in rows if row.get("claim_key") == claim
                   or row.get("candidate_id") == candidate]
        if not matches:
            return None
        row = matches[0]
        if not (len(matches) == 1 and row.get("claim_key") == claim
                and row.get("candidate_id") == candidate and row.get("status") in ("reported", "observed")
                and type(row.get("revision")) is int and row["revision"] == 1
                and row.get("integrity_verified") is True and isinstance(row.get("excerpt"), str)
                and _matches(r"ev_[a-f0-9]{32}", row.get("evidence_id"))):
            raise CloudError(_INVALID)
        # Exact SDK representations: literal content, or subject + predicate + content.
        text = row["excerpt"]
        if _digest(text) != expected:
            text = text.removeprefix(claim + " declaration ")
        if not 1 <= len(text) <= 1100 or _digest(text) != expected or self._key in text:
            raise CloudError(_INVALID)
        return {"id": case_id, "text": text, "evidence_id": row["evidence_id"], "route": route}


    def flashback(self, case_id, expected_sha256):
        """Check two native TSST transaction-time projections. No present-time fallback."""
        claim, _ = _ids(case_id)
        if not _matches(r"[a-f0-9]{64}", expected_sha256):
            raise CloudError(_INVALID)

        def lookup(when=None):
            typed = {"query": claim, "limit": 10,
                     "semantic": {"entity": claim, "predicate": "declaration"},
                     "epistemic": {"include_belief_history": when is not None},
                     "weights": {"temporal": 0.0, "spatial": 0.0, "semantic": 1.0}}
            if when is not None:
                typed["temporal"] = {"as_of_transaction_time_ms": when}
            page = self._post("recall:tsst", typed, "lab.lookup." + secrets.token_hex(16), timeout=18)
            hit = self._verify(page, "recall:tsst", case_id, expected_sha256, historical=when is not None)
            if hit is None:
                return None
            return next(row.get("knowledge_time") for row in page["evidence"] if row.get("claim_key") == claim), hit

        current = lookup()
        if not current:
            raise CloudError(_MISSING)
        known = knowledge_ms(current[0])
        before, after = lookup(known - 1), lookup(known + 1)
        if before is not None or not after or knowledge_ms(after[0]) != known or after[1]["text"] != current[1]["text"]:
            raise CloudError(_INVALID)
        from datetime import datetime, timezone
        return dict(verified=True, before_visible=False, after_visible=True, engine="Basira TSST",
                    known_at=datetime.fromtimestamp(known / 1000, tz=timezone.utc).isoformat(timespec="milliseconds"),
                    before_ms=known-1, after_ms=known+1)

    def recall(self, case_id: str, expected_sha256: str) -> dict:
        claim, _ = _ids(case_id)
        if not _matches(r"[a-f0-9]{64}", expected_sha256):
            raise CloudError("A local SHA-256 reference is required for this record.")
        query = {"query": claim, "limit": 10}
        typed = {**query, "semantic": {"entity": claim, "predicate": "declaration"},
                 "epistemic": {"include_belief_history": False},
                 "weights": {"temporal": 0.0, "spatial": 0.0, "semantic": 1.0}}
        deadline = time.monotonic() + 40
        request_id = "lab.lookup." + secrets.token_hex(16)
        for delay in (0, 1, 2, 4, 8):
            if deadline - time.monotonic() < delay + 6:
                break
            if delay:
                time.sleep(delay)
            try:
                page = self._post("recall:tsst", typed, request_id,
                                  timeout=min(12, deadline - time.monotonic() - 5))
            except _ColdIndex:
                continue
            except _UseRecall:
                break
            result = self._verify(page, "recall:tsst", case_id, expected_sha256)
            if result:
                return result
            # A successful but empty response was cached. Ask for a fresh view.
            request_id = "lab.lookup." + secrets.token_hex(16)
        page = self._post("recall", query, "lab.read." + secrets.token_hex(16),
                          timeout=min(15, deadline - time.monotonic()))
        result = self._verify(page, "recall", case_id, expected_sha256)
        if not result:
            raise CloudError(_MISSING)
        return result

    def _personal_decision(self, provider, turn_id, prompt):
        import agent
        try:
            prefix, data, facts, aliases = personal_model.prepare(prompt)
        except Exception:
            raise CloudError("Check your mandate and synthetic observations. No model request was sent.") from None
        # Free access requires the signed-in, scoped relay. Verify support, facts,
        # session lifetime and allowance before any potentially billable generation.
        check = {"turn_id": turn_id, "facts": facts}
        if self.free:
            if self.expires_at <= time.time() + 105:
                raise CloudError("This session is ending. Request a new code before using your model.")
            if self._post("personal-decision", check, timeout=15) != {"turn_id": turn_id, "ready": True}:
                raise CloudError(_INVALID)
        try:
            decision, tokens = personal_model.complete(provider, prefix, data, aliases, _read, agent.parse)
        except Exception:
            raise CloudError("Your model did not return a usable decision. Check its key, model name and JSON support.") from None
        text = json.dumps(decision, ensure_ascii=False, separators=(",", ":"))
        if self._key in text:
            raise CloudError(_INCOMPLETE)
        if self.free:
            action = decision["action"]
            if self._post("personal-decision", dict(check, action=action), timeout=15) != {
                    "turn_id": turn_id, "action": action}:
                raise CloudError(_INVALID)
        return {"text": text, "turn_id": turn_id, "tokens": tokens}

    def decide(self, turn_id: str, prompt: str) -> dict:
        if not (_matches(r"[a-f0-9]{32}", turn_id) and type(prompt) is str
                and 0 < len(prompt) <= 131072 and prompt.strip() and self._key not in prompt):
            raise CloudError("Check the lab decision ID and synthetic prompt.")
        provider = model_status()
        if provider == "invalid":
            raise CloudError("Check your model provider, name and mounted key. No model request was sent.")
        if provider != "sawm":
            return self._personal_decision(provider, turn_id, prompt)
        session = "defense-" + turn_id
        body = {"session_id": session, "turn_id": turn_id, "message": prompt,
                "context_mode": "provided", "max_output_tokens": 520}
        raw = self._post("sawm/responses", body, timeout=120)
        # SAWM emits exactly one JSON data line per event. No partial result escapes.
        events = [_object(line[5:]) for line in raw.split("\n") if line.startswith("data:")]
        if len(events) < 5:
            raise CloudError(_INCOMPLETE)
        first, *parts, memory, usage, done = events
        if not (first.get("type") == "turn.accepted" and first.get("turn_id") == turn_id
                and first.get("session_id") == session
                and all(e.get("type") == "response.delta" and isinstance(e.get("delta"), str)
                        for e in parts)
                and memory.get("type") == "memory.not_requested"
                and memory.get("context_mode") == "provided" and memory.get("status") == "not_requested"
                and type(memory.get("accepted_count")) is int and memory["accepted_count"] == 0
                and usage.get("type") == "usage.final"
                and done.get("type") == "turn.done" and done.get("turn_id") == turn_id
                and all(e.get("turn_id", turn_id) == turn_id for e in events)):
            raise CloudError(_INCOMPLETE)
        text = "".join(e["delta"] for e in parts)
        tokens = usage.get("total_tokens")
        if not text.strip() or self._key in text:
            raise CloudError(_INCOMPLETE)
        return {"text": text, "turn_id": turn_id,
                "tokens": tokens if type(tokens) is int and tokens >= 0 else None}
