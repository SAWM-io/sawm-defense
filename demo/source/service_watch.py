"""SAWM Defense: observe a single enrolled Linux user service over a private Unix socket."""
import argparse
import concurrent.futures
import contextlib
from email.message import EmailMessage
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import sys
import tempfile
import threading
import time

import access
import agent
import cloud
import server_schema as schema

CHANNEL = "/run/service/agent.sock"
OUTPUT = Path("/reports")


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def write(path, data):
    raw = json.dumps(data, ensure_ascii=True, indent=2, allow_nan=False).encode()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        try:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
            file.close()
            os.replace(file.name, path)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(file.name)


def review_draft(folder, status):
    draft = EmailMessage()
    draft["Subject"] = "Review requested for the enrolled Linux service"
    draft.set_content("The local monitor has requested operator review. "
                      "Check the service and the operator mandate before intervening.\n\n" +
                      json.dumps(status, ensure_ascii=True, indent=2))
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as file:
        try:
            file.write(draft.as_bytes())
            file.flush()
            file.close()
            os.replace(file.name, folder / "operator-review.eml")
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(file.name)


def load(path):
    try:
        if path.is_symlink() or path.stat().st_size > 8192:
            raise ValueError
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return None


def contact(op, ticket=None):
    request = {"op": op}
    if ticket is not None:
        request["ticket"] = ticket
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(58)
        sock.connect(CHANNEL)
        sock.sendall(schema.compact(request).encode() + b"\n")
        with sock.makefile("rb") as conn:
            raw = conn.readline(3000)
    schema.require(raw.endswith(b"\n"))
    reply = json.loads(raw)
    schema.require(type(reply) is dict and "facts" in reply)
    reply["facts"] = schema.validate(reply["facts"])
    if op in ("measure", "peek"):
        schema.require(set(reply) == {"scope", "ticket", "facts"})
        schema.require(re.fullmatch(r"[a-f0-9]{64}", reply["scope"]))
        schema.require(re.fullmatch(r"[a-f0-9]{48}", reply["ticket"]))
    else:
        schema.require(set(reply) == {"result", "facts"} and reply["result"] in schema.RESULTS[op])
    return reply


def authenticate():
    provider = cloud.model_status()
    if provider == "invalid":
        raise SystemExit("Check your selected model provider, name and mounted secret.")
    print("Service signals stay local until you confirm. Basira saves categorical incident summaries.")
    print("Only signal categories, times, mandate and verified history are used for model review.")
    print("No auto-sharing. Normal API logs and trial quota or metered calls apply.")
    choice = input("Type local for local monitoring, code for Free or key for metered service access: ").strip()
    if choice == "local":
        return None
    if choice not in ("code", "key"):
        raise SystemExit("Cancelled.")
    if choice == "code" and provider != "sawm":
        raise SystemExit("For server monitoring, a personal model requires a Basira service key.")
    if provider != "sawm":
        print("Your chosen external provider will receive incident evidence and earlier outcomes.")
        print("That provider may bill your account. Basira service requests are also metered.")
    if input("To approve live review, type " + provider + ": ").strip() != provider:
        raise SystemExit("Cancelled.")
    print("Optional counting measures exchanges and completed reviews. It does not send local reports.")
    opt_in = input("Type yes to count usage or private to skip: ").strip()
    if opt_in not in ("private", "yes"):
        raise SystemExit("Cancelled.")
    count = opt_in == "yes"
    if choice == "code":
        print("Request a new one-time code at " + cloud.FREE_LINK)
        auth = cloud.exchange(access.hidden("Temporary code (hidden): "), count_tests=count)
        return cloud.Client.from_lab(dict(auth, count_tests=count))
    space = input("Dedicated Basira space ID: ").strip()
    entity = input("Dedicated entity ID: ").strip()
    return cloud.Client(space, entity, access.hidden("Service key (hidden): "), count_tests=count)


class Monitor:
    def __init__(self, client, folder, scope, limit):
        self.client, self.folder, self.scope = client, folder, scope
        self.limit = limit
        self.stop = threading.Event()
        self.next_attempt = 0
        self.anchor = None
        self.owner = ""
        if self.client:
            self.owner = digest(scope + ":" + client.space + ":" + client.entity)
            if not client.free:
                anchor = load(folder / "anchor.json")
                if anchor and anchor["owner"] == self.owner:
                    self.anchor = anchor

    def allowed(self):
        if self.client is None:
            return False
        if self.client.free and (self.client.remaining <= 0 or self.client.expires_at <= time.time() + 180):
            return False
        return not self.stop.is_set()

    def reserve(self):
        now = int(time.time())
        if self.next_attempt > now or not self.allowed():
            return False
        path = self.folder / "budget.json"
        timestamps = load(path) if path.exists() else []
        schema.require(type(timestamps) is list and all(type(t) is int and t > 0 for t in timestamps))
        timestamps = [t for t in timestamps if t > now - 3600]
        if len(timestamps) >= self.limit:
            return False
        write(path, timestamps + [now])
        self.next_attempt = now + 300
        return True

    def history(self):
        a = self.anchor
        if not a:
            return []
        recalled = self.client.recall(a["id"], a["sha256"])
        schema.require(recalled["id"] == a["id"] and digest(recalled["text"]) == a["sha256"])
        schema.check_record(recalled["text"])
        return [dict(recalled, number=1)]

    def review(self, sample):
        facts = sample["facts"]
        ident = secrets.token_hex(16)
        case = dict(case_id=ident, before=facts, stored=False, model=cloud.model_status(), result="no-decision")
        path = self.folder / ("incident-" + ident + ".json")
        try:
            schema.require(sample["scope"] == self.scope and not schema.normal(facts)
                           and facts["mandate"] != "hold" and self.allowed())
            write(path, case)
            history = self.history()
            case["recall_verified"] = bool(history)
            turn = secrets.token_hex(16)
            reply = self.client.decide(turn, schema.prompt(facts, history))
            schema.require(reply["turn_id"] == turn)
            decision = agent.parse(reply["text"], history)
            op = decision["action"]
            schema.require(op in schema.ACTIONS)
            case["decision"] = decision
            case["result"] = "proposal"
            write(path, case)
            # If authority is withdrawn or a stale proposal is received, the host rechecks and vetoes it.
            schema.require(not self.stop.is_set())
            try:
                reply = contact(op, sample["ticket"])
                result, after = reply["result"], reply["facts"]
            except (OSError, ValueError, KeyError, TypeError):
                result, after = "unavailable", None
            case.update(result=result, after=after)
            text = schema.record(facts, op, result, after)
            write(path, case)
            self.client.remember(ident, text, provenance="server-defense")
            case["stored"] = True
            self.anchor = dict(owner=self.owner, id=ident, sha256=digest(text))
            if not self.client.free:
                write(self.folder / "anchor.json", self.anchor)
        except Exception:
            # No exception bodies go to logs or reports. Prior state remains visible if storage failed.
            case["review_error"] = True
        case["operator_attention"] = case["result"] != "start-confirmed" or not case["stored"]
        write(path, case)
        if case["operator_attention"]:
            review_draft(self.folder, {"case_id": ident, "result": case["result"], "before": facts,
                                       "after": case.get("after"), "stored": case["stored"]})
        print("Incident", ident, case["result"], "memory saved" if case["stored"] else "memory unconfirmed",
              "operator review requested" if case["operator_attention"] else "verified", flush=True)
        return case

    def run(self, interval):
        future, since, previous = None, None, None
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            try:
                while True:
                    if future is not None and future.done():
                        future.result()
                        future = None
                    status = dict(at=int(time.time()), review_in_progress=future is not None)
                    if self.client and self.client.free:
                        status["decisions_remaining"] = self.client.remaining
                        status["session_expires_at"] = self.client.expires_at
                    try:
                        sample = contact("peek")
                        if sample["scope"] != self.scope:
                            raise SystemExit("The enrolled service changed. Review it before starting a new session.")
                        facts = sample["facts"]
                        status["facts"] = facts
                        if schema.normal(facts) or facts["mandate"] == "hold":
                            state = "hold" if facts["mandate"] == "hold" else "healthy"
                            since = None
                        else:
                            since = since if since is not None else time.monotonic()
                            age = time.monotonic() - since
                            state = "operator-review" if age >= 90 else "incident"
                            if age >= interval and future is None and self.allowed():
                                current = contact("measure")
                                fresh = current["facts"]
                                if (current["scope"] == self.scope and not schema.normal(fresh)
                                        and fresh["mandate"] != "hold" and self.reserve()):
                                    future = pool.submit(self.review, current)
                                    status["review_in_progress"] = True
                    except (OSError, ValueError, TypeError, KeyError):
                        state = "guard-unavailable"
                        since = None
                    status.update(state=state, cloud_available=self.allowed())
                    write(self.folder / "status.json", status)
                    message = (state, self.allowed())
                    if previous != message:
                        if state in ("operator-review", "guard-unavailable"):
                            review_draft(self.folder, status)
                        print("Monitor:", state, "live review enabled" if message[1] else "local monitoring only",
                              flush=True)
                        previous = message
                    time.sleep(interval)
            finally:
                self.stop.set()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interval", type=int, default=15, choices=range(10, 301), metavar="SECONDS")
    parser.add_argument("--reviews-per-hour", type=int, default=3, choices=range(1, 13), metavar="COUNT")
    parser.add_argument("--check", action="store_true", help="one local reading only, without credentials or actions")
    args = parser.parse_args()
    os.umask(0o077)
    permissions = OUTPUT.lstat()
    if (os.getuid() == 0 or permissions.st_uid != os.getuid() or permissions.st_mode & 0o077
            or not stat.S_ISDIR(permissions.st_mode)):
        raise SystemExit("Use a non-root identity with its own private reports directory (0700).")
    with (OUTPUT / "monitor.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = contact("peek")
        if args.check:
            print(schema.compact(current["facts"]))
            return
        monitor = Monitor(authenticate(), OUTPUT, current["scope"], args.reviews_per_hour)
        monitor.run(args.interval)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (OSError, TypeError, ValueError, KeyError, EOFError, cloud.CloudError):
        raise SystemExit("Check the enrolled guard, permissions, private reports directory and credentials.")
