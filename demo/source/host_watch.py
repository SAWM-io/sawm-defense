"""Private host review. Reads categorical files only. No shell, host control or port scans."""
import argparse
import datetime
import fcntl
import html
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

import access
import cloud
import host_review as review
from host_review import require
from service_watch import load, write, review_draft

INBOX = Path("/signals")
OUT = Path("/reports")
IDENT = r"[0-9a-f]{32}"


def envelope(inbox=INBOX):
    path = inbox / "summary.json"
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid() and not meta.st_mode & 0o077
            and meta.st_size <= 16384)
    body = json.loads(path.read_bytes())
    require(type(body) is dict and set(body) == {"version", "scope", "session", "interval", "latest", "alerts"})
    require(type(body["version"]) is int and body["version"] == 1)
    for k in ("scope", "session"):
        require(type(body[k]) is str and re.fullmatch(IDENT, body[k]))
    interval = body["interval"]
    require(type(interval) is int and 2 <= interval <= 120)
    require(type(body["alerts"]) is list and len(body["alerts"]) <= 16)
    last = 0
    for row in [*body["alerts"], body["latest"]]:
        require(type(row) is dict and set(row) == {"at", "serial", "facts", "trigger", "held"})
        require(type(row["serial"]) is int and 1 <= row["serial"] < 2**53 and row["serial"] >= last)
        last = row["serial"]
        require(type(row["at"]) is int and 0 < row["at"] <= time.time()+3)
        require(type(row["trigger"]) is bool and type(row["held"]) is bool)
        row["facts"] = review.validate(row["facts"])
    require(time.time() - body["latest"]["at"] <= max(30, 3 * interval))
    return body


def authenticate():
    provider = cloud.model_status()
    if provider == "invalid":
        raise SystemExit("Check your model name and read-only provider file.")
    print("Local inventory stays on the server. Reviews use eight categories and verified history.")
    print("The agent can observe or request operator review. It cannot change the system.")
    choice = input("Select local, code (Free) or key (metered Basira): ").strip()
    if choice == "local":
        return None
    if choice not in ("code", "key"):
        raise SystemExit("Cancelled.")
    print("Basira stores the categories and decision. API logs and account limits apply.")
    if provider != "sawm":
        print("Your chosen model provider also receives categories and history and may bill you.")
    if input("To approve live review, type " + provider + ": ").strip() != provider:
        raise SystemExit("Cancelled.")
    mode = input("Optional usage counting for 30 days. Enter yes or private: ").strip()
    if mode not in ("yes", "private"):
        raise SystemExit("Cancelled.")
    count = mode == "yes"
    if choice == "code":
        print("Request a new code at " + cloud.FREE_LINK)
        auth = cloud.exchange(access.hidden("Temporary code (hidden): "), count_tests=count)
        return cloud.Client.from_lab(dict(auth, count_tests=count))
    space = input("Dedicated Basira space ID: ").strip()
    entity = input("Dedicated entity ID: ").strip()
    return cloud.Client(space, entity, access.hidden("Service key (hidden): "), count_tests=count)


def memory_page(folder, current):
    """Render a bounded chain of local receipts. Model text is never interpreted as markup."""
    cards = []
    seen = set()
    esc = lambda v: html.escape(str(v), quote=True)
    while current and len(cards) < 20:
        ident = current.get("case_id", "")
        if not re.fullmatch(IDENT, ident) or ident in seen:
            break
        seen.add(ident)
        when = datetime.datetime.fromtimestamp(current["at"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        decision = current.get("decision", {})
        before = review.validate(current["before"])
        prev = current.get("prior_case_id", "")
        old = None
        if current.get("recall_verified") and re.fullmatch(IDENT, prev):
            old = load(folder / ("host-incident-" + prev + ".json"))
            if old and old.get("case_id") != prev:
                old = None
        labels = ["Saved to Basira" if current["stored"] else "Storage unconfirmed"]
        if current.get("recall_verified"):
            labels.append("Verified prior recall")
            labels.append("Cited in decision" if current.get("cited_prior") else "No citation")
        text = ""
        if old:
            prior = review.validate(old["before"])
            diff = [k + " " + prior[k] + " → " + before[k] for k in before if prior[k] != before[k]]
            text = '<p>Changes since previous case · ' + esc(" / ".join(diff) or "Same categories") + "</p>"
            if len(cards) < 19:
                text += '<a href="#c' + prev + '">Open previous case ↓</a>'
        proof = current.get("flashback", {})
        if proof.get("verified"):
            labels.append("Basira TSST · historical check")
            text += "<p>Previous case learned at " + esc(proof["known_at"]) +                     ". 1 ms before · no match. 1 ms after · exact match.</p>"
        elif proof:
            text += "<p>Historical verification unavailable.</p>"
        cards.append('<article id="c' + ident + '"><small>' + esc(when) + " · " + esc(current.get("model")) +
                     "</small><h2>" + esc(current.get("result")) + "</h2><p>" + esc(decision.get("reason", "No decision")) +
                     "</p><p>" + esc(decision.get("uncertainty", "")) + "</p><b>" + esc(" · ".join(labels)) +
                     "</b>" + text + "<details><summary>Evidence categories</summary><p>" +
                     esc(" / ".join(k+" = "+v for k,v in before.items())) + "</p></details></article>")
        current = old
    markup = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Basira · Liquid Memory</title><style>body{background:#080e0c;color:#f1faf6;margin:4vw auto;max-width:780px;padding:20px;
font:16px/1.55 system-ui;overflow-wrap:anywhere}article{padding:24px 0;border-top:1px solid #495a51}
h1,h2{font-weight:500;letter-spacing:-.03em}a,b,small{color:#8ee9c3}p{color:#cfdbd6}summary{cursor:pointer}
article:target{border-top-color:#8ee9c3;background:#11201a}b{display:block}details{margin-top:16px}</style>
<a href="../dashboard.html">← Host overview</a><h1>Liquid Memory · Flashbacks</h1>
<p>Up to 20 local receipts linked by verified memory recalls. A citation shows which prior case the agent referenced.
Only the TSST historical check compares two points in time. Refresh to see the latest review.</p>"""
    with tempfile.NamedTemporaryFile("w", dir=folder, delete=False, encoding="utf-8") as f:
        try:
            f.write(markup + "".join(cards) + "</html>")
            f.flush()
            os.replace(f.name, folder / "memory.html")
        finally:
            Path(f.name).unlink(missing_ok=True)


def reserve(folder, limit, manual):
    path = folder / "host-budget.json"
    marks = load(path) if path.exists() else []
    require(type(marks) is list and all(type(t) is int and t > 0 for t in marks))
    now = int(time.time())
    marks = [t for t in marks if t > now - 3600]
    if len(marks) >= limit or (marks and now - max(marks) < (2 if manual else 300)):
        return False
    write(path, marks + [now])
    return True


def held(inbox):
    try:
        (inbox / "HOLD").lstat()
        return True
    except FileNotFoundError:
        return False


def assess(reviewer, row, folder, inbox, flashbacks):
    anchor = reviewer.anchor
    require(not held(inbox) and not row["held"] and reviewer.allowed())
    case = reviewer.review(row["facts"])
    case["sample_at"] = row["at"]
    if flashbacks and anchor and case.get("recall_verified") and not held(inbox):
        try:
            case["flashback"] = reviewer.client.flashback(anchor["id"], anchor["sha256"])
        except (cloud.CloudError, OSError, ValueError, TypeError, KeyError):
            case["flashback"] = {"verified":False}
    write(folder / ("host-incident-" + case["case_id"] + ".json"), case)
    memory_page(folder, case)
    if case["operator_attention"]:
        review_draft(folder, {"at":case["at"], "host_review":case["result"], "evidence":case["before"]})
    return case


def monitor(client, folder, inbox, first, opts):
    reviewer = review.Reviewer(client, folder, first["scope"])
    position = load(folder / "host-position.json") or {}
    last = position.get("serial", 0) if position.get("session") == first["session"] else 0
    require(type(last) is int and last >= 0)
    manual, prior = opts.once, None
    while True:
        try:
            data = envelope(inbox)
            require(data["scope"] == first["scope"] and data["session"] == first["session"])
        except (ValueError, KeyError, TypeError, OSError):
            write(folder / "status.json", {"state":"collector-unavailable","at":int(time.time())})
            raise SystemExit("Stale, changed or invalid collector. Check the host and restart this reader.")
        row = data["latest"]
        paused = held(inbox) or row["held"]
        state = "held" if paused else ("local" if client is None else
                "monitoring" if reviewer.allowed() else "local-quota-or-expiry")
        status = dict(at=int(time.time()), sample_at=row["at"], facts=row["facts"], state=state)
        if client and client.free:
            status["remaining"] = client.remaining
        if row["serial"] != last or manual or state != prior:
            write(folder / "status.json", status)
        if prior != state:
            print("Host monitoring", state, flush=True)
            prior = state
        candidates = [r for r in data["alerts"] if last < r["serial"] <= row["serial"] and r["trigger"]
                      and not r["held"] and time.time()-r["at"] <= max(30,3*data["interval"])]
        target = row if manual else (candidates[-1] if candidates else None)
        if row["serial"] != last:
            last = row["serial"]
            write(folder / "host-position.json", dict(session=data["session"], serial=last))
        if not paused and target and reviewer.allowed():
            if reserve(folder, opts.reviews_per_hour, manual):
                case = assess(reviewer, target, folder, inbox, opts.flashbacks)
                print("Review",case["result"],"stored",case["stored"],"recalled",case["recall_verified"],
                      "cited",case["cited_prior"],"historical",case.get("flashback",{}).get("verified"),flush=True)
                if client.free:
                    status["remaining"] = client.remaining
                    write(folder / "status.json", status)
                if manual and not case["stored"]:
                    raise SystemExit("Review or storage incomplete. Check your private report.")
            elif manual:
                raise SystemExit("Local review budget exhausted. Monitoring remains active on the host.")
        elif manual and client:
            raise SystemExit("Review held or unavailable.")
        if manual:
            return
        time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="print one validated summary, no cloud")
    mode.add_argument("--once", action="store_true", help="review the latest reading once, subject to quota")
    parser.add_argument("--flashbacks", action="store_true", help="three extra memory reads per verified prior case")
    parser.add_argument("--reviews-per-hour", type=int, default=3, choices=range(1,13))
    opts = parser.parse_args()
    os.umask(0o077)
    for directory in (INBOX, OUT):
        s = directory.lstat()
        require(os.getuid() != 0 and s.st_uid == os.getuid() and stat.S_ISDIR(s.st_mode) and not s.st_mode & 0o077)
    first = envelope()
    if opts.check:
        print(review.compact(first["latest"]["facts"]))
        return
    with (OUT / "host.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if opts.flashbacks:
            print("Native historical verification may use three extra memory requests per prior case.")
        monitor(authenticate(), OUT, INBOX, first, opts)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (OSError, KeyError, ValueError, TypeError, EOFError, cloud.CloudError):
        raise SystemExit("Check the collector, account, private directories and freshness of the host summary.")
