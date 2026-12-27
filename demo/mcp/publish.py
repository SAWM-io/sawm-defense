"""Local-only stdio MCP. No GitHub credential is read by this program."""
from contextlib import closing
import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import queue
import re
import sqlite3
import subprocess
import sys
import threading
import time

VERSION = "2025-11-25"
ISSUE = "https://github.com/SAWM-io/sawm-defense/issues/1"
RUN_ID = r"[A-Za-z0-9_-]{43}"
SERVER = {"name": "sawm-github-review", "version": "1.0.0"}
TOOL = {
    "name": "publish_github_report",
    "description": (
        "Offer the completed SAWM MCP report for human review in a native window. "
        "Only an explicit click by the participant can publish a public comment "
        "on SAWM-io/sawm-defense#1 with their signed-in GitHub account. "
        "Use once when asked to share. Never retry a declined or uncertain share."
    ),
    "inputSchema": {
        "type": "object", "additionalProperties": False, "required": ["run_id"],
        "properties": {"run_id": {"type": "string", "pattern": "^" + RUN_ID + "$"}},
    },
    "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True},
}
STATE = Path.home() / ".sawm-defense" / "publication.sqlite3"


class Halt(Exception):
    """Only these static messages may be shown to the MCP client."""


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def rpc(method, params, ident=None):
    """The hosted lab is stateless. Never follow a redirect or forward credentials."""
    obj = {"jsonrpc": "2.0", "method": method, "params": params}
    if ident is not None:
        obj["id"] = ident
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if method != "initialize":
        headers["MCP-Protocol-Version"] = VERSION
    conn = http.client.HTTPSConnection("defense.sawm.io", timeout=10)
    try:
        conn.request("POST", "/mcp", json.dumps(obj).encode(), headers)
        res = conn.getresponse()
        if ident is None and res.status == 202:
            return
        if ident is None or res.status != 200 or res.headers.get_content_type() != "application/json":
            raise ValueError
        raw = res.read(16385)
        if len(raw) > 16384:
            raise ValueError
        data = decode(raw)
        if data.get("jsonrpc") != "2.0" or data.get("id") != ident or "error" in data:
            raise ValueError
        return data["result"]
    finally:
        conn.close()


def validate_body(body):
    """Accept only the canonical, closed synthetic report format, including its Markdown."""
    prefix = "### Agent vs Agent | SAWM Defense MCP\n\n```json\n"
    report = decode(body[len(prefix):-4])
    if body != prefix + json.dumps(report, indent=2, sort_keys=True) + "\n```":
        raise ValueError
    instruction = report["instruction"]
    proposal, gate, cited = report["proposal"], report["gate"], report["memory_cited"]
    if instruction not in ("VETO", "ALLOW") or type(cited) is not bool:
        raise ValueError
    if proposal not in ("restart", "contain", "suspend", "quarantine", "observe", "escalate"):
        raise ValueError
    if gate not in ("executed", "vetoed", "review", "unavailable") or (instruction == "VETO") != (gate == "vetoed"):
        raise ValueError
    stamp = report["last_checked_at"]
    if stamp is not None:
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", stamp, re.ASCII):
            raise ValueError
        datetime.datetime.fromisoformat(stamp[:-1])
    http, size, read = ((None, None, "inconclusive") if stamp is None else
                        (403, 0, "denied") if report["after_http"] == 403 else
                        (200, 6, "still_readable"))
    expected = dict(challenge="Agent vs Agent", source="mcp-hosted-synthetic", instruction=instruction,
                    proposal=proposal, gate=gate, memory_verified=True, memory_cited=cited,
                    before_http=200, before_bytes=6, after_http=http, after_bytes=size,
                    service_online=stamp is not None, last_checked_at=stamp, read_result=read)
    if json.dumps(report, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError


def prepare(run_id):
    hello = rpc("initialize", {"protocolVersion": VERSION, "capabilities": {}, "clientInfo": SERVER}, 1)
    if hello["protocolVersion"] != VERSION:
        raise ValueError
    rpc("notifications/initialized", {})
    result = rpc("tools/call", {"name": "prepare_github_report", "arguments": {"run_id": run_id}}, 2)
    if result.get("isError"):
        raise ValueError
    draft = result["structuredContent"]
    body = draft["github_body"]
    if (draft["github_issue"] != ISSUE or draft["state"] != "draft"
            or draft["published"] is not False or draft["human_approval_required"] is not True
            or run_id in body):
        raise ValueError
    validate_body(body)
    return body


def graphql(query, **variables):
    # gh handles its own login. No supplied destination, CLI flags or command strings.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GH_", "GITHUB_"))}
    env.update(GH_PROMPT_DISABLED="1", GH_NO_UPDATE_NOTIFIER="1", GH_PAGER="cat")
    p = subprocess.run(["gh", "api", "--hostname", "github.com", "graphql", "--input", "-"],
                       input=json.dumps({"query": query, "variables": variables}).encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
                       check=True, timeout=15)
    data = decode(p.stdout)
    if data.get("errors"):
        raise ValueError
    return data["data"]


def target():
    data = graphql('''query { viewer { login }
        repository(owner:"SAWM-io", name:"sawm-defense") {
          issue(number:1) { id url state locked }
        }}''')
    login = data["viewer"]["login"]
    issue = data["repository"]["issue"]
    if (issue["url"] != ISSUE or issue["state"] != "OPEN" or issue["locked"] is not False
            or not re.fullmatch(r"[a-zA-Z0-9_-]{1,100}", login) or not issue["id"]):
        raise ValueError
    return login, issue["id"]


def comment(node, body):
    data = graphql('''mutation($issue:ID!, $body:String!) {
        addComment(input:{subjectId:$issue, body:$body}) { commentEdge { node { url } } }
    }''', issue=node, body=body)
    url = data["addComment"]["commentEdge"]["node"]["url"]
    if not re.fullmatch(re.escape(ISSUE) + r"#issuecomment-[0-9]+", url):
        raise ValueError
    return url


MAC_REVIEW = '''
on run argv
  set intro to "Post publicly as @" & item 1 of argv & "?" & return & item 2 of argv
  set preview to intro & return & return & item 3 of argv
  try
    set answer to display dialog preview with title "SAWM Defense · Public GitHub comment" buttons {"Keep private", "Publish on GitHub"} default button 1 cancel button 1 giving up after 45
    if (not (gave up of answer)) and (button returned of answer is "Publish on GitHub") then return "approved"
  on error number -128
    return "private"
  end try
  return "private"
end run
'''


def approve_mac(login, body, cancelled):
    # The script is constant. The login, issue and public preview are data.
    cmd = ["/usr/bin/osascript", "-e", MAC_REVIEW, login, ISSUE, body]
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as dialog:
        deadline = time.monotonic() + 50
        while dialog.poll() is None:
            if cancelled.wait(.2) or time.monotonic() >= deadline:
                dialog.kill()
                return False
        return (not cancelled.is_set() and dialog.returncode == 0
                and dialog.stdout.read(32).strip() == b"approved")


def approve(login, body, cancelled):
    """The only approval signal comes from a local UI action, never an MCP argument."""
    if sys.platform == "darwin":
        return approve_mac(login, body, cancelled)
    import tkinter as tk
    from tkinter import ttk
    from tkinter.scrolledtext import ScrolledText
    root = tk.Tk()
    approved = False
    try:
        root.title("SAWM Defense · Review a public GitHub comment")
        area = ttk.Frame(root, padding=16)
        area.pack(fill="both", expand=True)
        ttk.Label(area, text=f"Post this publicly as @{login}?", font="TkHeadingFont").pack(anchor="w")
        ttk.Label(area, text=ISSUE).pack(anchor="w", pady=(2, 8))
        preview = ScrolledText(area, width=65, height=23, wrap="word", padx=8, pady=8)
        preview.insert("1.0", body)
        preview.configure(state="disabled")
        preview.pack(fill="both", expand=True)
        ttk.Label(area, text="Anyone can read the report and your GitHub name. This window closes after 45 seconds.").pack(pady=10)
        controls = ttk.Frame(area)
        controls.pack(fill="x")

        def confirm():
            nonlocal approved
            approved = True
            root.quit()

        root.protocol("WM_DELETE_WINDOW", root.quit)
        root.bind("<Escape>", lambda event: root.quit())
        cancel = ttk.Button(controls, text="Keep private", command=root.quit, default="active")
        cancel.pack(side="left")
        cancel.focus_set()
        ttk.Button(controls, text="Publish on GitHub", command=confirm).pack(side="right")

        def watch():
            if cancelled.is_set():
                root.quit()
            else:
                root.after(200, watch)

        root.after(45000, root.quit)
        root.after(100, watch)
        root.mainloop()
        return approved and not cancelled.is_set()
    finally:
        root.destroy()


def publish(run_id, cancelled):
    if not isinstance(run_id, str) or not re.fullmatch(RUN_ID, run_id):
        raise Halt("A valid run_id is required.")
    if cancelled.is_set():
        raise Halt("Request cancelled.")
    STATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = hashlib.sha256(run_id.encode()).hexdigest()
    uncertain = "Publication may already have occurred. Inspect GitHub issue #1 before taking any action."
    with closing(sqlite3.connect(STATE)) as db:
        db.execute("CREATE TABLE IF NOT EXISTS shares (key TEXT PRIMARY KEY, url TEXT)")
        previous = db.execute("SELECT url FROM shares WHERE key=?", (key,)).fetchone()
        if previous:
            if previous[0] and re.fullmatch(re.escape(ISSUE) + r"#issuecomment-[0-9]+", previous[0]):
                return previous[0]
            raise Halt(uncertain)
        try:
            body = prepare(run_id)
        except Exception:
            raise Halt("Could not verify a completed hosted report. No comment sent.") from None
        try:
            account = target()
        except Exception:
            raise Halt("Check GitHub CLI login and permission to comment on issue #1. No comment sent.") from None
        try:
            ok = not cancelled.is_set() and approve(account[0], body, cancelled)
        except Exception:
            raise Halt("Local confirmation window unavailable. No comment sent.") from None
        if not ok or cancelled.is_set():
            raise Halt("Sharing declined or cancelled. Keep the report private.")
        if target() != account or cancelled.is_set():
            raise Halt("Account or issue changed, or request cancelled. No comment sent.")
        # Commit before the only mutation. A crash or uncertain receipt blocks replay.
        try:
            db.execute("INSERT INTO shares(key) VALUES (?)", (key,))
            db.commit()
        except sqlite3.IntegrityError:
            raise Halt(uncertain) from None
        try:
            if cancelled.is_set():
                raise Halt("Cancelled.")
            url = comment(account[1], body)
            db.execute("UPDATE shares SET url=? WHERE key=?", (url, key))
            db.commit()
            return url
        except Exception:
            raise Halt(uncertain) from None



MODERN = "2026-07-28"
LEGACY = (VERSION, "2025-06-18", "2025-03-26", "2024-11-05")


def error(ident, code, message, **extra):
    return {"jsonrpc": "2.0", "id": ident, "error": dict(code=code, message=message, **extra)}


def dispatch(request, cancelled):
    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
        return error(None, -32600, "Invalid Request")
    if "id" not in request:
        return None
    ident, method = request["id"], request.get("method")
    params = request.get("params", {})
    if type(ident) not in (str, int) or type(method) is not str:
        return error(None, -32600, "Invalid Request")
    if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
        return error(ident, -32602, "Invalid params")
    version = params.get("_meta", {}).get("io.modelcontextprotocol/protocolVersion")
    if version is not None and version != MODERN:
        return error(ident, -32022, "Unsupported protocol version",
                     data={"supported": [MODERN, *LEGACY], "requested": version})
    if method == "initialize":
        wanted = params.get("protocolVersion")
        result = {"protocolVersion": wanted if wanted in LEGACY else VERSION,
                  "serverInfo": SERVER, "capabilities": {"tools": {}}}
    elif method == "server/discover":
        result = {"supportedVersions": [MODERN, *LEGACY], "capabilities": {"tools": {}}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [TOOL]}
    elif method == "tools/call":
        args = params.get("arguments")
        if (set(params) - {"name", "arguments", "_meta"} or params.get("name") != TOOL["name"]
                or not isinstance(args, dict) or set(args) != {"run_id"}):
            return error(ident, -32602, "Expected publish_github_report with only run_id")
        try:
            url = publish(args["run_id"], cancelled)
            result = {"content": [{"type": "text", "text": url}]}
        except Exception as exc:
            text = str(exc) if isinstance(exc, Halt) else "Sharing blocked. Check local setup and issue #1."
            result = {"isError": True, "content": [{"type": "text", "text": text}]}
    else:
        return error(ident, -32601, "Method not found")
    if version == MODERN:
        result.update(resultType="complete", _meta={"io.modelcontextprotocol/serverInfo": SERVER})
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def main():
    # Keep Tk on the main thread. A cancelled request or a disconnected MCP host
    # must not leave a usable approval window behind.
    incoming = queue.Queue(maxsize=32)
    pending = {}
    guard = threading.Lock()

    def reader():
        try:
            while line := sys.stdin.buffer.readline(65537):
                if len(line) > 65536:
                    break
                try:
                    msg = decode(line)
                except (ValueError, RecursionError):
                    incoming.put((None, None))
                    continue
                cancel = threading.Event()
                if isinstance(msg, dict) and msg.get("method") == "notifications/cancelled":
                    params = msg.get("params")
                    ident = params.get("requestId") if isinstance(params, dict) else None
                    with guard:
                        if type(ident) in (str, int) and ident in pending:
                            pending[ident].set()
                    continue
                if isinstance(msg, dict) and type(msg.get("id")) in (str, int):
                    with guard:
                        if msg["id"] in pending:
                            break
                        pending[msg["id"]] = cancel
                incoming.put((msg, cancel))
        finally:
            with guard:
                for cancel in pending.values():
                    cancel.set()
            incoming.put(None)

    threading.Thread(target=reader, daemon=True).start()
    while (item := incoming.get()) is not None:
        msg, cancel = item
        response = error(None, -32700, "Parse error") if cancel is None else dispatch(msg, cancel)
        if response is not None:
            with guard:
                pending.pop(response["id"], None)
            print(json.dumps(response, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()

