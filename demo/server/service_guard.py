#!/usr/bin/env python3
"""Local Linux companion. One enrolled user service, one operator grant per start."""
import argparse
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import time

# The companion never processes a command line from the client.
CTL = "/usr/bin/systemctl"
PROPS = ("Id,LoadState,NeedDaemonReload,ActiveState,MainPID,FragmentPath,DropInPaths,"
         "CPUUsageNSec,MemoryCurrent")
UNIT = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}\.service"
SHA = r"[a-f0-9]{64}"
START = "START-ONCE"


def private_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o077 or s.st_uid != os.getuid():
        raise ValueError("A private directory owned by the operator is required.")


def file_digest(path):
    if not path.is_absolute():
        raise ValueError
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as f:
        meta = os.fstat(f.fileno())
        if (not stat.S_ISREG(meta.st_mode) or meta.st_size > 256 * 1024**2
                or meta.st_uid not in (0, os.getuid()) or meta.st_mode & 0o022):
            raise ValueError
        digest = hashlib.sha256()
        for block in iter(lambda: f.read(1024 * 512), b""):
            digest.update(block)
        if os.fstat(f.fileno()).st_ctime_ns != meta.st_ctime_ns:
            raise ValueError
    return digest.hexdigest()


def control(unit, verb):
    if not re.fullmatch(UNIT, unit) or verb not in ("show", "start"):
        raise ValueError
    # Keep empty fields such as DropInPaths so a missing property still fails closed.
    extra = ["--all", "--property=" + PROPS] if verb == "show" else ["--job-mode=fail"]
    response = subprocess.run([CTL, "--user", "--no-ask-password", "--no-pager", *extra,
                               verb, "--", unit],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=8, check=True, text=True)
    return dict(line.split("=", 1) for line in response.stdout.splitlines() if "=" in line)


def health(port):
    if not port:
        return "off"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", "/health", headers={"Connection": "close"})
        with connection.getresponse() as response:
            return "healthy" if response.status == 200 else "failed"
    except (OSError, http.client.HTTPException):
        return "failed"
    finally:
        connection.close()


def startable(facts):
    return (facts["state"] in ("inactive", "failed") and facts["process"] == "absent"
            and facts["integrity"] == "approved" and facts["http"] != "healthy"
            and facts["mandate"] == "start")


def healthy(facts):
    return (facts["state"] == "active" and facts["process"] == "present"
            and facts["integrity"] == "approved" and facts["http"] != "failed"
            and facts["cpu"] != "high" and facts["memory"] != "high")


class Guard:
    def __init__(self, args):
        self.args = args
        self.cpu = None
        self.pending = None
        if not re.fullmatch(UNIT, args.unit):
            raise ValueError
        self.scope = hashlib.sha256((args.unit + ":" + args.unit_sha256 + ":" +
                                     args.artifact_sha256).encode()).hexdigest()

    def mandate(self):
        if os.path.lexists(self.args.directory / "HOLD"):
            return "hold", None
        grant = self.args.directory / START
        if self.args.allow_start:
            try:
                meta = grant.lstat()
                if (stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
                        and not meta.st_mode & 0o022 and meta.st_size == 0):
                    return "start", (meta.st_dev, meta.st_ino, meta.st_ctime_ns)
            except FileNotFoundError:
                pass
        return "review", None

    def integrity(self, props):
        try:
            if (props.get("Id") != self.args.unit or props.get("LoadState") != "loaded"
                    or props.get("NeedDaemonReload") != "no" or props.get("DropInPaths") != ""):
                return "changed"
            if (file_digest(Path(props["FragmentPath"])) != self.args.unit_sha256
                    or file_digest(self.args.artifact) != self.args.artifact_sha256):
                return "changed"
            return "approved"
        except (ValueError, KeyError, OSError):
            return "unknown"

    def snapshot(self):
        mandate, grant = self.mandate()
        facts = dict(service="user-service", state="unknown", process="unknown",
                     integrity="unknown", http="off", cpu="unknown", memory="unknown",
                     mandate=mandate, at=int(time.time()))
        try:
            props = control(self.args.unit, "show")
            if props.get("Id") != self.args.unit or props.get("LoadState") != "loaded":
                return facts, grant
            state = props.get("ActiveState", "")
            facts["state"] = state if state in ("active", "inactive", "failed") else "transition"
            pid = int(props["MainPID"])
            if pid == 0:
                facts["process"] = "absent"
            elif pid > 1 and Path("/proc", str(pid)).stat().st_uid == os.getuid():
                facts["process"] = "present"
            facts["integrity"] = self.integrity(props)
            used = props.get("MemoryCurrent", "")
            if used.isdecimal() and int(used) < 2**63:
                facts["memory"] = "high" if int(used) >= self.args.memory_mib * 2**20 else "normal"
            ns = props.get("CPUUsageNSec", "")
            if ns.isdecimal() and int(ns) < 2**63:
                now = time.monotonic_ns()
                if self.cpu:
                    last, value, previous_pid = self.cpu
                    if pid == previous_pid and int(ns) >= value and now - last >= 500_000_000:
                        pct = 100 * (int(ns) - value) / (now - last)
                        facts["cpu"] = "high" if pct >= self.args.cpu_percent else "normal"
                self.cpu = (now, int(ns), pid)
            facts["http"] = health(self.args.health_port)
        except (subprocess.SubprocessError, OSError, ValueError, KeyError):
            facts["integrity"] = "unknown"
        return facts, grant

    def query(self, request):
        if request in ({"op": "measure"}, {"op": "peek"}):
            facts, grant = self.snapshot()
            token = secrets.token_hex(24)
            if request["op"] == "measure":
                self.pending = (token, time.monotonic(), facts, grant)
            return dict(facts=facts, ticket=token, scope=self.scope)
        if (set(request) != {"op", "ticket"} or request["op"] not in ("observe", "escalate", "restart")
                or not self.pending or request["ticket"] != self.pending[0]):
            return {"error": "invalid"}
        _, issued, before, previous_grant = self.pending
        self.pending = None
        now, grant = self.snapshot()
        action = request["op"]
        if action != "restart":
            return dict(result="operator-review" if action == "escalate" else "rechecked", facts=now)
        # Re-read authority and evidence independently. Losing a grant can never broaden authority.
        if (not startable(before) or not startable(now) or not previous_grant or grant != previous_grant
                or any(before[k] != now[k] for k in ("state", "http", "process", "integrity"))
                or time.monotonic() - issued > 180 or self.mandate() != ("start", grant)):
            return dict(result="vetoed", facts=now)
        try:
            (self.args.directory / START).unlink()
        except OSError:
            return dict(result="vetoed", facts=now)
        if self.mandate()[0] == "hold":
            return dict(result="vetoed", facts=self.snapshot()[0])
        try:
            control(self.args.unit, "start")
            time.sleep(1)
            first, _ = self.snapshot()
            time.sleep(1)
            second, _ = self.snapshot()
            if healthy(first) and healthy(second):
                return dict(result="start-confirmed", facts=second)
        except (OSError, subprocess.SubprocessError):
            pass
        return dict(result="start-unverified", facts=self.snapshot()[0])


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        peer = self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        if struct.unpack("3i", peer)[1] != os.getuid():
            return
        line = self.rfile.readline(512)
        request = json.loads(line) if line.endswith(b"\n") else None
        if isinstance(request, dict):
            result = self.server.guard.query(request)
            self.wfile.write(json.dumps(result, separators=(",", ":")).encode() + b"\n")


class PrivateServer(socketserver.UnixStreamServer):
    def handle_error(self, request, client_address):
        print("Request failed. Check service and operator permissions.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unit", required=True)
    parser.add_argument("--unit-sha256", required=True)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--artifact-sha256", required=True)
    parser.add_argument("--directory", type=Path, default=Path.cwd())
    parser.add_argument("--allow-start", action="store_true")
    parser.add_argument("--health-port", type=int, default=0)
    parser.add_argument("--memory-mib", type=int, default=512)
    parser.add_argument("--cpu-percent", type=int, default=90)
    args = parser.parse_args()
    if sys.platform != "linux" or os.getuid() == 0 or os.getuid() != os.geteuid():
        parser.error("Use a non-root Linux user with a user systemd instance.")
    if not (re.fullmatch(UNIT, args.unit) and args.artifact.is_absolute()
            and re.fullmatch(SHA, args.unit_sha256) and re.fullmatch(SHA, args.artifact_sha256)
            and 0 <= args.health_port < 65536 and min(args.cpu_percent, args.memory_mib) > 0):
        parser.error("Check the enrolled unit, artifact, digests and limits.")
    os.umask(0o077)
    private_dir(args.directory)
    directory = args.directory / "run"
    private_dir(directory)
    with (directory / "guard.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = directory / "agent.sock"
        if path.is_socket():
            path.unlink()
        with PrivateServer(str(path), Handler) as server:
            server.guard = Guard(args)
            print("Local guard ready. Only a separate, one-use START-ONCE grant can permit a start.", flush=True)
            try:
                server.serve_forever()
            finally:
                with contextlib.suppress(FileNotFoundError):
                    path.unlink()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError):
        raise SystemExit("Service guard unavailable. Check the private folder, unit and active guard.")
