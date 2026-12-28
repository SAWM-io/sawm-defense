#!/usr/bin/env bash
# Disposable GitHub-hosted Ubuntu runner only. No account, external model, or report upload.
set -euo pipefail
umask 077
[[ "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${RUNNER_OS:-}" == Linux ]]
[[ $(id -u) != 0 && $(uname -s) == Linux ]]
cd "$(dirname "$0")"
tmp=$(mktemp -d)
export SAWM_HOST_DIR="$tmp" SAWM_HOST_UID="$(id -u)" SAWM_HOST_GID="$(id -g)"
export COMPOSE_DISABLE_ENV_FILE=1
project="sawm-host-test-$(python3 -IB -c 'import secrets; print(secrets.token_hex(8))')"
export COMPOSE_PROJECT_NAME="$project"
cleanup() {
  timeout -k 5s 20s docker compose -f compose.host.yaml down --timeout 3 >/dev/null 2>&1 || true
  rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir "$tmp/signals" "$tmp/reports"
# Pull before collecting. A slow registry should never extend the fixture lifetime.
timeout -k 5s 120s docker compose -f compose.host.yaml pull --quiet watch

python3 -IB - <<'PY'
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import time

root = Path(os.environ["SAWM_HOST_DIR"])
compose = ["docker", "compose", "-f", "compose.host.yaml"]

def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=4)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=4)

def load(path):
    return json.loads((root / path).read_bytes())

def wait_snapshot(collector, condition, message):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        if collector.poll() is not None:
            raise SystemExit("Local collector exited unexpectedly.")
        if (root / "signals/summary.json").is_file():
            row = load("inventory.json")
            if condition(row):
                return row
        time.sleep(0.1)
    raise SystemExit(message)

# Bind only ephemeral loopback ports. No traffic is sent to any listening service.
fixture = """
import json, socket, time
with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
    tcp.bind(('127.0.0.1', 0))
    tcp.listen(1)
    udp.bind(('127.0.0.1', 0))
    print(json.dumps({'tcp': tcp.getsockname()[1], 'udp': udp.getsockname()[1]}), flush=True)
    time.sleep(50)
"""

def verify_cycle(collector):
    worker = subprocess.Popen([sys.executable, "-IB", "-c", fixture], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(worker.stdout, selectors.EVENT_READ)
            if not selector.select(timeout=6):
                raise SystemExit("Loopback fixture did not start.")
        ports = json.loads(worker.stdout.readline(128))
        expected = {(proto, "127.0.0.1", port) for proto, port in ports.items()}
        assert set(ports) == {"tcp", "udp"} and len(expected) == 2

        def matching(sockets):
            return expected & {(s["protocol"], s["address"], s["port"]) for s in sockets}

        # A sample can straddle the fixture's startup or exit. Collect independent changes.
        opened, closed = set(), set()
        started = exited = False

        def appeared(row):
            nonlocal started
            delta = row["changes"]
            opened.update(matching(delta["ports_opened"]))
            started |= worker.pid in delta["processes_started"]
            proc = next((p for p in row["processes"] if p["pid"] == worker.pid), None)
            return (started and opened == expected and matching(row["ports"]) == expected
                    and proc is not None and proc["uid"] == os.getuid() and proc["rss_bytes"] > 0
                    and proc["cpu_percent"] is not None and proc["cpu_percent"] >= 0)

        wait_snapshot(collector, appeared, "Missing process, CPU reading or loopback opening.")
    finally:
        stop(worker)
        worker.stdout.close()

    def disappeared(row):
        nonlocal exited
        delta = row["changes"]
        closed.update(matching(delta["ports_closed"]))
        exited |= worker.pid in delta["processes_exited"]
        return (exited and closed == expected and not matching(row["ports"])
                and all(p["pid"] != worker.pid for p in row["processes"]))

    wait_snapshot(collector, disappeared, "Missing process exit or loopback closure.")
    print("Fixture appeared and exited. Both TCP and UDP opened and closed.", flush=True)

def verify_health(row):
    assert 0 <= row["cpu_percent"] <= 100
    kernel, gaps = row["kernel"], row["gaps"]
    assert kernel["release"] == os.uname().release
    assert isinstance(kernel["controls"], dict) and "randomize_va_space" in kernel["controls"]
    assert isinstance(kernel["tainted"], int) or "kernel_taint_unavailable" in gaps
    assert isinstance(kernel["modules"], list)
    if not any(g.startswith("kernel_modules_") for g in gaps):
        assert kernel["modules"] or not Path("/proc/modules").read_bytes()
    gpu_gap = any(g.startswith("gpu_") for g in gaps)
    assert row["gpus"] or gpu_gap
    for card in row["gpus"]:
        busy = card["busy_percent"]
        assert (busy is None and gpu_gap) or (busy is not None and 0 <= busy <= 100)
    print("Host CPU and kernel checked. GPU visibility:",
          "limited or unavailable" if gpu_gap else "reported", flush=True)

def verify_summary(collector):
    # Inventory, timeline, dashboard and summary are committed as separate atomic files.
    def published(_row):
        events = load("timeline.json")
        alerts = {event for row in events for event in row["alerts"]}
        serial = load("signals/summary.json")["latest"]["serial"]
        return {"ports_opened", "ports_closed"} <= alerts and serial >= events[-1]["serial"]

    wait_snapshot(collector, published, "Incomplete alert timeline or stale Docker summary.")
    assert (root / "dashboard.html").stat().st_size > 0
    for path in ("inventory.json", "timeline.json", "dashboard.html", "signals/summary.json"):
        assert not (root / path).stat().st_mode & 0o077
    assert {p.name for p in (root / "signals").iterdir() if not p.name.startswith("tmp")} == {"summary.json"}
    config = json.loads(subprocess.check_output(compose + ["config", "--format", "json"], timeout=15))
    watch = config["services"]["watch"]
    assert "@sha256:" in watch["image"] and watch["read_only"]
    assert not watch.get("privileged") and watch.get("pid") != "host"
    mounts = {Path(v["source"]).resolve(): v for v in watch["volumes"] if v["type"] == "bind"}
    assert set(mounts) == {root / "signals", root / "reports"} and mounts[root / "signals"]["read_only"]
    data = load("signals/summary.json")
    assert set(data) == {"version", "scope", "session", "interval", "latest", "alerts"}
    assert data["latest"]["serial"] >= 3 and data["alerts"]
    vocabulary = {
        "processes": ("baseline", "stable", "started", "exited", "churn", "unknown"),
        "ports": ("baseline", "stable", "opened", "closed", "changed", "unknown"),
        "cpu": ("normal", "high", "unknown"),
        "gpu": ("normal", "high", "unknown", "absent"),
        "kernel": ("baseline", "stable", "changed", "unknown"),
        "modules": ("baseline", "stable", "added", "removed", "changed", "unknown"),
        "taint": ("clear", "tainted", "unknown"),
        "coverage": ("complete", "partial"),
    }

    def check_facts(facts):
        assert set(facts) == set(vocabulary)
        assert all(value in vocabulary[key] for key, value in facts.items())

    for entry in [data["latest"], *data["alerts"]]:
        assert set(entry) == {"at", "serial", "facts", "trigger", "held"}
        check_facts(entry["facts"])
    result = subprocess.run(compose + ["run", "--rm", "-T", "watch", "python", "-Bu",
                                       "host_watch.py", "--check"], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, timeout=60, check=True)
    # A new sample can arrive during container startup. Validate the public vocabulary independently.
    check_facts(json.loads(result.stdout))
    print("The non-root Docker reader accepted the restricted summary. Inventory stayed on the host.")

collector = subprocess.Popen([sys.executable, "-IB", "host_agent.py", "--directory", str(root),
                              "--interval", "2", "--samples", "95"], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL)
try:
    baseline = wait_snapshot(collector, lambda row: not row["baseline"] and row["cpu_percent"] is not None,
                             "Collector did not produce two CPU samples.")
    verify_health(baseline)
    verify_cycle(collector)
    verify_summary(collector)
finally:
    stop(collector)
PY
