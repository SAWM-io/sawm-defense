#!/usr/bin/env python3
"""Read-only Linux host collector. Run directly as the operator outside Docker."""
import argparse
import collections
import contextlib
import fcntl
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile
import time

# -I disables the current directory and user packages. Only use the reviewed companion next to this file.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from host_sensor import Sensor
from host_page import dashboard


def private(path):
    path.mkdir(mode=0o700, exist_ok=True)
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o077 or s.st_uid != os.getuid():
        raise ValueError("Private directory required.")


def save(path, data):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, encoding="utf-8", delete=False) as f:
        try:
            if isinstance(data, str):
                f.write(data)
            else:
                json.dump(data, f, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
            f.flush()
            os.replace(f.name, path)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(f.name)


def scope_for(folder):
    # Random local memory namespace. No host name, machine ID, serial or address.
    path = folder / "scope"
    if not path.exists():
        save(path, secrets.token_hex(16))
    value = path.read_text(encoding="ascii")
    if len(value) != 32 or any(ch not in "0123456789abcdef" for ch in value):
        raise ValueError("Invalid local scope.")
    return value


def categories(row, threshold):
    """The *only* sensor facts that the Docker reviewer is permitted to see."""
    c, kernel, gaps = row["changes"], row["kernel"], row["gaps"]

    def state(group, changes):
        if changes:
            return changes
        if any(g.startswith(group + "_") for g in gaps):
            return "unknown"
        return "baseline" if row["baseline"] else "stable"

    def delta(group, a, b, both, first, last):
        return state(group, (both if c[b] else first) if c[a] else (last if c[b] else ""))

    def level(number):
        return "unknown" if number is None else ("high" if number >= threshold else "normal")

    busy = [g["busy_percent"] for g in row["gpus"] if g["busy_percent"] is not None]
    gpu = level(max(busy, default=None))
    if not row["gpus"] and not any(g.startswith("gpu_") for g in gaps):
        gpu = "absent"
    cpu = level(row["cpu_percent"])
    if any((p["cpu_percent"] or 0) >= threshold for p in row["processes"]):
        cpu = "high"
    taint = kernel["tainted"]
    module_delta = delta("modules", "modules_added", "modules_removed", "changed", "added", "removed")
    if module_delta in ("stable", "baseline") and any(g.startswith("kernel_module") for g in gaps):
        module_delta = "unknown"
    return dict(processes=delta("processes", "processes_started", "processes_exited", "churn", "started", "exited"),
                ports=delta("ports", "ports_opened", "ports_closed", "changed", "opened", "closed"),
                cpu=cpu, gpu=gpu,
                kernel=state("kernel", "changed" if c["kernel_changed"] else ""),
                modules=module_delta,
                taint="unknown" if taint is None else ("tainted" if taint else "clear"),
                coverage="partial" if gaps else "complete")


def events(row, facts, churn, threshold):
    # Trigger sampling and alert delivery here. The model separately selects its response.
    c = row["changes"]
    found = [k for k in ("ports_opened", "ports_closed", "kernel_changed", "modules_added", "modules_removed")
             if c[k]]
    if len(c["processes_started"]) + len(c["processes_exited"]) >= churn:
        found.append("process_turnover")
    if any((p["cpu_percent"] or 0) >= threshold for p in row["processes"]):
        found.append("busy_process")
    for group in ("cpu", "gpu"):
        if facts[group] == "high":
            found.append(group + "_high")
    if facts["taint"] == "tainted":
        found.append("kernel_tainted")
    return found


def recent(row, alerts, serial):
    c = row["changes"]
    # Preserve a bounded, local timeline even when the next sample has no changes.
    return dict(at=row["at"], serial=serial, alerts=alerts,
                counts={k: len(v) for k, v in c.items()},
                changes={k: v[:16] for k, v in c.items()},
                gaps=row["gaps"][:32])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--interval", type=int, default=15)
    parser.add_argument("--threshold", type=int, default=90, help="CPU and GPU use in percent")
    parser.add_argument("--turnover", type=int, default=25, help="Process starts and exits per sample")
    parser.add_argument("--samples", type=int, default=0, help="Stop after N snapshots, zero runs continuously")
    args = parser.parse_args()
    if sys.platform != "linux" or os.getuid() == 0 or os.getuid() != os.geteuid():
        parser.error("Use an unprivileged user on the Linux host being monitored.")
    if not (2 <= args.interval <= 120 and 1 <= args.threshold <= 100 and args.turnover >= 1 and args.samples >= 0):
        parser.error("Check limits. Interval is 2 to 120 seconds.")
    os.umask(0o077)
    folder = args.directory.absolute()
    out = folder / "signals"
    for path in (folder, out, folder / "reports"):
        private(path)
    with (folder / "collector.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        scope = scope_for(folder)
        session = secrets.token_hex(16)
        sensor = Sensor()
        serial = 0
        timeline = collections.deque(maxlen=32)
        signals = collections.deque(maxlen=16)
        previous = None
        while not args.samples or serial < args.samples:
            start = time.monotonic()
            row = sensor.sample()
            serial += 1
            facts = categories(row, args.threshold)
            alerts = events(row, facts, args.turnover, args.threshold)
            if previous is not None and set(row["gaps"]) - previous:
                alerts.append("visibility_changed")
            previous = set(row["gaps"])
            if alerts or row["baseline"] or any(row["changes"].values()):
                timeline.append(recent(row, alerts, serial))
            item = dict(at=row["at"], serial=serial, facts=facts,
                        trigger=bool(alerts), held=os.path.lexists(out / "HOLD"))
            if alerts and not item["held"]:
                signals.append(item)
            # Only this small envelope is mounted into Docker. No local inventory is mounted.
            envelope = dict(version=1, scope=scope, session=session, interval=args.interval,
                            latest=item, alerts=list(signals))
            save(folder / "inventory.json", row)
            save(folder / "timeline.json", list(timeline))
            save(folder / "dashboard.html", dashboard(row, alerts, timeline, args.interval))
            save(out / "summary.json", envelope)
            print("Sample", serial, "processes", len(row["processes"]), "sockets", len(row["ports"]),
                  "GPU", len(row["gpus"]), "visibility", facts["coverage"],
                  "alerts", ",".join(alerts) or "none", flush=True)
            if args.samples and serial == args.samples:
                break
            time.sleep(max(0.5, args.interval - (time.monotonic() - start)))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (ValueError, KeyError, OSError, TypeError):
        sys.exit("Collector failed. Check source visibility, free space and private paths. Only one collector can run.")
