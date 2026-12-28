"""Read-only, local Linux observations. Never forward the raw snapshot off the host.

Sample serially from the host PID and network namespaces. This is a point-in-time
inventory, not an audit stream. A process, socket or module can come and go between
samples. No command lines, environment, peer addresses, packet contents or kernel
addresses are recorded. Permission failures and size limits appear in gaps.
"""
import errno
import ipaddress
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import time

PROC = Path("/proc")
SYS = Path("/sys")
SMI = Path("/usr/bin/nvidia-smi")
MAX_PIDS = 65536
MAX_PORTS = 65536
MAX_SOCKET_ROWS = 262144
MAX_MODULES = 8192
MAX_GPUS = 256
CONTROLS = {"modules_disabled": 1, "randomize_va_space": 2, "kptr_restrict": 2,
            "dmesg_restrict": 1, "unprivileged_bpf_disabled": 2}
PROTOCOLS = ("tcp", "tcp6", "udp", "udp6")


def _number(raw, maximum=2**64 - 1):
    if not raw.isdigit() or len(raw) > 20 or int(raw) > maximum:
        raise ValueError
    return int(raw)


def _small(path):
    with path.open("rb") as stream:
        raw = stream.read(1025)
    if not raw or len(raw) > 1024:
        raise ValueError
    return raw.strip().decode("ascii")


def _metric(path, maximum=2**64 - 1):
    try:
        return _number(_small(path), maximum)
    except (OSError, ValueError):
        return None


def _cpu(previous, gaps):
    try:
        with (PROC / "stat").open("rb") as stream:
            fields = stream.readline(1024).split()
        if len(fields) < 5 or fields[0] != b"cpu":
            raise ValueError
        # The guest columns are already accounted for in user and nice.
        values = [_number(v) for v in fields[1:9]]
        total, idle = sum(values), sum(values[3:5])
    except (OSError, ValueError):
        gaps.add("cpu_unavailable")
        return None, None
    load = None
    if previous is not None:
        elapsed, waiting = total - previous[0], idle - previous[1]
        if elapsed > 0 and 0 <= waiting <= elapsed:
            load = round(100 * (elapsed - waiting) / elapsed, 2)
        else:
            gaps.add("cpu_interval_unknown")
    return load, (total, idle)


def _check_proc_view(gaps):
    try:
        with (PROC / "self/mounts").open("rb") as stream:
            for _ in range(4096):
                raw = stream.readline(65537)
                if not raw or len(raw) > 65536:
                    break
                fields = raw.split()
                if len(fields) >= 4 and fields[1:3] == [b"/proc", b"proc"]:
                    for item in fields[3].split(b","):
                        if item.startswith(b"hidepid=") and item[8:] not in (b"0", b"off"):
                            gaps.add("processes_restricted")
                            return "restricted"
                    return "open"
    except OSError:
        pass
    gaps.add("processes_visibility_unknown")
    return "unknown"


def _process(pid, previous, gaps):
    # Opening the directory once keeps the two reads on the same proc inode
    # even when the PID is recycled between stat and status.
    directory = os.open(PROC / str(pid), os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        def read(name):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
            with os.fdopen(fd, "rb") as stream:
                return stream.read(4096)

        raw = read("stat")
        start = str(pid).encode("ascii") + b" ("
        end = raw.rfind(b") ")
        if not raw.startswith(start) or end < len(start):
            raise ValueError
        name = raw[len(start):end].decode("utf-8", "replace")
        name = "".join(ch if ch.isprintable() else "?" for ch in name)[:64]
        fields = raw[end + 2:].split()
        if len(fields) < 22:
            raise ValueError
        # stat fields 14, 15, 22 and 24. fields[0] is the process state.
        ticks = _number(fields[11]) + _number(fields[12])
        born = _number(fields[19])
        rss = _number(fields[21]) * os.sysconf("SC_PAGE_SIZE")
        now = time.monotonic()
        old = previous.get(pid)
        cpu = None
        if old is not None and born == old[0] and ticks >= old[1] and now > old[2]:
            # One fully used core counts as 100%. A multithreaded worker can exceed it.
            cpu = round(100 * (ticks - old[1]) / (os.sysconf("SC_CLK_TCK") * (now - old[2])), 2)
        try:
            match = re.search(rb"^Uid:[ \t]+[0-9]+[ \t]+([0-9]+)", read("status"), re.M)
            uid = _number(match[1], 2**32 - 1) if match else None
        except (OSError, ValueError):
            uid = None
        if uid is None:
            gaps.add("processes_uid_partial")
        row = dict(pid=pid, comm=name, uid=uid, starttime=born, cpu_percent=cpu, rss_bytes=rss)
        return row, (born, ticks, now)
    finally:
        os.close(directory)


def _processes(previous, gaps, changes):
    view = _check_proc_view(gaps)
    rows, current = [], {}
    old = previous[1] if previous is not None else {}
    try:
        with os.scandir(PROC) as entries:
            for entry in entries:
                if not re.fullmatch(r"[1-9][0-9]{0,9}", entry.name):
                    continue
                if len(rows) >= MAX_PIDS:
                    gaps.add("processes_limit")
                    break
                pid = int(entry.name)
                try:
                    row, current[pid] = _process(pid, old, gaps)
                except (ValueError, OSError) as exc:
                    if isinstance(exc, OSError) and exc.errno in (errno.ENOENT, errno.ESRCH):
                        continue
                    gaps.add("processes_partial")
                    row = dict(pid=pid, comm=None, uid=None, starttime=None,
                               cpu_percent=None, rss_bytes=None)
                rows.append(row)
    except OSError:
        gaps.add("processes_unavailable")
    rows.sort(key=lambda row: row["pid"])
    if not rows:
        gaps.add("processes_unavailable")
    if {"processes_limit", "processes_unavailable"} & gaps:
        return rows, previous
    # Keep the last known identity of a currently unreadable process. Loss of
    # permission alone is not evidence that the process exited.
    for row in rows:
        pid = row["pid"]
        if pid not in current:
            current[pid] = old.get(pid)
    if previous is not None and previous[0] == view:
        # A process can be visible before its start time becomes readable.
        # Compare known birth times, not the availability of metadata.
        recycled = {p for p in old.keys() & current.keys()
                    if old[p] and current[p] and old[p][0] != current[p][0]}
        changes["processes_started"] = sorted((current.keys() - old.keys()) | recycled)
        changes["processes_exited"] = sorted((old.keys() - current.keys()) | recycled)
    elif previous is not None:
        gaps.add("processes_visibility_changed")
    return rows, (view, current)


def _endpoint(protocol, fields):
    if len(fields) < 8:
        raise ValueError
    if protocol.startswith("tcp"):
        if fields[3] != b"0A":
            return None
        state = "listen"
    else:
        state = "bound" if fields[3] == b"07" else "connected"
    addr, port = fields[1].split(b":")
    if (len(addr) != (32 if protocol.endswith("6") else 8) or len(port) != 4
            or not re.fullmatch(rb"[0-9a-fA-F]+", addr + port)):
        raise ValueError
    # procfs renders both address families as native-endian 32-bit words.
    packed = b"".join(struct.pack("=I", int(addr[i:i+8], 16)) for i in range(0, len(addr), 8))
    return (protocol, str(ipaddress.ip_address(packed)), int(port, 16), state, _number(fields[7], 2**32 - 1))


def _port_row(record):
    protocol, address, port, state, uid = record
    return dict(protocol=protocol, address=address, port=port, state=state, uid=uid)


def _ports(previous, gaps, changes):
    result = []
    for protocol in PROTOCOLS:
        current = set()
        gap = None
        try:
            with (PROC / "net" / protocol).open("rb") as stream:
                if b"local_address" not in stream.readline(1024):
                    raise ValueError
                for index in range(MAX_SOCKET_ROWS + 1):
                    line = stream.readline(4097)
                    if not line:
                        break
                    if index == MAX_SOCKET_ROWS or len(line) > 4096:
                        gap = "limit"
                        break
                    try:
                        record = _endpoint(protocol, line.split())
                    except ValueError:
                        gap = "partial"
                        continue
                    if record is None or record in current:
                        continue
                    if len(result) + len(current) >= MAX_PORTS:
                        gap = "limit"
                        break
                    current.add(record)
        except (ValueError, OSError):
            gap = "unavailable"
        result.extend(map(_port_row, sorted(current)))
        if gap:
            gaps.add(f"ports_{protocol}_{gap}")
            continue
        # Count listener exposure once for SO_REUSEPORT. Omit connected UDP
        # peers from the delta to avoid reporting ordinary client connections.
        exposed = {row for row in current if row[3] != "connected"}
        if protocol in previous:
            changes["ports_opened"].extend(map(_port_row, sorted(exposed - previous[protocol])))
            changes["ports_closed"].extend(map(_port_row, sorted(previous[protocol] - exposed)))
        previous[protocol] = exposed
    return result


def _nvidia():
    # Invoke only the system utility, with a fixed, read-only query and
    # a clean environment. Never probe for it via a shell or the user's PATH.
    meta = SMI.stat()
    if meta.st_uid != 0 or not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o6022:
        raise ValueError
    response = subprocess.run(
        [str(SMI), "--query-gpu=pci.bus_id,utilization.gpu,memory.used,memory.total",
         "--format=csv,noheader,nounits"], env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
        cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=3, check=True)
    if not response.stdout or len(response.stdout) > 65536:
        raise ValueError
    return response.stdout.decode("ascii").splitlines()


def _gpu_row(name, busy, used, total):
    return dict(name=name, busy_percent=busy, memory_used_bytes=used, memory_total_bytes=total)


def _gpus(gaps):
    cards = {}
    nvidia = False
    try:
        with os.scandir(SYS / "class/drm") as entries:
            for entry in entries:
                if not re.fullmatch(r"card[0-9]{1,6}", entry.name):
                    continue
                if len(cards) >= MAX_GPUS:
                    gaps.add("gpu_limit")
                    break
                base = Path(entry.path) / "device"
                try:
                    nvidia = nvidia or _small(base / "vendor").lower() == "0x10de"
                except (OSError, ValueError):
                    pass
                try:
                    bus = base.resolve(strict=True).name.lower()
                except (OSError, RuntimeError):
                    bus = entry.name
                if not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", bus):
                    bus = entry.name
                cards[bus] = _gpu_row(entry.name, _metric(base / "gpu_busy_percent", 100),
                                      _metric(base / "mem_info_vram_used"), _metric(base / "mem_info_vram_total"))
    except OSError:
        pass
    try:
        nvidia = nvidia or (PROC / "driver/nvidia/gpus").is_dir()
    except OSError:
        gaps.add("gpu_partial")
    if nvidia:
        try:
            for index, line in enumerate(_nvidia()):
                bus, busy, used, total = [v.strip().lower() for v in line.split(",")]
                if not re.fullmatch(r"(?:0000)?[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", bus):
                    raise ValueError
                bus = bus[-12:]
                if bus not in cards and len(cards) >= MAX_GPUS:
                    gaps.add("gpu_limit")
                    break
                name = cards[bus]["name"] if bus in cards else f"nvidia-{index}"
                cards[bus] = _gpu_row(name, _number(busy, 100) if busy.isdigit() else None,
                                      _number(used) * 2**20 if used.isdigit() else None,
                                      _number(total) * 2**20 if total.isdigit() else None)
        except (OSError, ValueError, subprocess.SubprocessError):
            gaps.add("gpu_partial")
    if not cards:
        gaps.add("gpu_unavailable")
    if any(None in card.values() for card in cards.values()):
        gaps.add("gpu_partial")
    return sorted(cards.values(), key=lambda row: row["name"])


def _kernel(previous, gaps, changes):
    path = PROC / "sys/kernel"
    controls = {key: _metric(path / key, maximum) for key, maximum in CONTROLS.items()}
    for key in ("lockdown", "lsm"):
        try:
            raw = _small(SYS / "kernel/security" / key)
            if key == "lockdown":
                active = re.findall(r"\[(none|integrity|confidentiality)\]", raw)
                controls[key] = active[0] if len(active) == 1 else None
            else:
                controls[key] = raw if re.fullmatch(r"[a-zA-Z0-9_,.-]+", raw) else None
        except (OSError, ValueError):
            controls[key] = None
    if None in controls.values():
        gaps.add("kernel_controls_partial")
    try:
        release = _small(path / "osrelease")
        if not release or not release.isprintable():
            raise ValueError
    except (OSError, ValueError):
        release = None
        gaps.add("kernel_release_unavailable")
    tainted = _metric(path / "tainted")
    if tainted is None:
        gaps.add("kernel_taint_unavailable")
    for key, value in dict(release=release, tainted=tainted, **controls).items():
        if value is not None:
            if key in previous and previous[key] != value:
                changes["kernel_changed"].append(key)
            previous[key] = value
    modules = set()
    try:
        with (PROC / "modules").open("rb") as stream:
            for index in range(MAX_MODULES + 1):
                line = stream.readline(65537)
                if not line:
                    break
                if index == MAX_MODULES or len(line) > 65536:
                    gaps.add("kernel_modules_limit")
                    break
                name = line.partition(b" ")[0]
                if not re.fullmatch(rb"[a-zA-Z0-9_.+-]{1,64}", name):
                    gaps.add("kernel_modules_partial")
                    continue
                modules.add(name.decode("ascii"))
    except OSError:
        gaps.add("kernel_modules_unavailable")
    if not any(code.startswith("kernel_modules_") for code in gaps):
        if "modules" in previous:
            changes["modules_added"] = sorted(modules - previous["modules"])
            changes["modules_removed"] = sorted(previous["modules"] - modules)
        previous["modules"] = modules
    return dict(release=release, modules=sorted(modules), tainted=tainted, controls=controls)


class Sensor:
    """One local sampler per host. Resetting it starts a new baseline."""

    def __init__(self):
        self._first = True
        self._processes = self._cpu = None
        self._kernel = {}
        self._ports = {}

    def sample(self):
        gaps = set()
        changes = dict(processes_started=[], processes_exited=[], ports_opened=[], ports_closed=[],
                       modules_added=[], modules_removed=[], kernel_changed=[])
        at = int(time.time())
        cpu, self._cpu = _cpu(self._cpu, gaps)
        processes, self._processes = _processes(self._processes, gaps, changes)
        ports = _ports(self._ports, gaps, changes)
        kernel = _kernel(self._kernel, gaps, changes)
        gpus = _gpus(gaps)
        data = dict(at=at, baseline=self._first, processes=processes, ports=ports,
                    cpu_percent=cpu, gpus=gpus, kernel=kernel, changes=changes, gaps=sorted(gaps))
        self._first = False
        return data
