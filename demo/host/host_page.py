"""Private, script-free local view for the Linux host collector."""
import base64
from datetime import datetime, timezone
import hashlib
import heapq
from html import escape
import math

CSS = """
:root{color-scheme:dark;--base:#080c0b;--panel:#0f1513;--line:#25312d;--ink:#f3f8f6;--sub:#a7b9b2;--mint:#8fe5c4;--gold:#ffcc8d;--mono:ui-monospace,SFMono-Regular,Consolas,monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--base);color:var(--ink);font:15px/1.53 -apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
header{background:#080b0a;border-bottom:1px solid var(--line)}
.wrap{width:min(1150px,93%);margin:0 auto}
.bar,.brand,.head,.title,.meta,.tags,footer{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.bar,.head,.title,footer{justify-content:space-between}
.bar{padding:16px 0}
.brand{font-size:21px;letter-spacing:-.7px;font-weight:600;gap:9px}
.brand small{border-left:1px solid #45544e;padding-left:13px;font-size:15px;letter-spacing:-.25px;font-weight:450;margin-left:4px}
small,.muted,time,dt,footer{color:var(--sub)}
strong{font-weight:550}
h1,h2,h3,p,dd,dl,ol{margin:0}
h1{font-size:clamp(34px,4vw,47px);font-weight:500;line-height:1.13;letter-spacing:-.046em}
h2{font-weight:550;font-size:20px;letter-spacing:-.5px}
h3{font-size:15px;font-weight:550}
small,.hint,footer{font-size:13px;line-height:1.5}
.eyebrow,time,code,.chip,.tag{font:12px/1.45 var(--mono)}
.eyebrow{letter-spacing:.07em;color:var(--mint);margin-bottom:7px}
a{color:var(--mint);text-decoration-thickness:1px;text-underline-offset:4px}
a:hover,a:focus-visible{color:white}
a:focus-visible{outline:2px solid white;outline-offset:5px}
.head{padding:31px 0 23px;align-items:end}
.head .muted{margin-top:8px;font-size:14px}
.chip,.tag{display:inline-flex;align-items:center;gap:9px;border-radius:20px;padding:5px 11px;background:#17251f;color:var(--mint)}
.chip:before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.warn,.warn .eyebrow{color:var(--gold)}
.warn.chip,.tag{color:var(--gold);background:#322717}
.stats,.grid{display:grid;gap:15px}
.stats{grid-template-columns:repeat(4,minmax(0,1fr));border-radius:13px;border:1px solid #304038;background:linear-gradient(112deg,#11251e,#0f1714 53%,#121a17);padding:21px 0;gap:0}
.stat{padding:0 22px;min-width:0}
.stat+.stat{border-left:1px solid #314038}
.stat dt{font-size:14px}
.stat dd{font-size:clamp(26px,3vw,34px);line-height:1.25;letter-spacing:-.04em;margin:4px 0}
.stat small{display:block;color:#abc4ba}
.notice{border-left:2px solid var(--mint);padding:5px 0 5px 15px;margin:21px 0;display:flex;align-items:center;flex-wrap:wrap;gap:9px 18px;font-size:14px}
.notice.warn{border-color:var(--gold)}
.tags{gap:7px}
.grid{grid-template-columns:1.13fr 1fr;align-items:start}
.grid>div{min-width:0;display:grid;gap:15px}
section{min-width:0;border:1px solid var(--line);border-radius:12px;padding:20px;background:var(--panel)}
.title{gap:7px;margin-bottom:12px}
.title a,.meta{font-size:13px}
table{width:100%;border-collapse:collapse;table-layout:fixed;text-align:left;font-size:13px}
th,td{font-weight:400;padding:9px 6px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--sub);font-size:12px;padding-top:3px}
td{font-family:var(--mono)}
th:first-child,td:first-child{padding-left:0}
th:last-child,td:last-child{padding-right:0}
tbody tr:last-child td{border-bottom:0}
.tasks th:first-child{width:35%}
.tasks th:nth-child(2){width:15%}
.tasks th:nth-child(3){width:16%}
.tasks th:last-child{width:18%}
.ports th:first-child{width:18%}
.ports th:nth-child(2){width:43%}
.ports th:nth-child(3){width:22%}
.outline{border-top:1px solid var(--line);margin-top:11px;padding-top:10px}
.hint{color:var(--sub)}
.pairs>div{display:grid;grid-template-columns:1fr 1.24fr;gap:12px;align-items:baseline;padding:8px 0;border-top:1px solid var(--line);font-size:14px}
.pairs dd{font:13px/1.45 var(--mono);text-align:right}
ol{list-style:none;padding:0}
.event{display:grid;grid-template-columns:84px minmax(0,1fr);gap:10px;padding:13px 0;border-top:1px solid var(--line)}
.event:last-child{padding-bottom:0}
.event time{display:block;font-size:11px}
.event time b{display:block;font-size:13px;color:var(--ink);font-weight:400}
.event p{font-size:13px;color:#d9e5e0;margin-top:3px}
.event code{font-size:12px;color:var(--sub)}
.event h3{color:var(--gold);font-size:14px}
.accent{color:var(--mint)}
.gpu+.gpu{border-top:1px solid var(--line);margin-top:12px;padding-top:12px}
.gpu h3{display:flex;justify-content:space-between;gap:8px}
meter{width:100%;height:13px;accent-color:var(--mint)}
meter::-webkit-meter-bar{background:#253a32;border:none}
meter::-webkit-meter-optimum-value{background:var(--mint)}
.coverage{margin-top:15px}
.coverage p+p{margin-top:9px}
footer{padding:20px 0 32px}
@media(max-width:850px){
 .grid{grid-template-columns:1fr}
 .stat{padding:0 13px}
 .stat small{font-size:12px}
}
@media(max-width:630px){
 .wrap{width:92%}
 .bar{gap:6px}
 .bar .chip{font-size:11px}
 .brand{font-size:19px}
 .brand small{font-size:13px;padding-left:9px}
 .head{padding:23px 0 16px}
 .stats{grid-template-columns:repeat(2,minmax(0,1fr));padding:0}
 .stat{padding:13px 14px}
 .stat:nth-child(3){border-left:0}
 .stat:nth-child(n+3){border-top:1px solid #314038}
 section{padding:15px}
 .notice{margin:17px 0}
 .tasks tr{display:grid;grid-template-columns:1fr 1fr 1fr 1.2fr;gap:3px 6px;border-top:1px solid var(--line);padding:8px 0}
 .tasks td,.tasks th{border:0;padding:0}
 .tasks td:first-child,.tasks th:first-child{grid-column:1/-1}
 .tasks thead tr{border-top:0;padding:0 0 7px}
 .tasks th:nth-child(n){width:auto}
 td,th{font-size:12px;padding-inline:3px}
 .pairs>div{font-size:13px}
 .event{grid-template-columns:77px minmax(0,1fr)}
}
@media(max-width:390px){.bar .chip{display:none}.stat{padding:11px}.stat dt{font-size:13px}}
"""
STYLE_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode("ascii")
POLICY = ("default-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none'; "
          "object-src 'none'; connect-src 'none'; style-src 'sha256-" + STYLE_HASH + "'")
MARK = ('<svg width="32" height="32" viewBox="0 0 120 120" aria-hidden="true">'
        '<path d="M60 1 119 60 60 119 1 60Z" fill="none" stroke="#8fe5c4" stroke-width="3"/>'
        + "".join(f'<ellipse cx="60" cy="29" rx="8" ry="24" fill="#ecfff7" '
                  f'transform="rotate({turn} 60 60)"/>' for turn in range(0, 360, 45))
        + '<circle cx="60" cy="60" r="13" fill="#080b0a"/><circle cx="60" cy="60" r="6" fill="#8fe5c4"/></svg>')
ALERTS = {
    "ports_opened": "New listening or bound ports",
    "ports_closed": "Ports closed",
    "kernel_changed": "Kernel settings changed",
    "modules_added": "Kernel modules loaded",
    "modules_removed": "Kernel modules unloaded",
    "process_turnover": "High process turnover",
    "busy_process": "Busy process",
    "cpu_high": "High CPU use",
    "gpu_high": "High GPU use",
    "kernel_tainted": "Kernel taint flags set",
    "visibility_changed": "Visibility changed",
}
CHANGE_NAMES = {
    "processes_started": "Started PID", "processes_exited": "Exited PID",
    "ports_opened": "Opened", "ports_closed": "Closed",
    "modules_added": "Loaded", "modules_removed": "Unloaded", "kernel_changed": "Kernel change",
}
CONTROL_NAMES = {
    "modules_disabled": "Modules disabled", "randomize_va_space": "Address randomization",
    "kptr_restrict": "Kernel pointer restriction", "dmesg_restrict": "Kernel log restriction",
    "unprivileged_bpf_disabled": "Unprivileged BPF disabled", "lockdown": "Lockdown",
    "lsm": "Security modules",
}


def _text(value, limit=96):
    if value is None:
        return "Unknown"
    raw = str(value)
    clean = "".join(c if c.isprintable() else "?" for c in raw[:limit])
    return escape(clean + ("…" if len(raw) > limit else ""), quote=True)


def _number(value):
    return type(value) in (int, float) and 0 <= value < 2**96 and math.isfinite(value)


def _percent(value):
    return f"{value:.1f}%" if _number(value) else "—"


def _size(value):
    if not _number(value):
        return "—"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024


def _when(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _endpoint(p):
    host = _text(p["address"])
    return ("[" + host + "]" if ":" in host else host) + ":" + _text(p["port"])


def _labels(alerts):
    return [_text(ALERTS.get(code, code)) for code in alerts[:16]]


def _activity(timeline):
    items = []
    for item in list(timeline)[-8:][::-1]:
        day, stamp = _when(item["at"]).split()
        lines = []
        if item["alerts"]:
            lines.append("<h3>" + " · ".join(_labels(item["alerts"])) + "</h3>")
        for key, label in CHANGE_NAMES.items():
            values = item["changes"].get(key, [])
            if not values:
                continue
            if key.startswith("ports_"):
                values = [_text(p["protocol"].upper()) + " " + _endpoint(p) for p in values[:4]]
            else:
                values = [_text(v, 64) for v in values[:4]]
            omitted = max(0, item["counts"].get(key, 0) - len(values))
            extra = f" +{omitted} more" if omitted else ""
            lines.append(f"<p>{label} <code>{', '.join(values)}{extra}</code></p>")
        if not lines:
            lines.append("<p>First sample recorded</p>")
        items.append(f'<li class="event"><time><b>{stamp}</b>{day}</time><div>{"".join(lines)}</div></li>')
    return "<ol>" + "".join(items) + "</ol>" if items else '<p class="hint">No events recorded yet.</p>'


def _tasks(rows):
    def order(row):
        cpu = row["cpu_percent"]
        return (-(cpu if _number(cpu) else -1), -(row["rss_bytes"] or 0), row["pid"])

    body = []
    for row in heapq.nsmallest(10, rows, key=order):
        cells = (_text(row["comm"]), _text(row["pid"]), _text(row["uid"]),
                 _percent(row["cpu_percent"]), _size(row["rss_bytes"]))
        body.append("<tr>" + "".join(f"<td>{value}</td>" for value in cells) + "</tr>")
    if not body:
        return '<p class="hint">No visible processes in this sample.</p>'
    return ('<table class="tasks"><thead><tr><th>Process</th><th>PID</th><th>UID</th><th>CPU</th>'
            '<th>RSS</th></tr></thead><tbody>' + "".join(body) + "</tbody></table>")


def _ports(rows, changes):
    body = []
    opened = {(p["protocol"], p["address"], p["port"], p["uid"]) for p in changes["ports_opened"][:10]}

    def order(p):
        key = (p["protocol"], p["address"], p["port"], p["uid"])
        return (key not in opened, p["state"] == "connected", p["port"], key)

    for p in heapq.nsmallest(10, rows, key=order):
        cells = (_text(p["protocol"].upper()), _endpoint(p), _text(p["state"]), _text(p["uid"]))
        body.append("<tr>" + "".join(f"<td>{value}</td>" for value in cells) + "</tr>")
    if not body:
        return '<p class="hint">No visible sockets in this sample.</p>'
    return ('<table class="ports"><thead><tr><th>Type</th><th>Local endpoint</th>'
            '<th>State</th><th>UID</th></tr></thead><tbody>' + "".join(body) + "</tbody></table>")


def _gpus(rows):
    if not rows:
        return '<p class="hint">No GPU telemetry is available to this collector.</p>'
    body = []
    for gpu in rows[:8]:
        busy = gpu["busy_percent"]
        meter = f'<meter min="0" max="100" value="{busy}" aria-label="GPU use"></meter>' if _number(busy) else ""
        used, total = _size(gpu["memory_used_bytes"]), _size(gpu["memory_total_bytes"])
        body.append(f'<div class="gpu"><h3>{_text(gpu["name"])} <span class="accent">{_percent(busy)}</span>'
                    f'</h3>{meter}<p class="hint">Video memory used {used} / {total}</p></div>')
    if len(rows) > 8:
        body.append('<p class="hint">First eight devices shown. Open the full inventory for all devices.</p>')
    return "".join(body)


def _kernel(kernel):
    rows = [("Release", kernel["release"]), ("Taint mask", kernel["tainted"]),
            ("Visible modules", len(kernel["modules"]))]
    rows.extend((CONTROL_NAMES[k], kernel["controls"].get(k)) for k in CONTROL_NAMES)
    pairs = "".join(f"<div><dt>{label}</dt><dd>{_text(value, 256)}</dd></div>" for label, value in rows)
    return '<dl class="pairs">' + pairs + "</dl>"


def dashboard(row, alerts, timeline, interval):
    """Render a bounded view of a private collector snapshot. No JavaScript or remote assets."""
    if type(interval) is not int or not 2 <= interval <= 120:
        raise ValueError("Invalid refresh interval")
    stamp = _when(row["at"])
    tasks, ports, devices, changes = row["processes"], row["ports"], row["gpus"], row["changes"]
    gaps = row["gaps"]
    labels = "".join(f'<span class="tag">{text}</span>' for text in _labels(alerts))
    cpu = _percent(row["cpu_percent"])
    peak = max((g["busy_percent"] for g in devices if _number(g["busy_percent"])), default=None)
    gpu = _percent(peak)
    metrics = [
        ("Visible processes", f"{len(tasks):,}",
         f'{len(changes["processes_started"])} started · {len(changes["processes_exited"])} exited'),
        ("TCP &amp; UDP", f"{len(ports):,}",
         f'{len(changes["ports_opened"])} opened · {len(changes["ports_closed"])} closed'),
        ("CPU busy", cpu, "Across all cores" if cpu != "—" else "Awaiting interval"),
        ("Peak GPU use", gpu, f"Visible devices · {len(devices)}" if devices else "No reading"),
    ]
    stats = "".join(f'<div class="stat"><dt>{label}</dt><dd>{value}</dd><small>{detail}</small></div>'
                    for label, value, detail in metrics)
    flags = " · ".join(_text(g.replace("_", " ")) for g in gaps[:32])
    status = "Partial visibility" if gaps else "Visible sources sampled"
    notice = "Operator review" if alerts else "No operator alerts in this sample"
    phase = "FIRST SAMPLE" if row["baseline"] else "HOST SNAPSHOT"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{POLICY}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="{interval}">
<title>Linux host overview · Basira</title><style>{CSS}</style></head>
<body><header><div class="wrap bar">
<div class="brand">{MARK} Basira <small>SAWM Defense</small></div>
<span class="chip">Local · Read-only</span></div></header>
<main class="wrap">
<div class="head"><div><p class="eyebrow">{phase}</p><h1>Linux host overview</h1>
<p class="muted">Sampled <time>{stamp} UTC</time> · Page refresh every {interval} s</p></div>
<span class="chip {'warn' if gaps else ''}">{status}</span></div>
<dl class="stats">{stats}</dl>
<div class="notice {'warn' if alerts else ''}"><strong>{notice}</strong><div class="tags">{labels}</div></div>
<div class="grid"><div>
<section><div class="title"><h2>Recent activity</h2><a href="timeline.json">Timeline JSON</a></div>
{_activity(timeline)}
<p class="hint outline">Up to eight recent events in UTC. The first sample sets a baseline. Each entry shows up to four examples per change.</p></section>
<section><div class="title"><h2>Processes</h2><a href="inventory.json">Full inventory</a></div>
{_tasks(tasks)}
<p class="hint outline">Top ten by CPU, then resident memory. One busy core counts as 100%. New processes need another sample for CPU usage.</p></section>
<section><div class="title"><h2>GPU activity</h2></div>{_gpus(devices)}</section>
</div><div>
<section><div class="title"><h2>Network sockets</h2><span class="hint">IPv4 &amp; IPv6</span></div>
{_ports(ports, changes)}
<p class="hint outline">Up to ten local endpoints, newly opened first. Changes cover TCP listeners and bound UDP ports. Connected UDP is listed separately from these changes.</p></section>
<section><div class="title"><h2>Kernel</h2><span class="hint">Local readings</span></div>
{_kernel(row["kernel"])}
<p class="hint outline">A nonzero taint mask warrants investigation. Controls show kernel values. Unknown readings may reflect limited permissions.</p></section>
<section><h2><a href="reports/memory.html">Liquid Memory · Flashbacks</a></h2>
<p class="hint">Available after the Docker reviewer writes its first report. The host collector can run independently.</p></section>
</div></div>
<section class="coverage"><div class="title"><h2>Visibility limits</h2></div>
{'<p class="warn">' + flags + '</p>' if flags else ''}
<p class="hint">Only processes and sockets visible to this Linux user in the current namespaces are sampled. Brief activity between samples can be missed. A dash means no reading. Check the sample time before acting. This page can refresh even after collection stops.</p>
<p class="hint">The collector never stops processes or changes ports or kernel settings. Keep all inventory, timeline and report files private.</p></section>
<footer><span>Basira · SAWM Defense</span><span>Local host monitoring</span></footer>
</main></body></html>"""
