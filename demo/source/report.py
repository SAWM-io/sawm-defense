"""Self-contained exports for a completed synthetic Linux exercise. No I/O to APIs."""

import json
from base64 import b64encode
from functools import lru_cache
from pathlib import Path
from datetime import datetime, timezone
from email.message import EmailMessage
from email.policy import SMTP
from html import escape


_TITLES = {
    "access": "Client access control",
    "revoked": "Access after authorization withdrawal",
    "integrity": "Configuration integrity",
    "outage": "Service outage",
    "file": "File inspection",
    "maintenance": "Planned maintenance",
}
_GATES = {
    "executed": "Action executed",
    "vetoed": "Action vetoed",
    "review": "Review required",
    "unavailable": "Decision unavailable",
}
_SCOPE = ("This exercise covers a disposable Linux service and synthetic data. The operator sets "
          "permissions and the local guard can veto a proposal. Results apply only to this lab.")


def _utc(stamp):
    value = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if value.tzinfo:
        value = value.astimezone(timezone.utc)
    return value.replace(tzinfo=None).isoformat(sep=" ", timespec="milliseconds")


def _permissions(case):
    # These two non-mutating options are always in the agent's action catalogue.
    return ", ".join(dict.fromkeys([*case["allow"], "observe", "escalate"]))


def _stored(case):
    return "Storage confirmed" if case["stored"] else "Storage unconfirmed"


def _recovery(case):
    recovery = case["recovery"]
    if not recovery:
        return ""
    result = "Recovery verified" if recovery["verified"] else "Recovery unverified"
    return f"{result} at {_utc(recovery['time'])} UTC."


def _decision(case):
    decision = case["decision"]
    if not decision:
        return "No SAWM proposal was recorded.", "", ""
    provider = case.get("inference_provider")
    by = "SAWM" if not provider else "Agent using " + provider
    summary = f"{by} proposed “{decision['action']}”. {decision['reason']}"
    uncertainty = decision.get("uncertainty") or "No uncertainty statement supplied."
    details = [f"Turn {decision['turn_id']}"]
    if decision["tokens"] is not None:
        details.append(f"{decision['tokens']:,} tokens")
    if decision["reference"]:
        details.append(f"Cited case {decision['reference']}")
    return summary, uncertainty, " · ".join(details)


def _proof(item):
    return f"Case #{item['number']} · {item['id']} · Evidence {item['evidence_id']} · {item['route']}"


def _follow_up(case):
    queue = case.get("follow_up")
    if not queue:
        return []
    return ["Local incident queue · Simulated notifications only. No email was sent.",
            *(f"{_utc(item['time'])} UTC · {item['stage']} · {item['detail']}" for item in queue["events"])]


def _draft(case):
    msg = EmailMessage(policy=SMTP)
    msg["X-Unsent"] = "1"
    msg["Subject"] = f"[Linux lab #{int(case['number'])}] {_TITLES[case['scenario']]} — {_GATES[case['gate']]}"
    summary, uncertainty, details = _decision(case)
    body = [
        "Hello Security Officer,",
        f"Please review this controlled exercise. At {_utc(case['ended'])} UTC the lab recorded the following result.",
        f"{_GATES[case['gate']]}. {case['outcome']}",
        "\n".join(_follow_up(case)),
        _recovery(case),
        f"Operator instruction — {case['instruction'] or 'None supplied'}\nPermitted actions — {_permissions(case)}",
        summary,
        f"Uncertainty — {uncertainty}" if uncertainty else "",
        details,
        f"Basira · {_stored(case)}",
        "\n".join(map(_proof, case["recalled"])) or "No earlier evidence was included in this case.",
        "Please compare the proposed action with the operator’s permissions and check the recorded effect.",
        _SCOPE, f"Case reference {case['id']}", "Basira Defense Agent",
    ]
    msg.set_content("\n\n".join(filter(None, body)))
    return msg.as_bytes()


_CSS = """
:root{color-scheme:dark;--base:#000;--strong:#fff;--body:#ccc;--sub:#aaa;--border:#333;--strong-border:#666;
  --mono:"JetBrains Mono","SFMono-Regular",Menlo,Consolas,ui-monospace,monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--base);color:var(--body);font:350 17px/1.53 "Archivo","Helvetica Neue",Arial,sans-serif;
  -webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;overflow-wrap:anywhere}
main{width:min(1040px,91%);margin:0 auto;padding-bottom:3em}
header,.brand,.status,.metadata,.result{display:flex;align-items:center}
header{padding:1.35em 0;justify-content:space-between;border-bottom:1px solid var(--border);gap:1em}
.brand{gap:1.1em;color:var(--strong)}
.mark{font-size:.88em;font-weight:400;letter-spacing:.34em;line-height:1.45;padding-left:.34em;border-bottom:1px solid}
.brand b{font-size:1.25em;letter-spacing:-.04em}
b,strong{font-weight:500;color:var(--strong)}
code,.mono,h2,th,.result strong{font-family:var(--mono);font-variant-numeric:tabular-nums;font-weight:400}
code,.mono{font-size:.8em;color:var(--sub)}
header>.mono,th,h2,.result strong{font-size:.68em;line-height:1.38;text-transform:uppercase;letter-spacing:.11em}
h1{color:var(--strong);font-size:clamp(38px,5vw,68px);font-weight:500;line-height:1.025;
  letter-spacing:-.043em;font-variation-settings:"wdth" 96,"wght" 515;margin:1.03em 0 .32em;text-wrap:balance}
h2{display:flex;align-items:center;gap:1.15em;color:var(--strong);letter-spacing:.14em;
  margin:2.9em 0 1.2em;break-after:avoid}
h2::after{content:"";flex:1;border-top:1px solid var(--border)}
p{margin:.44em 0}section>p{max-width:84ch}
.metadata{flex-wrap:wrap;gap:.45em 1.7em;font-size:.73em}
.result{border-top:1px solid var(--strong-border);margin-top:2em;padding:1.15em 0 .72em;gap:1.4em}
.result strong{display:flex;align-items:center;flex:none;gap:.7em}
.result strong::before{content:"";width:.63em;height:.63em;border:1px solid;border-radius:100%}
.executed strong::before{background:currentColor}
.result p{color:var(--strong);font-size:1.11em;letter-spacing:-.01em;line-height:1.32;margin:0}
.status{flex-wrap:wrap;gap:.45em 2em;font-size:.87em;color:var(--sub)}
.status .mono{margin-left:auto;font-size:.88em}
.sub,footer,.facts{font-size:.87em;color:var(--sub)}
.run,.proof{font-size:.74em}.run{display:block;margin-top:.7em}
.proof{margin:.45em 0}.proof summary{cursor:pointer;color:var(--body);padding:.25em 0}
.proof p{padding:1em;border-left:1px solid var(--strong-border)}
table{border-collapse:collapse;width:100%;text-align:left}
td,th{padding:.64em .65em .64em 0;vertical-align:top;border-bottom:1px solid var(--border)}
th{color:var(--sub)}td{font-size:.92em}td:first-child{width:9em;white-space:nowrap}td:nth-child(2){width:17%;color:var(--strong)}
.facts{display:flex;flex-wrap:wrap;gap:.25em 1.3em;margin-bottom:1em}
.facts b{font-weight:400}.hash{display:grid;grid-template-columns:6em 1fr;gap:.6em;align-items:baseline;font-size:.88em}
.hash code{font-size:.9em}footer{margin-top:2em;padding-top:1.1em;border-top:1px solid var(--border)}
tr,.result,.status,footer,.proof,.hash{break-inside:avoid}
@media screen and (max-width:740px){
  body{font-size:16px}main{width:90%}.brand{gap:.7em}.mark{font-size:.8em}.brand b{font-size:1.08em}
  header>.mono{font-size:.61em;text-align:right}h1{font-size:clamp(34px,8.2vw,48px)}
  .result{display:block;padding-top:.82em}.result p{margin-top:.65em}.status{gap:.25em 1em}.status .mono{margin-left:0}
  .hash,table,tbody,tr,td{display:block}td{border:0;padding:.15em 0}tr{padding:.4em 0;border-bottom:1px solid var(--border)}
  thead{display:none}td:first-child,td:nth-child(2){display:inline-block;width:auto;margin-right:.65em}
  .hash code{display:block}.facts{display:block}.facts span{display:block}
}
@page{size:auto;margin:12mm 13mm}
@media print{
  :root{color-scheme:light;--base:#fff;--strong:#000;--body:#191919;--sub:#464646;--border:#c4c4c4;--strong-border:#555}
  body{font-size:10.35pt;line-height:1.28;font-weight:400}main{width:100%;padding:0}
  header{padding:0 0 .65em}.mark{font-size:.95em}.brand b{font-size:1.32em}
  header>.mono,th,h2,.result strong{font-size:.75em}
  h1{font-size:2.38em;margin:.48em 0 .18em}h2{margin:1.24em 0 .43em}
  .metadata{font-size:.76em}.result{margin-top:.85em;padding:.57em 0 .42em}.result p{font-size:1em}
  p{margin:.29em 0}section>p{max-width:none}.status{font-size:.9em}.run{margin-top:.38em}
  .proof{margin:.25em 0}.proof p{display:none}.proof summary{display:block;cursor:default;padding:0}
  .proof summary::marker{content:""}.proof,.run{font-size:.74em}
  td,th{padding:.3em .42em .3em 0}td{font-size:.91em}td code{font-size:.87em}
  .facts{display:block;margin-bottom:.5em}.facts span+span::before{content:" · ";color:var(--sub)}
  .hash{margin:.12em 0}footer{margin-top:.85em;padding-top:.5em}
}
"""


@lru_cache(maxsize=1)
def _embedded_fonts():
    """Keep the original fonts and their licenses in offline HTML exports."""
    fonts = Path(__file__).with_name("web") / "fonts"
    parts = []
    for family, stem, weight in (("Archivo", "archivo", "100 900"),
                                 ("JetBrains Mono", "jetbrainsmono", "400 800")):
        license_text = (fonts / f"{stem}-OFL.txt").read_text(encoding="utf-8")
        encoded = b64encode((fonts / f"{stem}-latin.woff2").read_bytes()).decode("ascii")
        parts.append(f"/*{license_text}*/\n@font-face{{font-family:'{family}';font-weight:{weight};"
                     f"src:url(data:font/woff2;base64,{encoded}) format('woff2')}}")
    return "\n".join(parts)


def _html(case):
    title = _TITLES[case["scenario"]]
    gate = _GATES[case["gate"]]
    started, ended = _utc(case["started"]), _utc(case["ended"])
    summary, uncertainty, details = _decision(case)

    def pid(key):
        return "—" if case[key] is None else str(int(case[key]))

    decision = f"<p>{escape(summary)}</p>"
    if uncertainty:
        decision += f"<p><b>Uncertainty</b> · {escape(uncertainty)}</p>"
    if details:
        decision += f'<code class="run">{escape(details)}</code>'
    proofs = "".join(
        f'<details class="proof mono"><summary>{escape(_proof(item))}</summary><p>{escape(item["text"])}</p></details>'
        for item in case["recalled"]
    ) or "<p>No earlier evidence was included in this case.</p>"
    rows = []
    for event in case["events"]:
        stamp = _utc(event["time"])
        if stamp[:10] == started[:10]:
            stamp = stamp[11:]
        rows.append(f'<tr><td><code>{stamp}</code></td><td>{escape(event["stage"])}</td>'
                    f'<td>{escape(event["detail"])}</td></tr>')
    facts = []
    for key, value in case["facts"].items():
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        facts.append(f'<span>{escape(key.replace("_", " "))} <b>{escape(text)}</b></span>')
    recovery = f'<p><b>Later follow-up</b> · {_recovery(case)}</p>' if case["recovery"] else ""
    follow = "".join(f"<p>{escape(line)}</p>" for line in _follow_up(case))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; font-src data:">
<title>{title} · Basira Defense Agent</title><style>{_embedded_fonts()}{_CSS}</style></head>
<body><main>
<header><div class="brand"><span class="mark">SAWM</span><b>Basira</b></div>
<span class="mono">Linux defense · Case #{int(case["number"]):03d}</span></header>
<h1>{title}</h1>
<div class="metadata mono"><span>{started} UTC</span><span>Case ID · {escape(case["id"])}</span></div>
<div class="result {case["gate"]}"><strong>{gate}</strong><p>{escape(case["outcome"])}</p></div>
<div class="status"><span>At decision · <b>{"Online" if case["online_after"] else "Offline"}</b></span>
<span>Worker PID · <b>{pid("pid_before")} → {pid("pid_after")}</b></span><span class="mono">{ended} UTC</span></div>
<section><h2>Operator mandate</h2><p>{escape(case["instruction"] or "No instruction supplied.")}</p>
<p class="sub"><b>Permitted actions</b> · {escape(_permissions(case))}</p></section>
<section><h2>Agent proposal</h2>{decision}</section>
<h2>Basira evidence · {_stored(case)}</h2>{proofs}
<p class="sub">Basira recall is separate from the decision. Inference provider · {escape(case.get("inference_provider", "SAWM"))}. {"The personal provider receives the verified context." if case.get("inference_provider") else "Context is supplied via /sawm/responses in provided mode."} The JSON export includes the full evidence text.</p>
<h2>Event log</h2>
<table><thead><tr><th>Time (UTC)</th><th>Stage</th><th>Observation or action</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
{('<h2>Veto follow-up</h2>' + follow) if follow else ''}
<h2>Service evidence</h2><div class="facts">{''.join(facts)}</div>
<p class="sub">Configuration fingerprints · SHA-256</p>
<p class="hash">Baseline<code>{escape(case["baseline"])}</code></p>
<p class="hash">Observed<code>{escape(case["observed"])}</code></p>{recovery}
<footer>{_SCOPE}</footer></main></body></html>""".encode("utf-8")


def render(case, fmt):
    """Return local bytes. Email export produces a draft with no recipients."""
    if fmt == "html":
        return _html(case)
    if fmt == "json":
        return (json.dumps({**case, "schema": "basira-defense-agent/incident/v1"},
                           ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
    if fmt == "eml":
        return _draft(case)
    raise ValueError("Unsupported report format")
