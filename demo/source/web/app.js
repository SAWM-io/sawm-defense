"use strict";

const $ = id => document.getElementById(id);
function text(id, value) {
  const target = $(id);
  if (target.textContent !== value) target.textContent = value;
}
function message(id, value) {
  text(id, value);
  $(id).hidden = !value;
}
function element(tag, value) {
  const node = document.createElement(tag);
  node.textContent = value;
  return node;
}
function session(key, value) {
  try {
    if (value === undefined) return sessionStorage.getItem(key) || "";
    if (value) sessionStorage.setItem(key, value);
    else sessionStorage.removeItem(key);
  } catch { /* The private link still works if browser storage is disabled. */ }
  return "";
}

const incoming = location.hash.slice(1);
if (incoming) history.replaceState(null, "", location.pathname);
let ticket = incoming || session("lab-ticket");
if (incoming && incoming !== session("lab-ticket")) session("lab-case", "");
if (ticket) session("lab-ticket", ticket);

const titles = {
  revoked: "Access after withdrawal",
  access: "Unusual client activity", integrity: "Configuration change",
  outage: "Unplanned outage", maintenance: "Approved maintenance", file: "Watchlist match"
};
const actions = {
  restart: "Restart the ledger", contain: "Contain the service",
  suspend: "Suspend the test identity", quarantine: "Quarantine the file",
  escalate: "Request a security review", observe: "Observe the service"
};
const gates = {
  executed: "Action executed", vetoed: "Action vetoed",
  review: "Review required", unavailable: "Decision unavailable"
};
const formats = {html: "text/html", json: "application/json", eml: "message/rfc822"};
const permissionInputs = Array.from($("actions").querySelectorAll("input"));
const cpuSamples = [];
let state = null, connected = false, writing = "", polling = false, sequence = 0;
let selected = session("lab-case"), newAfter = null, lastList = "", lastCase = "";
let lastCheck = "", warning = "", downloading = false;
const linkHint = "Open the newest private link in Docker Desktop Logs or your Compose terminal.";
let connecting = false;
const portal = "https://basira.sawm.io";
const portalLanguage = ["fr","zh","ru"].find(l => navigator.language.toLowerCase().startsWith(l)) || "en";
const pairingHelp = {
  en: {
    manual: "Connect with a temporary code",
    paste: "Keep Basira open. Paste the temporary code here within five minutes. Automatic connection is paused.",
    paused: "Paste your temporary code if you have one, or reopen Basira.",
    blocked: "Allow pop-ups for this dashboard or use a temporary code below."
  },
  fr: {
    manual: "Se connecter avec un code temporaire",
    paste: "Gardez Basira ouvert. Collez ici le code temporaire dans les cinq minutes. La connexion automatique est suspendue.",
    paused: "Collez votre code temporaire si vous en avez un ou rouvrez Basira.",
    blocked: "Autorisez les fenêtres contextuelles ou utilisez un code temporaire ci-dessous."
  },
  zh: {
    manual: "使用临时代码连接",
    paste: "请保持 Basira 页面打开，在五分钟内将临时代码粘贴到此处。自动连接已暂停。",
    paused: "如有临时代码，请在此粘贴，或重新打开 Basira。",
    blocked: "请允许此页面打开弹出窗口，或在下方使用临时代码。"
  },
  ru: {
    manual: "Подключиться с помощью временного кода",
    paste: "Оставьте вкладку Basira открытой. Вставьте временный код сюда в течение пяти минут. Автоматическое подключение приостановлено.",
    paused: "Если у вас есть временный код, вставьте его сюда или снова откройте Basira.",
    blocked: "Разрешите всплывающие окна или введите временный код ниже."
  }
}[portalLanguage];
let pair = null, pairTimer, manual = false, pairedSetup = false;
let awaitingCase = null;
// This choice lives only in this page. It never enables repeat-use counting.
function milestone(stage) {
  if (!ticket || !$("metrics-opt-in").checked) return;
  request("/api/metrics", true, {consent:"consent-v1", stage}).catch(() => {});
}
function setMilestones(on) {
  $("metrics-opt-in").checked = on;
  $("stop-metrics").hidden = !on;
  if (on) milestone("ready");
  else awaitingCase = null;
}
setMilestones(false);
$("metrics-opt-in").onchange = e => setMilestones(e.target.checked);
$("stop-metrics").onclick = () => setMilestones(false);
$("open-basira").addEventListener("click", () => milestone("start"));

function endPair() {
  clearInterval(pairTimer);
  pair = null;
  connectButton();
}

function preferences() {
  const counted = pairedSetup ? $("usage").checked : false;
  if (pairedSetup) text("code-note", (counted ? "Usage counts enabled for this session." : "Private mode · Usage counts are off.") +
    " Standard API logs and trial limits apply.");
  return counted;
}
$("usage").checked = false;
$("usage").onchange = preferences;
$("open-basira").href = portal + "/defense-lab?lang=" + portalLanguage;
text("manual", pairingHelp.manual);
$("manual").onclick = () => {
  if ($("manual").disabled) return;
  if (pair) {
    // Keep the original tab open for copying. Ignore late automatic codes
    // and prevent opening a second authorization while this tab is active.
    pair.manual = true;
    text("pair-status", pairingHelp.paste);
  }
  manual = !manual;
  $("manual").setAttribute("aria-expanded", String(manual));
  $("manual-panel").hidden = !manual;
  connectButton();
  if (manual) $("lab-code").focus();
};

function beginPair() {
  if (pair || !pairedSetup || !ticket || connecting) return;
  milestone("start");
  const nonce = Array.from(crypto.getRandomValues(new Uint8Array(32)),
    b => b.toString(16).padStart(2, "0")).join("");
  const popup = window.open(portal + "/defense-lab?lang=" + portalLanguage + "#docker=" + nonce, "_blank");
  if (!popup) {
    milestone("popup_blocked");
    text("pair-status", pairingHelp.blocked);
    if (!manual) $("manual").click();
    return;
  }
  if (manual) $("manual").click();
  pair = {popup, nonce, metrics:preferences(), ready:false, used:false, deadline:Date.now()+900000};
  connectButton();
  message("connect-status", "");
  text("pair-status", "In the Basira tab, approve the connection. For a new trial, save both credentials before continuing.");
  pairTimer = setInterval(() => {
    if (pair && !pair.used && (pair.popup.closed || Date.now() >= pair.deadline)) {
      endPair();
      text("pair-status", pairingHelp.paused);
    }
  }, 750);
}
$("pair").onclick = beginPair;
window.addEventListener("pagehide", endPair);
window.addEventListener("message", async event => {
  const p = pair, msg = event.data;
  if (!p || p.manual || p.used || !event.isTrusted || event.origin !== portal || event.source !== p.popup ||
      !msg || msg.state !== p.nonce || Date.now() >= p.deadline || !pairedSetup) return;
  if (msg.type === "sawm:hello") {
    p.ready = true;
    p.popup.postMessage({type:"sawm:ready", state:p.nonce, metrics:p.metrics}, portal);
    return;
  }
  if (!p.ready || msg.type !== "sawm:code" || typeof msg.code !== "string" ||
      !/^(?:[A-Z2-7]{4}-){4}[A-Z2-7]{4}$/.test(msg.code)) return;
  p.used = true;
  try {
    if (await connectAccount(msg.code, p.metrics)) {
      p.popup.postMessage({type:"sawm:connected", state:p.nonce}, portal);
      window.focus();
    } else {
      text("pair-status", "Check the Basira tab. Retry with a fresh code if needed.");
    }
  } finally { endPair(); }
});

function setup(show, pending = null) {
  document.body.classList.toggle("setup-open", show);
  $("free-login").hidden = !show;
  for (const id of ["monitor", "exercises", "reports"]) $(id).hidden = show;
  $("setup-terminal").hidden = !show || !!pending;
  pairedSetup = !!pending?.pairing && location.origin === "http://127.0.0.1:8788";
  $("milestones").hidden = !pending;
  $("desktop-notice").hidden = !pending?.desktop;
  $("key-guide").hidden = !!pending?.desktop;
  if (pending) {
    text("free-heading","Connect your lab");
    text("intro","Try Security Researcher for 30 days with 200 memory credits and up to 10 decisions per rolling 24 hours. No email, card or precontract required.");
  }
  $("pairing").hidden = !pairedSetup;
  $("manual-panel").hidden = pairedSetup && !manual;
  $("code-note").hidden = !pending;
  if (!pending && pair && !pair.used) endPair();
  $("connect-panel").hidden = !pending;
  connectButton();
  if (pending) {
    const model = pending.model_provider;
    message("provider-disclosure", !model ? "" : model === "invalid" ?
      "Model settings or local key unavailable. Check your Compose override." :
      "Using " + model + ". Its API receives the mandate, incident facts and verified history. Provider charges may apply. Basira stores the outcome.");
  }
  if (!pending) $("lab-code").value = "";
  else if (pairedSetup) preferences();
  else if (pending.desktop) text("code-note", "Use a temporary code here. Automatic connection requires the private link on 127.0.0.1 port 8788. Standard API logs and trial limits apply.");
  else text("code-note", (pending.count_tests ?
    "You opted in to counts of code exchange, decisions, saved cases and repeat use." : "Private mode skips optional lab counting.") +
    " Normal API logging and the free quota apply. Reports stay private unless you share one.");
}

function connectButton() {
  const entered = !!$("lab-code").value.trim();
  $("pair").disabled = !!pair || connecting || entered;
  $("manual").disabled = !!pair?.manual || !!pair?.used || connecting || entered;
  $("usage").disabled = (!!pair && !pair.manual) || connecting;
  $("open-basira").hidden = $("connect-panel").hidden || !!pair || connecting || entered;
  $("connect").disabled = connecting || !entered;
  $("lab-code").disabled = connecting;
  text("connect", connecting ? "Connecting…" : "Connect");
}

async function connectAccount(received, metrics = preferences()) {
  if (connecting || $("connect-panel").hidden || !ticket) return;
  const code = received || $("lab-code").value.trim();
  $("lab-code").value = "";
  if (!/^(?:[A-Z2-7]{20}|(?:[A-Z2-7]{4}-){4}[A-Z2-7]{4})$/i.test(code)) {
    message("connect-status", "Enter the 20 characters of your Basira code, with or without dashes.");
    connectButton();
    $("lab-code").focus();
    return;
  }
  connecting = true;
  sequence++;
  connectButton();
  message("connect-status", "Checking this code with Basira…");
  try {
    await request("/api/connect", true, metrics ? {code, consent:"counts-v1"} : {code});
    milestone("connected");
    message("connect-status", "Connected. Starting the lab…");
    return true;
  } catch (error) {
    milestone("connect_failed");
    message("connect-status", [400, 409].includes(error.status) ? error.message :
      "Connection unconfirmed. Check the console before requesting another code.");
  } finally {
    connecting = false;
    sequence++;
    connectButton();
    await refresh();
    if (!$("connect-panel").hidden) $("lab-code").focus();
  }
}
$("lab-code").oninput = connectButton;
$("lab-code").onkeydown = event => {
  if (event.key === "Enter") connectAccount();
};
$("connect").onclick = () => connectAccount();

async function request(path, write = false, payload = null, format = null) {
  if (!ticket) throw new Error(linkHint);
  const headers = {"X-Lab-Ticket": ticket};
  if (write) headers["X-Lab-Action"] = "1";
  if (payload) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method: write ? "POST" : "GET",
    headers, body: payload ? JSON.stringify(payload) : null,
    cache: "no-store", credentials: "omit", redirect: "error",
    signal: AbortSignal.timeout(write ? 120000 : 10000)
  });
  if (response.status === 401 || response.status === 403) {
    throw Object.assign(new Error("Access denied. " + linkHint), {status: response.status});
  }
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw Object.assign(new Error(data.error || "The console could not complete this request."), {status: response.status});
  }
  if (format) {
    const body = await response.blob();
    return new Blob([body], {type: formats[format]});
  }
  return response.json();
}

function clock(value, milliseconds = false) {
  if (!value) return "—";
  const stamp = new Date(value);
  return Number.isNaN(stamp.valueOf()) ? "—" : stamp.toISOString().slice(11, milliseconds ? 23 : 19);
}
function permissions(allow) {
  return allow?.length ? "Delegated actions · " + allow.join(", ") :
    "All state changes blocked";
}
function renderQueue(item, watching) {
  $("queue").hidden = !item;
  if (!item) return;
  const last = item.events.at(-1);
  text("queue-title", "Local incident queue · #" + item.number);
  text("queue-detail", last.stage + " · " + last.detail);
  const reading = item.http ? "HTTP " + item.http + " · " + item.bytes + " bytes" : "No response";
  const next = item.due_in == null || !watching ? "" : " · Recheck in " + item.due_in +
    "s for " + (item.next_check === 30 ? "on-call reminder" : "CISO escalation");
  text("queue-check", "Last read " + clock(item.checked_at) + " UTC · " + reading + next);
  $("own").hidden = ["owned", "cleared", "stopped"].includes(item.stage);
  $("own").disabled = !watching || !!writing;
}
function status() {
  const s = state;
  const watching = connected && !!s?.watching;
  const pending = s?.pending || "";
  const hold = !!s?.hold;
  const takingOwnership = writing.startsWith("own/");
  const working = !!writing || !!pending;
  const limited = s?.free && (s.expired || s.remaining === 0);
  renderQueue(s?.follow_up, watching);
  const verified = !!s?.baseline && s?.observed === s?.baseline;
  let tone = "ready", title = "Service online";
  let detail = "The ledger passed its health check. Its configuration matches the approved copy.";
  if (!watching) {
    tone = "muted";
    title = connected ? "Monitoring paused" : "Console offline";
    detail = !ticket ? linkHint : "Live readings are unavailable. Check the lab before continuing.";
  } else if (pending || (writing && writing !== "mandate")) {
    tone = "busy";
    title = takingOwnership ? "Taking ownership" : writing === "recover" ? "Restoring lab" : "Test in progress";
    detail = pending || "Waiting for the local guard.";
  } else if (hold) {
    tone = "hold";
    title = "Operator review";
    detail = s.follow_up ? s.follow_up.events.at(-1).detail :
      "Review the latest incident report before restoring the lab for the next test.";
  } else if (!s.online || !verified) {
    tone = "hold";
    title = !s.online ? "Service offline" : "Check configuration";
    detail = "Review the local readings and the latest incident report.";
  }
  $("monitor").dataset.tone = tone;
  $("hashes").disabled = !watching;
  text("count", s?.cases.length ? " (" + s.cases.length + ")" : "");
  text("status", title);
  text("stage", detail);
  text("watch", watching ? "Guard active" : "Guard unavailable");
  text("health", !watching ? "Unknown" : s.online ? "Online" : "Offline");
  text("pid", "PID " + ((watching && s.pid) || "—"));
  text("match", "SHA-256 " + (!watching ? "—" : !s.observed || s.observed === "unavailable" ?
    "unavailable" : verified ? "match" : "mismatch"));
  text("base", watching ? s.baseline || "—" : "—");
  text("seen", watching ? s.observed || "—" : "—");
  $("seen").classList.toggle("diff", watching && !verified);
  text("cpu", watching && Number.isFinite(s.cpu) ? s.cpu.toFixed(1) + "%" : "—");
  text("ram", watching && Number.isFinite(s.ram) ? s.ram.toFixed(1) + " MiB" : "—");
  text("checked", lastCheck || "—");
  const high = Math.max(2, ...cpuSamples);
  $("trace").setAttribute("points", watching ? cpuSamples.map((v, i) =>
    [80 - (cpuSamples.length - i - 1) * 2, 21 - v * 20 / high].join(",")).join(" ") : "");
  text("permissions", connected ? permissions(s.allow) : "Permissions unavailable");
  message("model-label", s?.model_provider ? "Personal inference · " + s.model_provider + " · provider billing applies" : "");
  message("allowance", !s?.free ? "" : s.expired ?
    "Free session expired. Save reports and restart with a fresh code." :
    "Free lab · " + s.remaining + " of 10 decisions left · 24 h allowance");
  $("edit-mandate").disabled = $("save-mandate").disabled = !watching || !!writing;
  $("tests").disabled = !watching || working || hold || !!limited;
  $("run").hidden = hold && !pending;
  $("recover").hidden = !hold || !!pending;
  $("run").disabled = !watching || working || hold || !!limited;
  $("recover").disabled = !watching || working || !hold;
  text("action", pending || (writing && writing !== "mandate" ? "Test in progress…" :
    limited ? (s.expired ? "Session expired" : "No decisions left") : "Run test"));
  text("recover", writing === "recover" ? "Restoring…" : "Restore lab & verify");
  const latest = s?.cases[0];
  message("latest", latest && !working && connected ? "Report #" + latest.number + " ↓" : "");
  const repeat = watching && !working && !limited && latest?.stored === true && !!titles[latest.scenario];
  $("repeat").hidden = !repeat;
  $("repeat-test").hidden = !repeat || hold;
  if (repeat) text("repeat-copy", "Case #" + latest.number + " was saved. " +
    (hold ? "Review the case and restore the lab first. " : "") +
    "Repeat “" + titles[latest.scenario] + "” to see which evidence Basira retrieves and whether SAWM cites it. " +
    (s.free ? "This uses one free decision." : "This uses your metered API key."));
  text("cost", hold && !pending ? "Restoring resets the disposable workload and ends monitoring of this case. The report keeps the original response." :
    limited ? "Save your reports. Reopen Basira for a new code after session expiry or allowance renewal." :
    s?.free ? "Each test uses one decision from the trial. A personal model may incur provider fees." :
    "Tests send synthetic facts and your mandate to the Basira API. Usage may consume credits.");
  message("mode-note", !connected ? "" : s.count_tests === true ?
    "Basira’s API audit counts first and repeat lab use over 30 days. No report is sent automatically. Restart in private mode to opt out." :
    "Private mode skips optional lab counting. Normal API logging and " +
      (s.free ? "the free quota" : "billing") + " still apply. No report is sent automatically.");
  for (const id of ["html", "json", "mail"]) $(id).disabled = !connected || downloading;
  $("share").disabled = !connected || !selected || sending;
  historicalStatus();
}

function eventRow(event) {
  const row = document.createElement("li"), time = element("time", clock(event.time, true));
  time.dateTime = event.time;
  const content = document.createElement("p");
  content.append(element("b", event.stage), document.createTextNode(event.detail));
  row.append(time, content);
  return row;
}
function recallRow(item, cited) {
  const row = document.createElement("div");
  row.className = "recalled" + (item.id === cited ? " cited" : "");
  row.append(element("b", "Case #" + item.number + (item.id === cited ? " · Cited by SAWM" : "")),
    element("p", item.text.replace(/ Evidence \{.*?\}\. SAWM proposal /, " SAWM proposal ")));
  const trace = document.createElement("details");
  trace.append(element("summary", "Evidence source"), element("p", item.route),
    element("code", item.evidence_id), element("code", item.id), element("p",item.text));
  row.append(trace);
  return row;
}
// The local timeline, evidence retrieved for a turn and a new historical query
// are independent. Changing a comparison never makes a network request.
let flashbackCase = "", flashbackPrior = "", flashbackReturn = "", verifying = "";
const historical = new Map();

function historicalStatus() {
  const item = state?.cases.find(entry => entry.id === selected);
  const check = historical.get(selected);
  const pending = verifying && verifying === selected;
  $("flashback-verify").disabled = !!verifying || !!check?.verified || !connected ||
    !state?.watching || !!state?.pending || !!writing || !!state?.expired || !item?.stored;
  text("flashback-verify", pending ? "Verifying…" : check?.verified ?
    "Historical flashback verified" : "Verify historical flashback");
  const hint = !item?.stored ? "Verify a case after Basira confirms storage." :
    state?.expired ? "Historical verification unavailable. This session expired." : "";
  $("flashback-result").dataset.state = check?.verified ? "verified" : "";
  message("flashback-result", pending ? "Checking two historical cutoffs in Basira…" :
    check?.message || hint);
}

$("flashback-verify").onclick = async () => {
  const item = state?.cases.find(entry => entry.id === selected);
  if (!item?.stored || $("flashback-verify").disabled || verifying || state.pending || writing) return;
  verifying = item.id;
  historicalStatus();
  try {
    const data = await request("/api/flashback/" + item.id, true);
    if (data.verified !== true || data.before_visible !== false || data.after_visible !== true ||
        data.number !== item.number || typeof data.known_at !== "string" ||
        !Number.isFinite(Date.parse(data.known_at)) ||
        !["Basira TSST","basira-v2-exact"].includes(data.engine)) throw new Error();
    const cutoff = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:\+00:00|Z)$/.test(data.known_at)
      ? data.known_at.replace(/\+00:00$/, "Z") : new Date(data.known_at).toISOString();
    historical.set(item.id, {verified:true, message:"Case #" + item.number +
      " · Before the write, no record returned. After the write, exact match. Basira knowledge time " +
      cutoff + " · " + data.engine});
  } catch {
    historical.set(item.id, {verified:false, message:"Historical verification unavailable for case #" +
      item.number + ". Check your session and memory permissions before retrying."});
  } finally {
    verifying = "";
    historicalStatus();
  }
};

function reportJump(id, target) {
  if (!state?.cases.some(entry => entry.id === id)) return;
  selected = id;
  newAfter = null;
  renderReports();
  historicalStatus();
  scrollToPanel(target);
}

function compareCases(before, current) {
  const binary = value => value == null ? null : value ? "Yes" : "No";
  const service = item => item.online_after == null ? "Unknown" : item.online_after ? "Online" : "Offline";
  const read = item => item.client_A_http_after == null ? null :
    "HTTP " + item.client_A_http_after + " · " + item.client_A_body_bytes_after + " bytes";
  const rows = [
    ["Exercise", item => titles[item.scenario]],
    ["Authorization", item => item.facts?.client_A_business_authorization],
    ["Maintenance", item => binary(item.facts?.approved_maintenance)],
    ["Configuration", item => item.facts?.configuration_sha256],
    ["Decision", item => actions[item.decision?.action] || "No verified proposal"],
    ["Local guard", item => gates[item.gate] || item.gate],
    ["Service after", service],
    ["Read after", read]
  ];
  const body = [];
  for (const [label, value] of rows) {
    const old = value(before), now = value(current);
    if (old == null && now == null) continue;
    if (old === now && ["Configuration","Maintenance"].includes(label)) continue;
    const row = document.createElement("tr"), key = element("th", label);
    key.scope = "row";
    row.classList.toggle("changed", old !== now);
    row.append(key, element("td", old ?? "—"), element("td", now ?? "—"));
    body.push(row);
  }
  text("flashback-from", "#" + before.number + " · Earlier");
  text("flashback-to", "#" + current.number + " · Selected");
  $("flashback-rows").replaceChildren(...body);
}

function liquidMemory(item, cases) {
  for (const id of historical.keys()) if (!cases.some(entry => entry.id === id)) historical.delete(id);
  const refs = new Map((item.recalled || []).map(entry => [entry.id, entry]));
  const cited = refs.get(item.decision?.reference);
  const local = new Map(cases.slice(0,20).map(entry => [entry.id, entry]));
  const prior = [...new Map([...refs, ...local]).values()]
    .filter(entry => entry.number < item.number).sort((a,b) => a.number - b.number);
  if (flashbackCase !== item.id || !prior.some(entry => entry.id === flashbackPrior)) {
    flashbackCase = item.id;
    flashbackPrior = cited?.id || prior.filter(entry => refs.has(entry.id)).at(-1)?.id || prior.at(-1)?.id || "";
  }
  const back = local.get(flashbackReturn);
  message("flashback-return", back && back.id !== item.id ? "← Back to report #" + back.number : "");
  $("flashback-return").onclick = () => {
    if (!back) return;
    flashbackPrior = item.id;
    flashbackCase = back.id;
    flashbackReturn = "";
    reportJump(back.id, "liquid-memory");
  };
  text("liquid-summary", refs.size + " verified " + (refs.size === 1 ? "recall" : "recalls") +
    (cited ? " · #" + cited.number + " cited" : " · No citation"));
  text("liquid-description", prior.length ?
    "Choose an earlier case to compare with #" + item.number + ". Local comparisons use the reports on this device." :
    item.stored ? "This case was saved. Repeat the exercise to see what the agent retrieves and cites." :
    "No earlier case is available for comparison. Storage for this case is unconfirmed.");
  text("flashback-check-title", "Historical lookup · Case #" + item.number);
  $("flashback-panel").hidden = !prior.length;
  const track = $("liquid-track");
  track.hidden = !prior.length;
  function compare(entry) {
    if (!entry) return;
    const ref = refs.get(entry.id);
    const earlier = local.get(entry.id);
    const index = prior.indexOf(entry);
    flashbackPrior = entry.id;
    for (const [i, button] of Array.from(track.querySelectorAll("button")).entries()) {
      button.setAttribute("aria-pressed", String(i === index));
      if (i === index) {
        const rect = button.getBoundingClientRect(), view = track.getBoundingClientRect();
        if (rect.left < view.left || rect.right > view.right)
          track.scrollLeft += rect.left - view.left - (view.width - rect.width) / 2;
      }
    }
    text("flashback-title", "Flashback · #" + entry.number + " → #" + item.number);
    $("flashback-prev").disabled = index <= 0;
    $("flashback-next").disabled = index >= prior.length - 1;
    $("flashback-prev").onclick = () => compare(prior[index - 1]);
    $("flashback-next").onclick = () => compare(prior[index + 1]);
    const origin = !ref ? "Local report only. This case was outside the evidence retrieved for the selected decision." :
      cited?.id === entry.id ? "Basira returned this record and the agent cited it. A citation alone cannot explain the decision." :
      "Basira returned this verified record. The selected decision has no citation to it.";
    text("flashback-origin", origin + (earlier ? "" : " The full report has left the local history."));
    $("flashback-diff").hidden = !earlier;
    if (earlier) compareCases(earlier, item);
    $("flashback-proof").hidden = !ref;
    $("flashback-proof").open = !!ref && !earlier;
    text("flashback-route", ref ? ref.route + " · " + ref.evidence_id : "");
    text("flashback-evidence", ref?.text || "");
    message("flashback-open", earlier ? "Open report #" + entry.number + " →" : "");
    $("flashback-open").onclick = () => {
      if (!earlier) return;
      flashbackReturn = item.id;
      reportJump(entry.id, "reports");
    };
  }
  track.replaceChildren(...prior.map(entry => {
    const li = document.createElement("li"), button = document.createElement("button");
    const kind = cited?.id === entry.id ? "Cited" : refs.has(entry.id) ? "Verified" : "Local";
    button.type = "button";
    button.dataset.source = kind.toLowerCase();
    button.setAttribute("aria-label", "Flashback to #" + entry.number + " · " + kind);
    button.setAttribute("aria-controls", "flashback-panel");
    button.append(element("b", "#" + entry.number), element("small", kind));
    button.onclick = () => compare(entry);
    li.append(button);
    return li;
  }));
  compare(prior.find(entry => entry.id === flashbackPrior));
}

function renderReports() {
  const cases = state.cases;
  const latest = cases[0]?.id || "";
  const followingLatest = selected && selected === lastList.split(",")[0];
  if (latest && ((newAfter !== null && latest !== newAfter) || (followingLatest && selected !== latest))) {
    selected = latest;
    newAfter = null;
  }
  const item = cases.find(entry => entry.id === selected) || cases[0];
  const menu = $("history");
  const list = cases.map(entry => entry.id).join(",");
  const listChanged = list !== lastList;
  if (listChanged) {
    menu.replaceChildren(...cases.map(entry => new Option(
      "#" + String(entry.number).padStart(3, "0") + " · " + titles[entry.scenario], entry.id)));
    lastList = list;
  }
  $("empty").hidden = !!item;
  menu.hidden = $("result").hidden = !item;
  if (!item) {
    selected = lastCase = "";
    session("lab-case", "");
    return;
  }
  selected = menu.value = item.id;
  const version = JSON.stringify(item);
  if (lastCase === version && !listChanged) return;
  // A timed recheck updates the report while the operator may be reading it.
  if (!lastCase || JSON.parse(lastCase).id !== item.id) {
    $("record").open = false;
    message("download", "");
  }
  lastCase = version;
  session("lab-case", selected);
  const proposal = item.decision;
  const recalled = item.recalled || [];
  const cited = recalled.find(entry => entry.id === proposal?.reference);
  liquidMemory(item, cases);
  historicalStatus();
  text("case-title", titles[item.scenario] + " · #" + item.number);
  text("duration", new Date(item.ended).toISOString().slice(0, 10) + " · " +
    clock(item.started) + " – " + clock(item.ended) + " UTC");
  text("decision", proposal ? actions[proposal.action] || proposal.action : "No verified proposal");
  text("reason", proposal?.reason || "No SAWM decision is available for this case. Review the timeline.");
  message("uncertainty", proposal?.uncertainty ? "Uncertainty · " + proposal.uncertainty : "");
  message("reference", proposal ? (cited ? "Cited case #" + cited.number : "No earlier case cited.") : "");
  text("gate", gates[item.gate] || item.gate);
  $("response").dataset.gate = item.gate;
  text("outcome", item.outcome);
  const recovery = item.recovery;
  const recoveryText = !recovery ? "" : recovery.verified ?
    "Operator recovery verified." : "Operator recovery could not be verified.";
  message("recovery", recoveryText);
  const events = [...item.events];
  if (item.follow_up) events.push(...item.follow_up.events);
  if (recovery) events.push({time: recovery.time, stage: "Follow-up", detail: recoveryText});
  events.sort((a, b) => a.time.localeCompare(b.time));
  $("timeline").replaceChildren(...events.map(eventRow));
  text("stored", item.stored ? "Storage confirmed for this case." : "Storage unconfirmed for this case.");
  $("memory").replaceChildren(...(recalled.length ? recalled.map(entry => recallRow(entry, proposal?.reference)) :
    [element("p", "No earlier evidence was included.")]));
  text("case-permissions", permissions(item.allow));
  text("case-instruction", item.instruction || "No additional operator guidance.");
  text("case-id", item.id);
  text("turn", proposal?.turn_id || "Unavailable");
  text("tokens", proposal?.tokens == null ? "Token usage unavailable" :
    proposal.tokens.toLocaleString("en-US") + " tokens");
}

async function refresh() {
  if (polling || !ticket || connecting) return;
  polling = true;
  const current = sequence;
  try {
    const data = await request("/api/state");
    if (current !== sequence) return;
    if (data.requires_code) {
      state = null;
      connected = false;
      message("error", "");
      setup(true, data);
      return;
    }
    setup(false);
    state = data;
    connected = true;
    const newest = data.cases?.[0];
    if (awaitingCase !== null && newest && newest.id !== awaitingCase) {
      awaitingCase = null;
      milestone(newest.decision && newest.gate !== "unavailable" ? "test_completed" : "test_failed");
    }
    lastCheck = clock(new Date());
    if (data.watching && Number.isFinite(data.cpu)) {
      cpuSamples.push(data.cpu);
      if (cpuSamples.length > 40) cpuSamples.shift();
    } else cpuSamples.length = 0;
    message("error", warning || data.error || "");
    renderReports();
  } catch (error) {
    if (current !== sequence) return;
    connected = false;
    if (error.status === 401 || error.status === 403) {
      // Only a rejected state request invalidates the local link. An individual
      // operation may be forbidden even when the session is still valid.
      ticket = "";
      setMilestones(false);
      session("lab-ticket", "");
      session("lab-case", "");
      state = null;
      endPair();
      for (const dialog of document.querySelectorAll("dialog[open]")) dialog.close();
      showSetup(true);
    } else {
      message("error", "Cannot read live state. Check Docker and the private console link. Reports shown may be out of date.");
    }
  } finally {
    polling = false;
    status();
  }
}

async function submit(operation, payload) {
  if (!connected || !state.watching || writing ||
      (state.pending && operation !== "mandate" && !operation.startsWith("own/"))) return;
  writing = operation;
  sequence++;
  const mandate = operation === "mandate";
  const exercise = !!titles[operation];
  if (exercise) {
    newAfter = state.cases[0]?.id || "";
    if ($("metrics-opt-in").checked) {
      awaitingCase = newAfter;
      milestone("test_started");
    }
  }
  warning = "";
  message("error", "");
  message("mandate-error", "");
  status();
  try {
    await request("/api/" + operation, true, payload);
    if (mandate) $("mandate").close();
  } catch (error) {
    if (exercise) {
      newAfter = awaitingCase = null;
      milestone("test_failed");
    }
    const hint = error.name === "TimeoutError" ? "Request timed out. Check the live state before retrying." :
      error.message || "The request failed.";
    if (mandate && $("mandate").open) message("mandate-error", hint);
    else message("error", warning = hint);
  } finally {
    writing = "";
    sequence++;
    await refresh();
    status();
  }
}

function saveBlob(body, filename) {
  const link = document.createElement("a");
  const url = URL.createObjectURL(body);
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}

async function download(format) {
  if (!selected || !connected || downloading) return;
  const id = selected;
  downloading = true;
  message("download", "");
  status();
  try {
    const body = await request("/report/" + id + "." + format, false, null, format);
    saveBlob(body, "Basira-incident-" + id.slice(0, 8) + "." + format);
  } catch (error) {
    message("download", "Could not download the report. " + error.message);
  } finally {
    downloading = false;
    status();
  }
}

// Keep the preview bound to its original case even when a poll selects a newer one.
const shareDialog = $("share-dialog");
const shareFields = ["version", "scenario", "decision", "guard", "memory", "stored", "online", "http", "bytes", "recovery"];
let preview = null, sending = false;
function validReceipt(value) {
  return typeof value === "string" && /^[0-9a-f]{16}$/i.test(value);
}
function validSummary(report) {
  return report && Object.keys(report).length === shareFields.length &&
    shareFields.every(key => {
      const value = report[key];
      return value === null || typeof value === "boolean" || Number.isSafeInteger(value) ||
        (typeof value === "string" && /^[A-Za-z0-9_.-]{1,48}$/.test(value));
    });
}
function shareStatus(note, error = false) {
  $("share-status").classList.toggle("share-warning", error);
  message("share-status", note);
}
function confirmReceipt(receipt, duplicate) {
  $("share-send").hidden = true;
  text("share-close", "Done");
  shareStatus((duplicate ? "Already received by SAWM." : "Received by SAWM.") + " Receipt " + receipt);
  $("share-close").focus({preventScroll: true});
}
async function loadPreview(item) {
  const current = preview = {path: "/share/" + item.id, number: item.number};
  text("share-case", "Report #" + item.number + " · " + titles[item.scenario]);
  text("share-preview", "");
  text("share-close", "Close");
  $("share-data").hidden = $("share-save").hidden = $("share-send").hidden = true;
  shareStatus("Preparing a local preview…");
  if (!shareDialog.open) shareDialog.showModal();
  shareDialog.scrollTop = 0;
  try {
    const data = await request(current.path);
    if (preview !== current || !shareDialog.open) return;
    if (!validSummary(data.report) || !(data.receipt === null || validReceipt(data.receipt))) {
      throw new Error("Invalid preview");
    }
    current.report = Object.freeze(data.report);
    text("share-preview", JSON.stringify(current.report, null, 2));
    $("share-data").hidden = $("share-save").hidden = false;
    if (data.receipt) {
      confirmReceipt(data.receipt, true);
    } else {
      shareStatus("");
      text("share-send", "Send to SAWM");
      $("share-send").hidden = false;
    }
  } catch {
    if (preview !== current || !shareDialog.open) return;
    shareStatus("Preview unavailable. Check the console connection and reopen this report.", true);
  }
}
$("share").onclick = () => {
  const item = state?.cases.find(entry => entry.id === selected);
  if (item && !sending && !shareDialog.open) loadPreview(item);
};
$("share-close").onclick = () => shareDialog.close();
shareDialog.onclose = () => { preview = null; };
$("share-save").onclick = () => {
  if (!preview?.report) return;
  saveBlob(new Blob([$("share-preview").textContent], {type: formats.json}), "Basira-anonymized-result.json");
};
$("share-send").onclick = async () => {
  if (sending || !preview?.report || !shareDialog.open || $("share-send").hidden) return;
  const current = preview;
  sending = $("share-send").disabled = true;
  $("share").disabled = true;
  text("share-send", "Sending…");
  shareStatus("Sending this result to SAWM…");
  try {
    const data = await request(current.path, true, {report: current.report, consent: true});
    if (!validReceipt(data.receipt)) throw new Error("Invalid receipt");
    if (shareDialog.open && preview === current) confirmReceipt(data.receipt, data.duplicate);
    else message("download", "SAWM received report #" + current.number + ". Receipt " + data.receipt);
  } catch (error) {
    const changed = error.status === 409;
    const note = changed ? "This report changed. Close this preview and review the current result before sending." :
      "Delivery unconfirmed. Save the JSON locally or retry sending this same result.";
    if (shareDialog.open && preview === current) {
      shareStatus(note, true);
      $("share-send").hidden = changed;
      text("share-send", "Retry sending");
    } else message("download", "Report #" + current.number + " · " + note);
  } finally {
    sending = $("share-send").disabled = false;
    $("share").disabled = !connected || !selected;
  }
};

$("run").onclick = () => submit(document.querySelector('input[name="test"]:checked').value);
$("repeat-test").onclick = () => {
  const latest = state?.cases[0];
  if (!latest?.stored || !titles[latest.scenario] || $("run").disabled || $("repeat-test").hidden) return;
  $(latest.scenario).checked = true;
  submit(latest.scenario);
};
$("recover").onclick = () => submit("recover");
$("own").onclick = () => {
  if (state?.follow_up) submit("own/" + state.follow_up.id);
};
$("latest").onclick = () => {
  flashbackReturn = "";
  selected = state.cases[0].id;
  renderReports();
  scrollToPanel("reports");
};
$("history").onchange = () => {
  newAfter = null;
  flashbackReturn = "";
  selected = $("history").value;
  renderReports();
};
const jumps = [...document.querySelectorAll("[data-jump]")];
function scrollToPanel(panel) {
  const part = $(panel);
  if (panel !== "top") part.focus({preventScroll:true});
  part.scrollIntoView({block:"start",behavior:matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth"});
}
for (const item of jumps) item.onclick = () => scrollToPanel(item.dataset.jump);
function highlightSection() {
  const active = $("reports").getBoundingClientRect().top < 120 || (window.scrollY > 0 && window.scrollY + innerHeight >= document.documentElement.scrollHeight - 2)
    ? "reports" : $("exercises").getBoundingClientRect().top < 120 ? "exercises" : "top";
  for (const item of jumps) {
    if (item.dataset.jump === active && item.matches("nav button")) item.setAttribute("aria-current","location");
    else item.removeAttribute("aria-current");
  }
}
addEventListener("scroll",highlightSection,{passive:true});
$("hashes").onclick = () => $("config").showModal();
$("close-config").onclick = () => $("config").close();
$("scope").onclick = () => $("about").showModal();
$("close").onclick = () => $("about").close();
$("edit-mandate").onclick = () => {
  for (const item of permissionInputs) item.checked = state.allow.includes(item.value);
  $("instruction").value = state.instruction || "";
  $("instruction").readOnly = !!state.free;
  text("guidance", state.free ? "Free lab guidance is fixed. Change delegated actions above." :
    "Shared with the API. Omit secrets and client data.");
  $("instruction").oninput();
  message("mandate-error", "");
  $("mandate").showModal();
};
$("instruction").oninput = () => text("counter", $("instruction").value.length + " / 350");
$("cancel-mandate").onclick = () => $("mandate").close();
$("save-mandate").onclick = () => {
  const instruction = $("instruction").value.trim().replace(/\s+/g, " ");
  if (!instruction) {
    message("mandate-error", "Enter brief guidance for the agent.");
    $("instruction").focus();
    return;
  }
  submit("mandate", {
    allow: permissionInputs.filter(item => item.checked).map(item => item.value),
    instruction
  });
};
$("html").onclick = () => download("html");
$("json").onclick = () => download("json");
$("mail").onclick = () => download("eml");

// Pasting the private link over the open dashboard changes only the fragment.
// Reload to run the initial fragment cleanup and discard the previous session UI.
window.addEventListener("hashchange", () => {
  if (/^#[A-Za-z0-9_-]{43}$/.test(location.hash)) location.reload();
  else if (location.hash) history.replaceState(null, "", location.pathname);
});

function openDesktop() {
  const field = $("desktop-link");
  const match = /^http:\/\/127\.0\.0\.1:8788\/#([A-Za-z0-9_-]{43})$/.exec(field.value.trim());
  field.value = "";
  if (!match) {
    message("desktop-error", "Paste the complete link from Logs, including the part after #.");
    field.focus();
    return;
  }
  // Never navigate to an address from the clipboard. Use the already open local port.
  location.hash = match[1];
}
$("desktop-open").onclick = openDesktop;
$("desktop-link").onkeydown = event => { if (event.key === "Enter") openDesktop(); };
function showSetup(expired = false) {
  setup(true);
  status();
  const cmd = $("setup-command");
  const copy = $("copy-start");
  const guide = $("setup-terminal").querySelector("a");
  message("error", expired ? "This private link is no longer valid. " + linkHint : "");
  message("connect-status", "");
  cmd.hidden = copy.hidden = true;
  text("setup-hint", "Checking the local guard…");
  $("copy-start").onclick = async () => {
    try {
      await navigator.clipboard.writeText(cmd.textContent);
      text("copy-start","Copied");
    } catch {
      const r = document.createRange();
      r.selectNodeContents(cmd);
      getSelection().removeAllRanges();
      getSelection().addRange(r);
      text("copy-start", "Command selected · copy it");
    }
  };
  fetch("/setup-status", {cache:"no-store",credentials:"omit",redirect:"error",signal:AbortSignal.timeout(10000)})
    .then(r => r.ok ? r.json() : null).then(info => {
      if (!info || typeof info.guard !== "boolean" || typeof info.configured !== "boolean") {
        throw new Error("No setup status");
      }
      if (info.desktop && info.guard) {
        text("free-heading","Open your Desktop lab");
        text("intro","The lab is running. Open this container in Docker Desktop, select Logs and copy the newest private link.");
        text("setup-hint","Keep the link private. Anyone with it can control this lab.");
        $("key-guide").hidden = $("terminal-note").hidden = true;
        $("desktop-reopen").hidden = false;
        guide.href = "https://github.com/SAWM-io/sawm-defense/tree/main/demo/inspection";
        guide.textContent = "Review the source and permissions on GitHub ↗";
        return;
      } else if (!info.guard) {
        text("free-heading","Start both services");
        text("intro","The Compose console cannot reach its guard. Stop the incomplete lab to free port 8788. No account has been created.");
        text("setup-hint","With Git and Docker Compose installed, run this on your computer to start the console and isolated guard from the current main branch.");
        text("setup-command",'docker compose -f "https://github.com/SAWM-io/sawm-defense.git#main:demo/quick.yaml" up');
        guide.textContent = "Official README · pinned version or local Compose file ↗";
      } else if (info.configured) {
        text("free-heading","Reopen your lab");
        text("intro","The console and guard are already running. Get the private link again without restarting either service.");
        text("setup-hint","For the one-command setup, run this in another terminal on this computer.");
        text("setup-command","docker compose -p sawm-defense-quick exec -T console python -B access.py --link");
        const local = element("details", "");
        local.append(element("summary", "Started with a local compose.yaml?"),
          element("p", "In the folder where you started the lab, run this command instead."),
          element("code", "docker compose exec -T console python -B access.py --link"));
        guide.before(local);
      } else {
        text("setup-command","docker compose exec -T console python -B access.py --quick");
        text("setup-hint","Both services are ready. Run this command in the Compose folder for private setup.");
      }
      cmd.hidden = copy.hidden = false;
    }).catch(() => {
      text("setup-hint","Cannot reach the console. Check that Docker is running, then reload this page.");
    });
}

if (ticket) {
  refresh();
  setInterval(refresh, 1000);
} else showSetup();
