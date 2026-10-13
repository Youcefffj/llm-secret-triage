"use strict";

// every word the page shows, in both languages. the button in the corner switches
const STRINGS = {
  en: {
    "lang.other": "FR",
    "lang.label": "Passer en français",
    "home.machine": "This machine",
    "home.recheck": "Check again",
    "home.ready": "Ready to scan.",
    "home.notReady": "Not ready: fix what is marked ✗.",
    "check.gitleaks": "gitleaks, the scanner",
    "check.data": "Data folder (scans hold raw values: it stays on this machine)",
    "check.model-server": "Local model server",
    "check.model": "Default local model",
    "check.claude": "Claude Code CLI",
    "check.codex": "Codex CLI",
    "fix.gitleaks": "Run `secret-triage setup` in a terminal, then check again.",
    "fix.data": "Set SECRET_TRIAGE_DATA_DIR to a folder this account can write to.",
    "fix.model-server": "Optional: start LM Studio's server (`lms server start`) or Ollama, or triage with Claude or Codex.",
    "fix.model": "Optional: load it in the model server, or pick another model when you triage.",
    "fix.claude": "Optional: install the claude CLI and log in to triage with that subscription.",
    "fix.codex": "Optional: install the codex CLI and log in to triage with that subscription.",
    "scan.new": "New scan",
    "scan.folder": "Folder to scan",
    "scan.placeholder": "C:\\Shares\\Finance, /Volumes/share or \\\\server\\share",
    "scan.start": "Scan",
    "scan.hint": "Every file is opened once: text, Word, Excel, PowerPoint (old formats too), PDF, CSV, Outlook messages and zip archives. Nothing of a file is kept but its findings.",
    "scans.title": "Scans",
    "scans.empty": "No scan yet.",
    "col.folder": "Folder",
    "col.date": "Date",
    "col.read": "Files read",
    "col.unread": "Not read",
    "col.findings": "Findings",
    "col.model": "Model",
    "triage.none": "not triaged",
    "detail.back": "← All scans",
    "detail.meta": "{date} · {read} files read · {unread} not read · {findings} findings",
    "detail.export": "Export what to fix (CSV)",
    "detail.unread": "Files not read ({n})",
    "triage.title": "Ask a model",
    "triage.provider": "Provider",
    "triage.local": "Local model: raw values stay on this machine",
    "triage.claude-code": "Claude Code: sees masked values only",
    "triage.codex": "Codex: sees masked values only",
    "triage.model": "Model",
    "triage.accountDefault": "the account's default",
    "triage.dropped": "Also send what the prefilter set aside",
    "triage.start": "Ask",
    "triage.last": "Last triage: {model} ({provider}, prompt {prompt}), {date}.",
    "triage.never": "Not triaged yet: the findings below are in file order.",
    "triage.noServer": "No local model server answers. Start one, or pick Claude Code or Codex.",
    "tab.review": "To review",
    "tab.real": "Real",
    "tab.notReal": "Not real",
    "tab.kept": "All",
    "tab.dropped": "Set aside by the prefilter",
    "reveal": "Show the values",
    "verdict.secret": "model: secret",
    "verdict.not_secret": "model: not a secret",
    "verdict.failed": "model: no usable answer",
    "dropped.by": "set aside: {rule}",
    "answer.secret": "Real",
    "answer.not_secret": "Not real",
    "answer.clear": "Not sure",
    "empty.tab": "Nothing here.",
    "job.scan": "Scanning… {done} files read",
    "job.triage": "Asking the model… {done} / {total}",
    "job.scanDone": "Scan done.",
    "job.triageDone": "Triage done.",
    "job.open": "Open",
    "job.failed": "Failed: {message}",
    "job.close": "Close",
    "error": "Something went wrong: {message}",
  },
  fr: {
    "lang.other": "EN",
    "lang.label": "Switch to English",
    "home.machine": "Ce poste",
    "home.recheck": "Vérifier à nouveau",
    "home.ready": "Prêt à scanner.",
    "home.notReady": "Pas prêt : corrige ce qui est marqué ✗.",
    "check.gitleaks": "gitleaks, le scanner",
    "check.data": "Dossier de données (les scans contiennent les valeurs en clair : il reste sur ce poste)",
    "check.model-server": "Serveur de modèle local",
    "check.model": "Modèle local par défaut",
    "check.claude": "CLI Claude Code",
    "check.codex": "CLI Codex",
    "fix.gitleaks": "Lance `secret-triage setup` dans un terminal, puis vérifie à nouveau.",
    "fix.data": "Donne à SECRET_TRIAGE_DATA_DIR un dossier où ce compte peut écrire.",
    "fix.model-server": "Facultatif : démarre le serveur de LM Studio (`lms server start`) ou Ollama, ou trie avec Claude ou Codex.",
    "fix.model": "Facultatif : charge-le dans le serveur de modèle, ou choisis-en un autre au moment du tri.",
    "fix.claude": "Facultatif : installe la CLI claude et connecte-toi pour trier avec cet abonnement.",
    "fix.codex": "Facultatif : installe la CLI codex et connecte-toi pour trier avec cet abonnement.",
    "scan.new": "Nouveau scan",
    "scan.folder": "Dossier à scanner",
    "scan.placeholder": "C:\\Partages\\Compta, /Volumes/partage ou \\\\serveur\\partage",
    "scan.start": "Scanner",
    "scan.hint": "Chaque fichier est ouvert une fois : texte, Word, Excel, PowerPoint (anciens formats compris), PDF, CSV, messages Outlook et archives zip. Rien d'un fichier n'est gardé, sauf ses trouvailles.",
    "scans.title": "Scans",
    "scans.empty": "Aucun scan pour l'instant.",
    "col.folder": "Dossier",
    "col.date": "Date",
    "col.read": "Fichiers lus",
    "col.unread": "Non lus",
    "col.findings": "Trouvailles",
    "col.model": "Modèle",
    "triage.none": "pas trié",
    "detail.back": "← Tous les scans",
    "detail.meta": "{date} · {read} fichiers lus · {unread} non lus · {findings} trouvailles",
    "detail.export": "Exporter la liste à corriger (CSV)",
    "detail.unread": "Fichiers non lus ({n})",
    "triage.title": "Demander à un modèle",
    "triage.provider": "Fournisseur",
    "triage.local": "Modèle local : les valeurs restent sur ce poste",
    "triage.claude-code": "Claude Code : ne voit que des valeurs masquées",
    "triage.codex": "Codex : ne voit que des valeurs masquées",
    "triage.model": "Modèle",
    "triage.accountDefault": "celui du compte",
    "triage.dropped": "Envoyer aussi ce que le préfiltre a écarté",
    "triage.start": "Lancer",
    "triage.last": "Dernier tri : {model} ({provider}, prompt {prompt}), {date}.",
    "triage.never": "Pas encore trié : les trouvailles ci-dessous sont dans l'ordre des fichiers.",
    "triage.noServer": "Aucun serveur de modèle local ne répond. Démarres-en un, ou choisis Claude Code ou Codex.",
    "tab.review": "À revoir",
    "tab.real": "Réels",
    "tab.notReal": "Faux positifs",
    "tab.kept": "Tous",
    "tab.dropped": "Écartés par le préfiltre",
    "reveal": "Afficher les valeurs",
    "verdict.secret": "modèle : secret",
    "verdict.not_secret": "modèle : pas un secret",
    "verdict.failed": "modèle : pas de réponse exploitable",
    "dropped.by": "écarté : {rule}",
    "answer.secret": "Réel",
    "answer.not_secret": "Pas réel",
    "answer.clear": "Pas sûr",
    "empty.tab": "Rien ici.",
    "job.scan": "Scan en cours… {done} fichiers lus",
    "job.triage": "Le modèle répond… {done} / {total}",
    "job.scanDone": "Scan terminé.",
    "job.triageDone": "Tri terminé.",
    "job.open": "Ouvrir",
    "job.failed": "Échec : {message}",
    "job.close": "Fermer",
    "error": "Une erreur est survenue : {message}",
  },
};

// browser storage can be off or full: the page works without it
function remember(key, value) {
  try {
    if (value === undefined) return localStorage.getItem(key);
    localStorage.setItem(key, value);
  } catch {
    return null;
  }
  return value;
}

let lang = remember("lang") || ((navigator.language || "").startsWith("fr") ? "fr" : "en");

function t(key, params = {}) {
  const text = STRINGS[lang][key] ?? STRINGS.en[key] ?? key;
  return text.replace(/\{(\w+)\}/g, (_, name) => (params[name] ?? "").toString());
}

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[c]);
}

// the token comes in the first address only: kept for this tab, then wiped from the address bar
const query = new URLSearchParams(location.search);
if (query.get("token")) {
  try { sessionStorage.setItem("token", query.get("token")); } catch { /* kept in memory below */ }
  history.replaceState(null, "", location.pathname + location.hash);
}
let token = query.get("token");
try { token = token || sessionStorage.getItem("token"); } catch { /* no storage */ }

async function api(path, options = {}) {
  const response = await fetch("/api/" + path, {
    ...options,
    headers: { "X-Token": token || "", "Content-Type": "application/json", ...(options.headers || {}) },
  });
  if (!response.ok) {
    let message = response.statusText;
    try { message = (await response.json()).error || message; } catch { /* not JSON */ }
    throw new Error(message);
  }
  const type = response.headers.get("Content-Type") || "";
  return type.startsWith("application/json") ? response.json() : response.blob();
}

function post(path, body) {
  return api(path, { method: "POST", body: JSON.stringify(body) });
}

function download(blob, name) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function when(iso) {
  if (!iso) return "";
  const date = new Date(iso);
  return isNaN(date) ? iso : date.toLocaleString(lang === "fr" ? "fr-FR" : "en-GB", {
    dateStyle: "medium", timeStyle: "short",
  });
}

function count(value) {
  return value === null || value === undefined ? "—" : String(value);
}

const view = document.getElementById("view");

// ---------- home: this machine, a new scan, the scans so far

async function renderHome() {
  view.innerHTML = `
    <section class="card" id="machine"><h2>${esc(t("home.machine"))}</h2><p class="muted">…</p></section>
    <section class="card">
      <h2>${esc(t("scan.new"))}</h2>
      <form id="scan-form" class="row">
        <input type="text" id="folder" name="folder" required autocomplete="off"
               placeholder="${esc(t("scan.placeholder"))}" aria-label="${esc(t("scan.folder"))}">
        <button class="primary" type="submit">${esc(t("scan.start"))}</button>
      </form>
      <p class="hint">${esc(t("scan.hint"))}</p>
      <p class="error" id="scan-error" hidden></p>
    </section>
    <section class="card" id="scans"><h2>${esc(t("scans.title"))}</h2><p class="muted">…</p></section>`;

  document.getElementById("scan-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const error = document.getElementById("scan-error");
    error.hidden = true;
    try {
      await post("scans", { folder: document.getElementById("folder").value });
      watchJob(true);
    } catch (failure) {
      error.textContent = t("error", { message: failure.message });
      error.hidden = false;
    }
  });
  renderMachine();
  renderScans();
}

async function renderMachine() {
  const box = document.getElementById("machine");
  if (!box) return;
  let checks;
  try {
    checks = await api("doctor");
  } catch (failure) {
    if (!box.isConnected) return;
    box.innerHTML = `<h2>${esc(t("home.machine"))}</h2><p class="error">${esc(t("error", { message: failure.message }))}</p>`;
    return;
  }
  if (!box.isConnected) return; // the user went elsewhere while the checks ran
  const ready = checks.every((check) => check.ok || !check.required);
  const items = checks.map((check) => {
    const kind = check.ok ? "ok" : check.required ? "bad" : "optional";
    const icon = check.ok ? "✓" : check.required ? "✗" : "–";
    return `<li class="${kind}">
      <span class="icon" aria-hidden="true">${icon}</span><span>${esc(t("check." + check.name))}</span>
      <span class="detail">${esc(check.detail)}</span>
      ${check.ok ? "" : `<span class="fix">${esc(t("fix." + check.name))}</span>`}
    </li>`;
  }).join("");
  box.innerHTML = `
    <h2>${esc(t("home.machine"))}</h2>
    <ul class="checks">${items}</ul>
    <p class="status ${ready ? "ok" : "bad"}">${esc(t(ready ? "home.ready" : "home.notReady"))}</p>
    <button type="button" id="recheck">${esc(t("home.recheck"))}</button>`;
  box.querySelector("#recheck").addEventListener("click", renderMachine);
}

async function renderScans() {
  const box = document.getElementById("scans");
  if (!box) return;
  let scans;
  try {
    scans = await api("scans");
  } catch (failure) {
    if (!box.isConnected) return;
    box.innerHTML = `<h2>${esc(t("scans.title"))}</h2><p class="error">${esc(t("error", { message: failure.message }))}</p>`;
    return;
  }
  if (!box.isConnected) return;
  if (!scans.length) {
    box.innerHTML = `<h2>${esc(t("scans.title"))}</h2><p class="empty">${esc(t("scans.empty"))}</p>`;
    return;
  }
  const rows = scans.map((scan) => `
    <tr class="link" data-scan="${esc(scan.name)}" tabindex="0">
      <td class="folder">${esc(scan.folder || scan.name)}</td>
      <td>${esc(when(scan.started_at))}</td>
      <td class="num optional">${esc(count(scan.files_read))}</td>
      <td class="num optional">${esc(count(scan.unread))}</td>
      <td class="num">${esc(count(scan.findings))}</td>
      <td class="optional">${esc(scan.triage ? scan.triage.model : t("triage.none"))}</td>
    </tr>`).join("");
  box.innerHTML = `
    <h2>${esc(t("scans.title"))}</h2>
    <div class="table-wrap"><table>
      <thead><tr>
        <th>${esc(t("col.folder"))}</th><th>${esc(t("col.date"))}</th>
        <th class="num optional">${esc(t("col.read"))}</th><th class="num optional">${esc(t("col.unread"))}</th>
        <th class="num">${esc(t("col.findings"))}</th><th class="optional">${esc(t("col.model"))}</th>
      </tr></thead>
      <tbody>${rows}</tbody>
    </table></div>`;
  box.querySelectorAll("tr[data-scan]").forEach((row) => {
    const open = () => { location.hash = "#/scan/" + encodeURIComponent(row.dataset.scan); };
    row.addEventListener("click", open);
    row.addEventListener("keydown", (event) => { if (event.key === "Enter") open(); });
  });
}

// ---------- one scan: ask a model, go through the findings, export

const TABS = {
  review: (f) => f.kept && !f.label,
  real: (f) => f.label === "secret",
  notReal: (f) => f.label === "not_secret",
  kept: (f) => f.kept,
  dropped: (f) => !f.kept,
};
let current = { name: null, detail: null, tab: "review", reveal: false };

// what the model calls a secret first, then what it couldn't judge, then the rest
function rank(finding) {
  const verdict = finding.verdict;
  if (!verdict) return 1;
  if (verdict.verdict === "secret") return 0;
  if (!verdict.verdict) return 1;
  return 2;
}

async function renderScan(name) {
  if (current.name !== name) current = { name, detail: null, tab: "review", reveal: false };
  let detail;
  try {
    detail = await api("scans/" + encodeURIComponent(name));
  } catch (failure) {
    view.innerHTML = `<p><a href="#/">${esc(t("detail.back"))}</a></p><p class="error">${esc(t("error", { message: failure.message }))}</p>`;
    return;
  }
  if (current.name !== name || !location.hash.startsWith("#/scan/")) return; // moved on meanwhile
  current.detail = detail;
  const { scan } = current.detail;
  const last = scan.triage
    ? t("triage.last", { model: scan.triage.model, provider: scan.triage.provider, prompt: scan.triage.prompt_version, date: when(scan.triage.started_at) })
    : t("triage.never");
  view.innerHTML = `
    <p><a href="#/">${esc(t("detail.back"))}</a></p>
    <h1>${esc(scan.folder || scan.name)}</h1>
    <p class="meta">${esc(t("detail.meta", { date: when(scan.started_at), read: count(scan.files_read), unread: count(scan.unread), findings: scan.findings }))}</p>
    <div class="actions">
      <button type="button" id="export">${esc(t("detail.export"))}</button>
      ${scan.unread ? `<button type="button" id="unread">${esc(t("detail.unread", { n: scan.unread }))}</button>` : ""}
    </div>
    <section class="card">
      <h2>${esc(t("triage.title"))}</h2>
      <form id="triage-form" class="triage-form">
        <label for="provider">${esc(t("triage.provider"))}</label>
        <select id="provider">
          <option value="local">${esc(t("triage.local"))}</option>
          <option value="claude-code">${esc(t("triage.claude-code"))}</option>
          <option value="codex">${esc(t("triage.codex"))}</option>
        </select>
        <label for="model">${esc(t("triage.model"))}</label>
        <span id="model-slot"></span>
        <label class="full"><input type="checkbox" id="include-dropped"> ${esc(t("triage.dropped"))}</label>
        <div class="full row"><button class="primary" type="submit">${esc(t("triage.start"))}</button>
        <span class="error" id="triage-error" hidden></span></div>
      </form>
      <p class="hint">${esc(last)}</p>
    </section>
    <div class="tabs" role="tablist" id="tabs"></div>
    <div class="toolbar">
      <label><input type="checkbox" id="reveal" ${current.reveal ? "checked" : ""}> ${esc(t("reveal"))}</label>
    </div>
    <ol class="findings" id="findings"></ol>`;

  const fetchFile = async (path, file) => {
    try {
      download(await api(path), file);
    } catch (failure) {
      alertJob(t("error", { message: failure.message }));
    }
  };
  document.getElementById("export").addEventListener("click", () =>
    fetchFile(`scans/${encodeURIComponent(name)}/export?lang=${lang}`, `${name}-to-fix.csv`));
  document.getElementById("unread")?.addEventListener("click", () =>
    fetchFile(`scans/${encodeURIComponent(name)}/unread`, `${name}-unread.txt`));
  document.getElementById("reveal").addEventListener("change", (event) => {
    current.reveal = event.target.checked;
    renderFindings();
  });
  const provider = document.getElementById("provider");
  provider.addEventListener("change", () => renderModelPicker(provider.value));
  renderModelPicker("local");
  document.getElementById("triage-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const error = document.getElementById("triage-error");
    error.hidden = true;
    try {
      await post(`scans/${encodeURIComponent(name)}/triage`, {
        provider: provider.value,
        model: document.getElementById("model").value.trim(),
        include_dropped: document.getElementById("include-dropped").checked,
      });
      watchJob(true);
    } catch (failure) {
      error.textContent = t("error", { message: failure.message });
      error.hidden = false;
    }
  });
  renderFindings();
}

async function renderModelPicker(provider) {
  const slot = document.getElementById("model-slot");
  if (provider !== "local") {
    const value = provider === "claude-code" ? "haiku" : "";
    slot.innerHTML = `<input type="text" id="model" value="${esc(value)}" placeholder="${esc(t("triage.accountDefault"))}">`;
    return;
  }
  const models = await api("models").catch(() => []);
  if (!models.length) {
    slot.innerHTML = `<input type="text" id="model" value="google/gemma-4-12b-qat"><span class="hint">${esc(t("triage.noServer"))}</span>`;
    return;
  }
  const chosen = models.includes("google/gemma-4-12b-qat") ? "google/gemma-4-12b-qat" : models[0];
  slot.innerHTML = `<select id="model">${models.map((model) =>
    `<option ${model === chosen ? "selected" : ""}>${esc(model)}</option>`).join("")}</select>`;
}

function renderFindings() {
  const findings = current.detail.findings;
  const tabs = document.getElementById("tabs");
  tabs.innerHTML = Object.keys(TABS).map((tab) => `
    <button type="button" role="tab" data-tab="${tab}" aria-selected="${tab === current.tab}">
      ${esc(t("tab." + tab))} (${findings.filter(TABS[tab]).length})
    </button>`).join("");
  tabs.querySelectorAll("button").forEach((button) => button.addEventListener("click", () => {
    current.tab = button.dataset.tab;
    renderFindings();
  }));

  const shown = findings.filter(TABS[current.tab])
    .sort((a, b) => rank(a) - rank(b) || a.path.localeCompare(b.path) || a.line - b.line);
  const list = document.getElementById("findings");
  if (!shown.length) {
    list.innerHTML = `<li class="empty">${esc(t("empty.tab"))}</li>`;
    return;
  }
  list.innerHTML = shown.map(findingCard).join("");
  list.querySelectorAll("button[data-label]").forEach((button) => {
    button.addEventListener("click", () => answer(button.closest("li").dataset.id, button.dataset.label || null));
  });
}

// every value found in the scan, longest first so a value inside another is masked last
function hide(text) {
  if (current.reveal) return text;
  const values = current.detail.findings
    .filter((item) => item.value)
    .sort((a, b) => b.value.length - a.value.length);
  for (const item of values) text = text.split(item.value).join(item.masked);
  return text;
}

function findingCard(finding) {
  const verdict = finding.verdict;
  let badge = "";
  if (verdict) {
    const kind = verdict.verdict || "failed";
    const confidence = verdict.confidence === null ? "" : ` · ${verdict.confidence.toFixed(2)}`;
    badge = `<span class="badge ${kind}">${esc(t("verdict." + kind))}${esc(confidence)}</span>`;
  }
  const dropped = finding.kept ? "" : `<span class="badge">${esc(t("dropped.by", { rule: finding.dropped_by }))}</span>`;
  const value = current.reveal ? finding.value : finding.masked;
  // the context with the value marked. hidden, every value of the scan is masked in it:
  // the next row of a table often holds another password
  const context = finding.context.split(finding.value)
    .map((part) => esc(hide(part))).join(`<mark>${esc(value)}</mark>`);
  const reason = verdict ? (verdict.reason || verdict.error || "") : "";
  const shownReason = hide(reason.split(finding.value).join(value));
  const buttons = [["secret", "answer.secret"], ["not_secret", "answer.not_secret"], ["", "answer.clear"]]
    .map(([label, key]) => `<button type="button" data-label="${label}"
      aria-pressed="${(finding.label || "") === label && label !== ""}">${esc(t(key))}</button>`).join("");
  return `<li class="finding" data-id="${esc(finding.id)}">
    <div class="where"><code>${esc(finding.path)}:${finding.line}</code>
      <span class="badge">${esc(finding.rule)}</span>${badge}${dropped}</div>
    <pre class="context">${context}</pre>
    ${shownReason ? `<p class="reason">${esc(shownReason)}</p>` : ""}
    <div class="answer">${buttons}</div>
  </li>`;
}

async function answer(id, label) {
  try {
    await post(`scans/${encodeURIComponent(current.name)}/label`, { id, label });
  } catch (failure) {
    alertJob(t("error", { message: failure.message }));
    return;
  }
  const finding = current.detail.findings.find((item) => item.id === id);
  finding.label = label;
  renderFindings();
}

// ---------- the job under way: a scan or a triage, polled until it ends

const jobBox = document.getElementById("job");
let polling = null;
let watching = false; // a job this page saw running: its end is worth showing

function alertJob(message) {
  jobBox.className = "job failed";
  jobBox.innerHTML = `<button class="close" type="button" aria-label="${esc(t("job.close"))}">×</button>${esc(message)}`;
  jobBox.hidden = false;
  jobBox.querySelector(".close").addEventListener("click", () => { jobBox.hidden = true; });
}

function watchJob(started = false) {
  if (started) watching = true;
  if (!polling) polling = setInterval(pollJob, 1000);
  pollJob();
}

async function pollJob() {
  let job;
  try {
    job = await api("job");
  } catch {
    return;
  }
  if (!job) {
    clearInterval(polling);
    polling = null;
    return;
  }
  if (job.state === "running") {
    watching = true;
    const share = job.total ? Math.round((100 * job.done) / job.total) : null;
    jobBox.className = "job";
    jobBox.innerHTML = `${esc(t("job." + job.kind, { done: job.done, total: job.total ?? "…" }))}
      ${share === null ? "" : `<div class="bar-track"><div class="bar-fill"></div></div>`}`;
    // set from script: the page's security policy refuses inline style attributes
    if (share !== null) jobBox.querySelector(".bar-fill").style.width = share + "%";
    jobBox.hidden = false;
    return;
  }
  clearInterval(polling);
  polling = null;
  // a job that ended before this page opened is old news
  if (!watching) return;
  watching = false;
  if (job.state === "failed") {
    alertJob(t("job.failed", { message: job.message }));
    return;
  }
  jobBox.className = "job";
  const open = job.scan ? ` <a href="#/scan/${encodeURIComponent(job.scan)}">${esc(t("job.open"))}</a>` : "";
  jobBox.innerHTML = `<button class="close" type="button" aria-label="${esc(t("job.close"))}">×</button>
    ${esc(t(job.kind === "scan" ? "job.scanDone" : "job.triageDone"))}${open}`;
  jobBox.hidden = false;
  jobBox.querySelector(".close").addEventListener("click", () => { jobBox.hidden = true; });
  route();
}

// ---------- language, routing, start

const langButton = document.getElementById("lang");

function applyLanguage() {
  document.documentElement.lang = lang;
  langButton.textContent = t("lang.other");
  langButton.setAttribute("aria-label", t("lang.label"));
}

langButton.addEventListener("click", () => {
  lang = lang === "fr" ? "en" : "fr";
  remember("lang", lang);
  applyLanguage();
  route();
});

function route() {
  const match = location.hash.match(/^#\/scan\/(.+)$/);
  if (match) renderScan(decodeURIComponent(match[1]));
  else renderHome();
}

window.addEventListener("hashchange", route);
applyLanguage();
route();
watchJob();
