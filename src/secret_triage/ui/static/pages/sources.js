// the places a team scans: saved once, tested, scanned on demand
import { html, useEffect, useState } from "../vendor/preact-htm.js";
import { api, post, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import {
  Button, Callout, Card, Drawer, Empty, ErrorNote, Field, Icon, Loading, PageHeader,
  Hint,
} from "../components/ui.js";

// what a successful check found, worded for the kind of place
function reachable(t, type, detail) {
  const key = {
    archive: "sources.okArchive", confluence: "sources.okConfluence",
    git: "sources.okGit", bitbucket: "sources.okBitbucket", sharepoint: "sources.okSharepoint",
  }[type] || "sources.okFolder";
  return t(key, { n: detail });
}

export const TYPES = [
  ["folder", "folder"],
  ["windows-share", "share"],
  ["smb", "share"],
  ["archive", "archive"],
  ["confluence", "docs"],
  ["git", "code"],
  ["bitbucket", "code"],
  ["sharepoint", "cloud"],
];

// the kinds that log in: what their account, secret and scope fields are called
const LOGIN = {
  smb: { user: "sources.username", userPlaceholder: "sources.usernamePlaceholder",
    secret: "sources.password", secretHelp: "sources.passwordHelp" },
  confluence: { user: "sources.confluenceAccount", userHelp: "sources.confluenceAccountHelp",
    userPlaceholder: "sources.emailPlaceholder", secret: "sources.token", secretHelp: "sources.tokenHelp",
    scope: "sources.scope" },
  git: { user: "sources.gitAccount", userHelp: "sources.gitAccountHelp",
    userPlaceholder: "sources.gitAccountPlaceholder", secret: "sources.gitToken", secretHelp: "sources.tokenHelp" },
  bitbucket: { user: "sources.bitbucketAccount", userHelp: "sources.bitbucketAccountHelp",
    userPlaceholder: "sources.emailPlaceholder", secret: "sources.token", secretHelp: "sources.tokenHelp",
    scope: "sources.projects" },
  sharepoint: { tenant: "sources.tenant", user: "sources.clientId", userHelp: "sources.clientIdHelp",
    userPlaceholder: "sources.guidPlaceholder", secret: "sources.clientSecret", secretHelp: "sources.clientSecretHelp" },
};
// what can be scanned once without saving it: what needs no token
const QUICK_TYPES = TYPES.filter(([id]) => !LOGIN[id] || id === "smb");
const TYPE_ICON = Object.fromEntries(TYPES);

export function Sources({ route }) {
  const { t, version, navigate, toast, watchJob } = useApp();
  const [sources, setSources] = useState(null);
  const [error, setError] = useState(null);
  const [editing, setEditing] = useState(route.params.add ? {} : null);
  const load = () => { setError(null); api("sources").then(setSources).catch(setError); };
  useEffect(load, [version]);

  const close = () => { setEditing(null); if (route.params.add) navigate(link("sources")); };
  const scan = async (source) => {
    try {
      await post(`sources/${source.id}/scan`);
      watchJob();
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    }
  };
  const test = async (source) => {
    const result = await post(`sources/${source.id}/check`).catch((failure) => ({ ok: false, reason: "", detail: failure.message }));
    toast(result.ok ? reachable(t, source.type, result.detail) : `${t("check." + result.reason)} ${result.detail || ""}`,
      result.ok ? "success" : "danger");
  };

  if (error) return html`<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!sources) return html`<${Loading} />`;

  return html`
    <${PageHeader} title=${t("sources.title")} subtitle=${t("sources.subtitle")}>
      <${Button} kind="primary" icon="plus" onClick=${() => setEditing({})}>${t("sources.add")}</${Button}>
    </${PageHeader}>
    <${Hint}>${t("hint.sources")}</${Hint}>

    ${!sources.length ? html`<${Card}><${Empty} icon="sources" title=${t("sources.empty")}
        action=${html`<${Button} kind="primary" icon="plus" onClick=${() => setEditing({})}>${t("sources.add")}</${Button}>`} /></${Card}>`
    : html`<div class="source-grid">
      ${sources.map((source) => html`<article key=${source.id} class="card source-card">
        <div class="source-top">
          <span class="source-icon"><${Icon} name=${TYPE_ICON[source.type] || "folder"} size=${20} /></span>
          <div class="source-title">
            <h2>${source.name}</h2>
            <span class="badge badge-muted">${t("type." + source.type)}</span>
          </div>
          <button type="button" class="icon-btn" aria-label=${t("common.edit")} onClick=${() => setEditing(source)}><${Icon} name="edit" /></button>
        </div>
        <p class="mono source-location" title=${source.location}>${source.location}</p>
        <div class="source-meta">
          ${source.last_scan ? html`
            <a href=${link("scans", [source.last_scan.name])}>${t("sources.lastScan")} · ${t.date(source.last_scan.started_at)}</a>
            <a href=${link("findings", [], { source: source.name, status: "open" })}>${t("sources.findings", { n: t.number(source.last_scan.findings) })}</a>`
          : html`<span class="muted">${t("sources.lastScan")} · ${t("common.never")}</span>`}
        </div>
        <div class="source-actions">
          <${Button} kind="primary" icon="play" onClick=${() => scan(source)}>${t("sources.scanNow")}</${Button}>
          <${Button} kind="ghost" icon="check" onClick=${() => test(source)}>${t("common.test")}</${Button}>
        </div>
      </article>`)}
    </div>`}

    <${QuickScan} />

    ${editing ? html`<${SourceDrawer} source=${editing.id ? editing : null} onClose=${close}
      onSaved=${(saved, andScan) => { close(); load(); toast(t("sources.saved"), "success"); if (andScan) scan(saved); }}
      onDeleted=${() => { close(); load(); toast(t("sources.deleted"), "success"); }} />` : null}`;
}

function QuickScan() {
  const { t, toast, watchJob } = useApp();
  const [type, setType] = useState("folder");
  const [location, setLocation] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const run = async (event) => {
    event.preventDefault();
    setBusy(true);
    try {
      await post("scans", { type, location, username, password });
      watchJob();
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    } finally {
      setBusy(false);
    }
  };
  return html`<${Card} title=${t("sources.quick")}>
    <p class="muted card-intro">${t("sources.quickText")}</p>
    <form class="inline-form" onSubmit=${run}>
      <select aria-label=${t("sources.type")} value=${type} onChange=${(e) => setType(e.target.value)}>
        ${QUICK_TYPES.map(([id]) => html`<option value=${id}>${t("type." + id)}</option>`)}
      </select>
      <input type="text" required aria-label=${t("sources.location")} placeholder=${t(`type.${type}.placeholder`)}
        value=${location} onInput=${(e) => setLocation(e.target.value)} />
      ${type === "smb" ? html`
        <input type="text" aria-label=${t("sources.username")} placeholder=${t("sources.username")}
          value=${username} onInput=${(e) => setUsername(e.target.value)} autocomplete="off" />
        <input type="password" aria-label=${t("sources.password")} placeholder=${t("sources.password")}
          value=${password} onInput=${(e) => setPassword(e.target.value)} autocomplete="new-password" />` : null}
      <${Button} kind="primary" icon="play" type="submit" busy=${busy}>${t("sources.scan")}</${Button}>
    </form>
  </${Card}>`;
}

function SourceDrawer({ source, onClose, onSaved, onDeleted }) {
  const { t, toast } = useApp();
  const [type, setType] = useState(source?.type || "folder");
  const [name, setName] = useState(source?.name || "");
  const [location, setLocation] = useState(source?.location || "");
  const [username, setUsername] = useState(source?.username || "");
  const [password, setPassword] = useState("");
  const [scope, setScope] = useState(source?.scope || "");
  const [tenant, setTenant] = useState(source?.tenant || "");
  const [check, setCheck] = useState(null);
  const [busy, setBusy] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);
  useEffect(() => setCheck(null), [type, location, username, password, scope, tenant]);

  const runCheck = async () => {
    setBusy("check");
    try {
      setCheck(await post("sources/check", {
        type, location, username: needsLogin ? username : "", password, tenant, id: source?.id,
      }));
    } catch (failure) {
      setCheck({ ok: false, reason: "", detail: failure.message });
    } finally {
      setBusy("");
    }
  };
  const save = async (andScan) => {
    setBusy(andScan ? "scan" : "save");
    try {
      const body = {
        name, type, location,
        username: needsLogin ? username : "",
        password: needsLogin ? password : "",
        scope: login?.scope ? scope : "",
        tenant: login?.tenant ? tenant : "",
      };
      const saved = source ? await post(`sources/${source.id}`, body) : await post("sources", body);
      onSaved(saved, andScan);
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    } finally {
      setBusy("");
    }
  };
  const remove = async () => {
    if (!confirmDelete) { setConfirmDelete(true); return; }
    try {
      await post(`sources/${source.id}/delete`);
      onDeleted();
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    }
  };
  const ready = name.trim() && location.trim();
  const login = LOGIN[type];
  const needsLogin = Boolean(login);

  return html`<${Drawer} title=${source ? source.name : t("sources.add")} onClose=${onClose}
    footer=${html`
      ${source ? html`<${Button} kind=${confirmDelete ? "danger" : "ghost"} icon="trash" onClick=${remove}>
        ${confirmDelete ? t("sources.deleteConfirm", { name: source.name }) : t("common.delete")}</${Button}>` : null}
      <span class="spacer"></span>
      <${Button} onClick=${onClose}>${t("common.cancel")}</${Button}>
      <${Button} busy=${busy === "save"} disabled=${!ready} onClick=${() => save(false)}>${t("common.save")}</${Button}>
      <${Button} kind="primary" icon="play" busy=${busy === "scan"} disabled=${!ready} onClick=${() => save(true)}>${t("sources.saveAndScan")}</${Button}>`}>
    <${Field} label=${t("sources.type")}>
      <div class="type-picker" role="radiogroup">
        ${TYPES.map(([id, icon]) => html`<button type="button" key=${id} role="radio" aria-checked=${type === id}
          class=${type === id ? "type-option active" : "type-option"} onClick=${() => setType(id)}>
          <${Icon} name=${icon} size=${22} />
          <span>${t("type." + id)}</span>
        </button>`)}
      </div>
    </${Field}>
    <${Callout} kind="info" icon="docs">
      ${t(`type.${type}.help`)} <a href=${link("docs", ["sources"])}>${t("sources.howTo")}</a>
    </${Callout}>
    <${Field} label=${t("sources.name")} htmlFor="source-name">
      <input id="source-name" type="text" value=${name} placeholder=${t("sources.namePlaceholder")}
        onInput=${(e) => setName(e.target.value)} />
    </${Field}>
    <${Field} label=${t("sources.location")} htmlFor="source-location">
      <div class="input-row">
        <input id="source-location" type="text" class="mono" value=${location} placeholder=${t(`type.${type}.placeholder`)}
          onInput=${(e) => setLocation(e.target.value)} />
        <${Button} icon="check" busy=${busy === "check"} disabled=${!location.trim()} onClick=${runCheck}>${t("common.test")}</${Button}>
      </div>
    </${Field}>
    ${login?.tenant ? html`<${Field} label=${t(login.tenant)} htmlFor="source-tenant" help=${t(login.tenant + "Help")}>
        <input id="source-tenant" type="text" class="mono" value=${tenant} placeholder=${t(login.tenant + "Placeholder")}
          autocomplete="off" onInput=${(e) => setTenant(e.target.value)} />
      </${Field}>` : null}
    ${login ? html`
      <${Field} label=${t(login.user)} htmlFor="source-username" help=${login.userHelp ? t(login.userHelp) : ""}>
        <input id="source-username" type="text" value=${username} placeholder=${t(login.userPlaceholder)}
          autocomplete="off" onInput=${(e) => setUsername(e.target.value)} />
      </${Field}>
      <${Field} label=${t(login.secret)} htmlFor="source-password"
        help=${source?.has_password ? t("sources.passwordKept") : t(login.secretHelp)}>
        <input id="source-password" type="password" value=${password} autocomplete="new-password"
          onInput=${(e) => setPassword(e.target.value)} />
      </${Field}>
      ${login.scope ? html`<${Field} label=${t(login.scope)} htmlFor="source-scope" help=${t(login.scope + "Help")}>
        <input id="source-scope" type="text" value=${scope} placeholder=${t(login.scope + "Placeholder")}
          onInput=${(e) => setScope(e.target.value)} />
      </${Field}>` : null}` : null}
    ${check ? check.ok
      ? html`<${Callout} kind="success" icon="check">${reachable(t, type, check.detail)}</${Callout}>`
      : html`<${Callout} kind="danger" icon="alert">${check.reason ? t("check." + check.reason) : ""} <span class="mono">${check.detail}</span></${Callout}>`
    : null}
  </${Drawer}>`;
}
