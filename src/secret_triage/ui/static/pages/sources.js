// the places a team scans: saved once, tested, scanned on demand
import { html, useEffect, useState } from "../vendor/preact-htm.js";
import { api, post, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import { Blankslate, Button, ErrorNote, Field, Flash, Icon, Loading, PageHead } from "../components/ui.js";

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
export const TYPE_ICON = Object.fromEntries(TYPES);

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

export function Sources({ route }) {
  const which = route.params.add ? "new" : route.rest[0];
  return which ? html`<${SourceForm} id=${which} key=${which} />` : html`<${SourceList} />`;
}

function SourceList() {
  const { t, version, toast, watchJob } = useApp();
  const [sources, setSources] = useState(null);
  const [error, setError] = useState(null);
  const load = () => { setError(null); api("sources").then(setSources).catch(setError); };
  useEffect(load, [version]);

  const scan = (source) => post(`sources/${source.id}/scan`).then(watchJob)
    .catch((failure) => toast(t("common.error", { message: failure.message }), "danger"));
  const test = async (source) => {
    const result = await post(`sources/${source.id}/check`).catch((failure) => ({ ok: false, reason: "", detail: failure.message }));
    toast(result.ok ? `${source.name} : ${reachable(t, source.type, result.detail)}` : `${t("check." + result.reason)} ${result.detail || ""}`,
      result.ok ? "success" : "danger");
  };

  if (error) return html`<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!sources) return html`<${Loading} />`;

  return html`
    <${PageHead} title=${t("sources.title")} meta=${t("hint.sources")}>
      <a class="btn btn-primary" href=${link("sources", ["new"])}>${t("sources.add")}</a>
    </${PageHead}>

    <div class="box">
      <div class="box-header"><h2 class="box-title">${t("sources.count", { n: sources.length })}</h2></div>
      ${!sources.length ? html`<${Blankslate} icon="sources" title=${t("sources.empty")}
          actions=${html`<a class="btn btn-primary" href=${link("sources", ["new"])}>${t("sources.add")}</a>`} />`
      : sources.map((source) => html`<div key=${source.id} class="box-row">
        <${Icon} name=${TYPE_ICON[source.type] || "folder"} />
        <div class="row-main">
          <a class="row-title" href=${link("sources", [source.id])}>${source.name}</a>
          <span class="label">${t("type." + source.type)}</span>
          <div class="row-meta">
            <span class="mono">${source.location}</span>
            <span class="sep"></span>
            ${source.last_scan ? html`
              <a href=${link("scans", [source.last_scan.name])}>${t("sources.lastScan")} ${t.date(source.last_scan.started_at)}</a>
              <span class="sep"></span>
              <a href=${link("findings", [], { source: source.name, status: "all" })}>${t("sources.findings", { n: t.number(source.last_scan.findings) })}</a>`
            : html`${t("sources.lastScan")} : ${t("common.never")}`}
          </div>
        </div>
        <div class="row-side">
          <${Button} small onClick=${() => test(source)}>${t("common.test")}</${Button}>
          <${Button} small onClick=${() => scan(source)}>${t("sources.scanNow")}</${Button}>
        </div>
      </div>`)}
    </div>

    <${QuickScan} />`;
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
  return html`<div class="box">
    <div class="box-header"><h2 class="box-title">${t("sources.quick")}</h2>
      <span class="muted">${t("sources.quickText")}</span></div>
    <form class="box-body form-actions" onSubmit=${run}>
      <select aria-label=${t("sources.type")} value=${type} onChange=${(e) => setType(e.target.value)}>
        ${QUICK_TYPES.map(([id]) => html`<option value=${id}>${t("type." + id)}</option>`)}
      </select>
      <input type="text" class="mono" required aria-label=${t("sources.location")} placeholder=${t(`type.${type}.placeholder`)}
        value=${location} onInput=${(e) => setLocation(e.target.value)} size="40" />
      ${type === "smb" ? html`
        <input type="text" aria-label=${t("sources.username")} placeholder=${t("sources.username")}
          value=${username} onInput=${(e) => setUsername(e.target.value)} autocomplete="off" />
        <input type="password" aria-label=${t("sources.password")} placeholder=${t("sources.password")}
          value=${password} onInput=${(e) => setPassword(e.target.value)} autocomplete="new-password" />` : null}
      <${Button} type="submit" busy=${busy}>${t("sources.scan")}</${Button}>
    </form>
  </div>`;
}

// a source on its own page: new, or one to change or delete
function SourceForm({ id }) {
  const { t, toast, navigate, watchJob, bump } = useApp();
  const creating = id === "new";
  const [source, setSource] = useState(creating ? {} : null);
  const [error, setError] = useState(null);
  const [type, setType] = useState("folder");
  const [name, setName] = useState("");
  const [location, setLocation] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [scope, setScope] = useState("");
  const [tenant, setTenant] = useState("");
  const [check, setCheck] = useState(null);
  const [busy, setBusy] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);

  useEffect(() => {
    if (creating) return;
    api("sources").then((list) => {
      const found = list.find((s) => s.id === id);
      if (!found) { setError(new Error(t("sources.gone"))); return; }
      setSource(found);
      setType(found.type);
      setName(found.name);
      setLocation(found.location);
      setUsername(found.username || "");
      setScope(found.scope || "");
      setTenant(found.tenant || "");
    }).catch(setError);
  }, [id]);
  useEffect(() => setCheck(null), [type, location, username, password, scope, tenant]);

  const back = html`<a class="back" href=${link("sources")}><${Icon} name="back" /> ${t("nav.sources")}</a>`;
  if (error) return html`${back}<${ErrorNote} error=${error} />`;
  if (!source) return html`<${Loading} />`;

  const login = LOGIN[type];
  const ready = name.trim() && location.trim();
  const runCheck = async () => {
    setBusy("check");
    try {
      setCheck(await post("sources/check", {
        type, location, username: login ? username : "", password, tenant, id: source.id,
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
        username: login ? username : "",
        password: login ? password : "",
        scope: login?.scope ? scope : "",
        tenant: login?.tenant ? tenant : "",
      };
      const saved = creating ? await post("sources", body) : await post(`sources/${source.id}`, body);
      toast(t("sources.saved"), "success");
      if (andScan) await post(`sources/${saved.id}/scan`).then(watchJob);
      bump();
      navigate(link("sources"));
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
      toast(t("sources.deleted"), "success");
      navigate(link("sources"));
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    }
  };

  return html`${back}
    <div class="subhead"><h2>${creating ? t("sources.add") : source.name}</h2></div>
    <p class="intro">${t("hint.sources")}</p>

    <div class="field">
      <span class="field-label">${t("sources.type")}</span>
      <div role="radiogroup">
        ${TYPES.map(([kind, icon]) => html`<label key=${kind} class="radio-row">
          <input type="radio" name="type" value=${kind} checked=${type === kind} onChange=${() => setType(kind)} />
          <${Icon} name=${icon} />
          <span><span class="radio-title">${t("type." + kind)}</span>
            <span class="radio-text">${t(`type.${kind}.help`)}</span></span>
        </label>`)}
      </div>
      <p class="field-help"><a href=${link("docs", ["sources"])}>${t("sources.howTo")}</a></p>
    </div>
    <hr />

    <${Field} label=${t("sources.name")} htmlFor="source-name">
      <input id="source-name" type="text" value=${name} placeholder=${t("sources.namePlaceholder")}
        onInput=${(e) => setName(e.target.value)} />
    </${Field}>
    <${Field} label=${t("sources.location")} htmlFor="source-location">
      <div class="input-row">
        <input id="source-location" type="text" class="mono" value=${location} placeholder=${t(`type.${type}.placeholder`)}
          onInput=${(e) => setLocation(e.target.value)} />
        <${Button} busy=${busy === "check"} disabled=${!location.trim()} onClick=${runCheck}>${t("sources.testConnection")}</${Button}>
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
        help=${source.has_password ? t("sources.passwordKept") : t(login.secretHelp)}>
        <input id="source-password" type="password" value=${password} autocomplete="new-password"
          onInput=${(e) => setPassword(e.target.value)} />
      </${Field}>
      ${login.scope ? html`<${Field} label=${t(login.scope)} htmlFor="source-scope" help=${t(login.scope + "Help")}>
        <input id="source-scope" type="text" value=${scope} placeholder=${t(login.scope + "Placeholder")}
          onInput=${(e) => setScope(e.target.value)} />
      </${Field}>` : null}` : null}
    ${check ? html`<div class="flash-gap">${check.ok
      ? html`<${Flash} kind="success" small>${reachable(t, type, check.detail)}</${Flash}>`
      : html`<${Flash} kind="danger" small>${check.reason ? t("check." + check.reason) : ""} <span class="mono">${check.detail}</span></${Flash}>`}</div>`
    : null}
    <hr />

    <div class="form-actions">
      <${Button} kind="primary" busy=${busy === "scan"} disabled=${!ready} onClick=${() => save(true)}>${t("sources.saveAndScan")}</${Button}>
      <${Button} busy=${busy === "save"} disabled=${!ready} onClick=${() => save(false)}>${t("common.save")}</${Button}>
      <a class="btn btn-invisible" href=${link("sources")}>${t("common.cancel")}</a>
    </div>

    ${creating ? null : html`
      <div class="subhead subhead-gap"><h3>${t("sources.dangerZone")}</h3></div>
      <div class="box box-danger">
        <div class="box-row static">
          <div class="row-main"><strong>${t("sources.deleteTitle")}</strong>
            <div class="row-meta">${t("sources.deleteText")}</div></div>
          <${Button} kind="danger" onClick=${remove}>
            ${confirmDelete ? t("sources.deleteConfirm", { name: source.name }) : t("sources.deleteTitle")}</${Button}>
        </div>
      </div>`}`;
}
