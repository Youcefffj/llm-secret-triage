// the AI model: who sorts the findings, with which key, and what it may see of each one.
// In Settings, and as the second step of the setup on first launch
import { html, useEffect, useState } from "../vendor/preact-htm.js";
import { api, post, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import { Button, ErrorNote, Field, Flash, Icon, Loading } from "../components/ui.js";

const PROVIDERS = ["local", "openai-compatible", "anthropic", "claude-code", "codex", "none"];
const EXPOSURES = ["clear", "value", "all"];
const WITH_KEY = ["openai-compatible", "anthropic"];
const OTHER = "";  // the service select's "another address"

export function ModelSettings({ onDone }) {
  const { t, version, toast, bump } = useApp();
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [choice, setChoice] = useState(null);
  const [key, setKey] = useState("");
  const [listed, setListed] = useState(null);
  const [busy, setBusy] = useState("");
  const [result, setResult] = useState(null);

  const load = () => {
    setError(null);
    api("providers").then((loaded) => {
      setData(loaded);
      setChoice((previous) => previous || { ...loaded.settings });
    }).catch(setError);
  };
  useEffect(load, [version]);
  useEffect(() => setResult(null), [choice?.provider, choice?.model, choice?.base_url, choice?.exposure, key]);
  useEffect(() => setListed(null), [choice?.provider, choice?.base_url]);

  // in Settings, a heading of its own; in the setup, the step's heading says it
  const head = onDone ? null : html`<div class="subhead"><h2>${t("settings.models")}</h2></div>
    <p class="intro">${t("hint.models")}</p>`;
  if (error) return html`${head}<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!data || !choice) return html`${head}<${Loading} />`;

  const saved = data.settings;
  const provider = choice.provider;
  const hosted = Boolean(data.hosted[provider]);
  const defaultExposure = hosted ? "all" : "clear";
  const exposure = choice.exposure || defaultExposure;
  const up = data.servers.filter((s) => !s.error);
  const served = provider === "local"
    ? (data.servers.find((s) => s.base_url === choice.base_url.replace(/\/$/, ""))?.models || [])
    : listed || [];
  const sameAsSaved = provider === saved.provider && choice.base_url === saved.base_url;
  const keyKept = sameAsSaved && data.has_key;
  const preset = Object.entries(data.presets).find(([, url]) => url === choice.base_url)?.[0] ?? OTHER;
  const where = provider === "openai-compatible" ? (preset || choice.base_url) : t("models." + provider);

  // another provider: back to what was saved for it, else its usual model and address
  const pick = (next) => {
    setKey("");  // a key goes with its API, never with the next one picked
    setChoice(next === saved.provider ? { ...saved } : {
      provider: next,
      model: data.defaults[next] || "",
      base_url: next === "openai-compatible" ? Object.values(data.presets)[0] : data.base_urls[next] || "",
      exposure: "",
    });
  };
  const available = (name) => ({
    local: up.length > 0,
    "claude-code": Boolean(data.clis.claude),
    codex: Boolean(data.clis.codex),
  })[name];
  const status = (name) => {
    if (name === "local") return up.length ? t("models.serverUp", { n: up.reduce((a, s) => a + s.models.length, 0) }) : t("models.serverDown");
    if (name === "claude-code" || name === "codex") return available(name) ? t("models.cliFound") : t("models.cliMissing");
    return null;
  };

  const form = WITH_KEY.includes(provider) ? { ...choice, api_key: key } : { ...choice };
  const run = async (what, action) => {
    setBusy(what);
    try { await action(); } finally { setBusy(""); }
  };
  const listModels = () => run("list", async () => {
    try {
      const found = await post("providers/models", form);
      setListed(found.models);
      if (!choice.model && found.models.length) setChoice({ ...choice, model: found.models[0] });
    } catch (failure) {
      toast(t("models.listFail", { error: failure.message }), "danger");
    }
  });
  const test = () => run("test", async () => {
    try {
      setResult(await post("providers/test", form));
    } catch (failure) {
      setResult({ error: failure.message, verdict: null });
    }
  });
  const save = () => run("save", async () => {
    try {
      await post("settings", provider === "none" ? { provider, model: "", base_url: "", exposure: "" } : form);
      setKey("");
      toast(t("models.saved"), "success");
      bump();
      if (onDone) onDone();
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    }
  });
  const unchanged = provider === saved.provider && choice.model === saved.model
    && choice.base_url === saved.base_url && choice.exposure === saved.exposure && !key;
  const ready = provider === "none" || (Boolean(choice.model) || provider === "codex")
    && (provider !== "openai-compatible" || Boolean(choice.base_url))
    && (provider !== "anthropic" || Boolean(key) || keyKept);

  return html`${head}
    <div class="field">
      <span class="field-label">${t("models.who")}</span>
      <div role="radiogroup">
        ${PROVIDERS.map((name) => html`<label key=${name} class="radio-row">
          <input type="radio" name="provider" checked=${provider === name} onChange=${() => pick(name)} />
          <span>
            <span class="radio-title">${t("models." + name)}
              ${status(name) ? html`<span class=${available(name) ? "label label-success" : "label"}>${status(name)}</span>` : null}
              ${saved.provider === name && data.configured ? html`<span class="label label-accent">${t("models.current")}</span>` : null}
            </span>
            <span class="radio-text">${t("models." + name + "Text")}</span>
          </span>
        </label>`)}
      </div>
    </div>

    ${provider === "local" ? html`
      <${Field} label=${t("models.baseUrl")} htmlFor="base-url">
        <select id="base-url" value=${choice.base_url} onChange=${(e) => setChoice({ ...choice, base_url: e.target.value })}>
          ${data.servers.map((s) => html`<option value=${s.base_url}>${s.name} · ${s.base_url}${s.error ? ` (${t("models.serverDown")})` : ""}</option>`)}
        </select>
      </${Field}>` : null}

    ${provider === "openai-compatible" ? html`
      <${Field} label=${t("models.service")} htmlFor="service">
        <select id="service" value=${preset}
          onChange=${(e) => setChoice({ ...choice, base_url: e.target.value === OTHER ? "" : data.presets[e.target.value], model: "" })}>
          ${Object.keys(data.presets).map((name) => html`<option value=${name}>${name}</option>`)}
          <option value=${OTHER}>${t("models.otherService")}</option>
        </select>
      </${Field}>
      <${Field} label=${t("models.apiUrl")} htmlFor="api-url" help=${t("models.apiUrlHelp")}>
        <input id="api-url" type="text" class="mono" value=${choice.base_url} placeholder="https://llm.company.com/v1"
          onInput=${(e) => setChoice({ ...choice, base_url: e.target.value.trim() })} />
      </${Field}>` : null}

    ${WITH_KEY.includes(provider) ? html`
      <${Field} label=${t("models.apiKey")} htmlFor="api-key" help=${keyKept ? t("models.apiKeyKept") : t("models.apiKeyHelp")}>
        <input id="api-key" type="password" autocomplete="off" value=${key}
          placeholder=${keyKept ? "••••••••" : ""} onInput=${(e) => setKey(e.target.value.trim())} />
      </${Field}>` : null}

    ${provider !== "none" ? html`
      <${Field} label=${t("models.model")} htmlFor="model"
        help=${provider === "codex" && !choice.model ? t("models.accountDefault") : ""}>
        <div class="input-row">
          ${served.length ? html`<select id="model" value=${choice.model} onChange=${(e) => setChoice({ ...choice, model: e.target.value })}>
              ${!served.includes(choice.model) ? html`<option value=${choice.model}>${choice.model || "—"}</option>` : null}
              ${served.map((m) => html`<option value=${m}>${m}</option>`)}
            </select>`
          : html`<input id="model" type="text" class="mono" value=${choice.model}
              placeholder=${provider === "codex" ? t("models.accountDefault") : ""}
              onInput=${(e) => setChoice({ ...choice, model: e.target.value.trim() })} />`}
          ${WITH_KEY.includes(provider) ? html`<${Button} busy=${busy === "list"} onClick=${listModels}
            disabled=${provider === "openai-compatible" && !choice.base_url}>${t("models.listModels")}</${Button}>` : null}
        </div>
      </${Field}>

      <div class="field">
        <span class="field-label">${t("models.exposure")}</span>
        <div role="radiogroup">
          ${EXPOSURES.map((level) => html`<label key=${level} class="radio-row">
            <input type="radio" name="exposure" checked=${exposure === level}
              onChange=${() => setChoice({ ...choice, exposure: level })} />
            <span>
              <span class="radio-title">${t("models.exposure." + level)}
                ${level === defaultExposure ? html`<span class="label">${t("models.exposureDefault")}</span>` : null}</span>
              <span class="radio-text">${t("models.exposure." + level + "Text")}</span>
            </span>
          </label>`)}
        </div>
        ${hosted && exposure !== "all" ? html`<div class="flash-gap"><${Flash} kind="warn" small>
          ${t(exposure === "clear" ? "models.leaves" : "models.leavesContext", { where })}</${Flash}></div>` : null}
      </div>` : html`<p class="intro">${t("models.noneHelp")}</p>`}

    <div class="form-actions">
      <${Button} kind="primary" busy=${busy === "save"} disabled=${!ready || (unchanged && !onDone && data.configured)}
        onClick=${save}>${onDone ? t("models.saveContinue") : t("models.save")}</${Button}>
      ${provider !== "none" ? html`<${Button} busy=${busy === "test"} disabled=${!ready} onClick=${test}>
        ${busy === "test" ? t("models.testing") : t("models.test")}</${Button}>` : null}
    </div>
    ${result ? html`<div class="flash-gap">${result.verdict
      ? html`<${Flash} kind="success" small>${t("models.testOk", { verdict: t("verdict." + result.verdict), seconds: (result.latency || 0).toFixed(1) })}
          <span class="muted"> ${result.reason}</span></${Flash}>`
      : html`<${Flash} kind="danger" small>${t("models.testFail", { error: result.error || "" })}</${Flash}>`}</div>`
    : null}

    ${onDone ? null : html`
      <div class="subhead subhead-gap"><h3>${t("models.servers")}</h3></div>
      <ul class="box checks">
        ${data.servers.map((s) => html`<li key=${s.base_url} class="box-row static">
          <span class=${s.error ? "muted" : "c-ok"}><${Icon} name=${s.error ? "x" : "check"} /></span>
          <div class="row-main">
            <strong>${s.name}</strong> <span class="mono muted">${s.base_url}</span>
            ${s.models.length ? html`<p class="check-detail">${s.models.join(", ")}</p>` : null}
          </div>
          <div class="row-side">${s.error ? t("models.serverDown") : t("models.serverUp", { n: s.models.length })}</div>
        </li>`)}
        ${["claude", "codex"].map((cli) => html`<li key=${cli} class="box-row static">
          <span class=${data.clis[cli] ? "c-ok" : "muted"}><${Icon} name=${data.clis[cli] ? "check" : "x"} /></span>
          <div class="row-main"><strong>${cli}</strong> <span class="mono muted">${data.clis[cli] || ""}</span></div>
          <div class="row-side">${data.clis[cli] ? t("models.cliFound") : t("models.cliMissing")}</div>
        </li>`)}
      </ul>
      <p class="field-help gap-top">${t("models.measuredText")} <a href=${link("docs", ["models"])}>${t("nav.docs")}</a></p>`}`;
}
