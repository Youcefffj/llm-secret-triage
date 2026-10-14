// who gives an opinion on each finding: local servers, the Claude and Codex subscriptions
import { html, useEffect, useState } from "../vendor/preact-htm.js";
import { api, post, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import { Button, Callout, Card, ErrorNote, Field, Hint, Icon, Loading } from "../components/ui.js";

const PROVIDERS = ["local", "claude-code", "codex"];

// the AI model part of Settings: who gives an opinion, which one by default
export function ModelSettings() {
  const { t, version, toast } = useApp();
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [choice, setChoice] = useState(null);
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState(null);
  const [saving, setSaving] = useState(false);

  const load = () => {
    setError(null);
    api("providers").then((loaded) => {
      setData(loaded);
      setChoice((previous) => previous || {
        provider: loaded.settings.provider,
        model: loaded.settings.model,
        base_url: loaded.settings.base_url,
      });
    }).catch(setError);
  };
  useEffect(load, [version]);
  useEffect(() => setResult(null), [choice?.provider, choice?.model, choice?.base_url]);

  if (error) return html`<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!data || !choice) return html`<${Loading} />`;

  const up = data.servers.filter((s) => !s.error);
  const served = choice.provider === "local"
    ? (data.servers.find((s) => s.base_url === choice.base_url.replace(/\/$/, ""))?.models || [])
    : [];
  // back to the saved model for the saved provider, else that provider's usual one
  const pick = (provider) => setChoice({
    provider,
    model: provider === data.settings.provider ? data.settings.model : data.defaults[provider] || "",
    base_url: choice.base_url,
  });

  const test = async () => {
    setTesting(true);
    try {
      setResult(await post("providers/test", choice));
    } catch (failure) {
      setResult({ error: failure.message, verdict: null });
    } finally {
      setTesting(false);
    }
  };
  const save = async () => {
    setSaving(true);
    try {
      await post("settings", choice);
      toast(t("models.saved"), "success");
      load();
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    } finally {
      setSaving(false);
    }
  };
  const isDefault = choice.provider === data.settings.provider && choice.model === data.settings.model
    && (choice.provider !== "local" || choice.base_url === data.settings.base_url);

  return html`
    <h2 class="section-title">${t("settings.models")}</h2>
    <${Hint}>${t("hint.models")}</${Hint}>

    <div class="provider-grid">
      ${PROVIDERS.map((provider) => {
        const available = provider === "local" ? up.length > 0 : Boolean(data.clis[provider === "claude-code" ? "claude" : "codex"]);
        return html`<button type="button" key=${provider} class=${choice.provider === provider ? "card provider-card active" : "card provider-card"}
          onClick=${() => pick(provider)} aria-pressed=${choice.provider === provider}>
          <div class="provider-top">
            <span class="source-icon"><${Icon} name=${provider === "local" ? "models" : "cloud"} size=${20} /></span>
            <strong>${t("models." + provider)}</strong>
            <span class=${available ? "badge status-fixed" : "badge badge-muted"}><span class="dot"></span>
              ${provider === "local" ? (available ? t("models.serverUp", { n: up.reduce((a, s) => a + s.models.length, 0) }) : t("models.serverDown"))
                : available ? t("models.cliFound") : t("models.cliMissing")}</span>
          </div>
          <p class="muted">${t("models." + provider + "Text")}</p>
          <p class="provider-sees"><${Icon} name=${provider === "local" ? "lock" : "eye"} size=${14} />
            ${t("models.sees")} : ${provider === "local" ? t("models.seesRaw") : t("models.seesMasked")}</p>
          ${data.settings.provider === provider ? html`<span class="badge badge-accent">${t("models.default")}</span>` : null}
        </button>`;
      })}
    </div>

    <div class="grid grid-2">
      <${Card} title=${t("models.default")}>
        <p class="muted card-intro">${t("models.defaultHelp")}</p>
        ${choice.provider === "local" ? html`
          <${Field} label=${t("models.baseUrl")} htmlFor="base-url">
            <select id="base-url" value=${choice.base_url} onChange=${(e) => setChoice({ ...choice, base_url: e.target.value })}>
              ${data.servers.map((s) => html`<option value=${s.base_url}>${s.name} · ${s.base_url}${s.error ? ` (${t("models.serverDown")})` : ""}</option>`)}
            </select>
          </${Field}>
          <${Field} label=${t("models.model")} htmlFor="model">
            ${served.length ? html`<select id="model" value=${choice.model} onChange=${(e) => setChoice({ ...choice, model: e.target.value })}>
              ${!served.includes(choice.model) && choice.model ? html`<option value=${choice.model}>${choice.model}</option>` : null}
              ${served.map((m) => html`<option value=${m}>${m}</option>`)}
            </select>` : html`<input id="model" type="text" class="mono" value=${choice.model}
              onInput=${(e) => setChoice({ ...choice, model: e.target.value })} />`}
          </${Field}>`
        : html`<${Field} label=${t("models.model")} htmlFor="model"
            help=${choice.provider === "codex" && !choice.model ? t("models.accountDefault") : ""}>
            <input id="model" type="text" class="mono" value=${choice.model}
              placeholder=${t("models.accountDefault")} onInput=${(e) => setChoice({ ...choice, model: e.target.value })} />
          </${Field}>`}
        <div class="row-end">
          <${Button} icon="play" busy=${testing} onClick=${test}>${testing ? t("models.testing") : t("models.test")}</${Button}>
          <${Button} kind="primary" icon="check" busy=${saving} disabled=${isDefault} onClick=${save}>${t("models.saveDefault")}</${Button}>
        </div>
        ${result ? result.verdict
          ? html`<${Callout} kind="success" icon="check">${t("models.testOk", { verdict: t("verdict." + result.verdict), seconds: (result.latency || 0).toFixed(1) })}
              <br /><span class="muted">${result.reason}</span></${Callout}>`
          : html`<${Callout} kind="danger">${t("models.testFail", { error: result.error || "" })}</${Callout}>`
        : null}
      </${Card}>

      <${Card} title=${t("models.servers")}>
        <ul class="list">
          ${data.servers.map((s) => html`<li key=${s.base_url} class="list-row static">
            <span class=${s.error ? "status-light off" : "status-light on"}></span>
            <span class="list-main">
              <span class="list-title">${s.name}</span>
              <span class="list-sub mono">${s.base_url}</span>
              ${s.models.length ? html`<span class="list-sub">${s.models.join(", ")}</span>` : null}
            </span>
            <span class="list-side">${s.error ? t("models.serverDown") : t("models.serverUp", { n: s.models.length })}</span>
          </li>`)}
          ${["claude", "codex"].map((cli) => html`<li key=${cli} class="list-row static">
            <span class=${data.clis[cli] ? "status-light on" : "status-light off"}></span>
            <span class="list-main"><span class="list-title">${cli} CLI</span>
              <span class="list-sub mono">${data.clis[cli] || "—"}</span></span>
            <span class="list-side">${data.clis[cli] ? t("models.cliFound") : t("models.cliMissing")}</span>
          </li>`)}
        </ul>
        <${Callout} kind="info" icon="docs">${t("models.measuredText")} <a href=${link("docs", ["models"])}>${t("nav.docs")}</a></${Callout}>
      </${Card}>
    </div>`;
}
