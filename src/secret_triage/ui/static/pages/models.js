// the AI model part of Settings: who gives an opinion on each finding, which one by default
import { html, useEffect, useState } from "../vendor/preact-htm.js";
import { api, post, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import { Button, ErrorNote, Field, Flash, Icon, Loading } from "../components/ui.js";

const PROVIDERS = ["local", "claude-code", "codex"];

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

  const head = html`<div class="subhead"><h2>${t("settings.models")}</h2></div>
    <p class="intro">${t("hint.models")}</p>`;
  if (error) return html`${head}<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!data || !choice) return html`${head}<${Loading} />`;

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
  const available = (provider) => (provider === "local" ? up.length > 0 : Boolean(data.clis[provider === "claude-code" ? "claude" : "codex"]));
  const availability = (provider) => (provider === "local"
    ? (available(provider) ? t("models.serverUp", { n: up.reduce((a, s) => a + s.models.length, 0) }) : t("models.serverDown"))
    : available(provider) ? t("models.cliFound") : t("models.cliMissing"));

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

  return html`${head}
    <div class="field">
      <span class="field-label">${t("models.provider")}</span>
      <div role="radiogroup">
        ${PROVIDERS.map((provider) => html`<label key=${provider} class="radio-row">
          <input type="radio" name="provider" checked=${choice.provider === provider} onChange=${() => pick(provider)} />
          <span>
            <span class="radio-title">${t("models." + provider)}
              <span class=${available(provider) ? "label label-success" : "label"}>${availability(provider)}</span>
              ${data.settings.provider === provider ? html`<span class="label label-accent">${t("models.default")}</span>` : null}
            </span>
            <span class="radio-text">${t("models." + provider + "Text")}</span>
          </span>
        </label>`)}
      </div>
    </div>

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

    <div class="form-actions">
      <${Button} kind="primary" busy=${saving} disabled=${isDefault} onClick=${save}>${t("models.saveDefault")}</${Button}>
      <${Button} busy=${testing} onClick=${test}>${testing ? t("models.testing") : t("models.test")}</${Button}>
    </div>
    ${result ? html`<div class="flash-gap">${result.verdict
      ? html`<${Flash} kind="success" small>${t("models.testOk", { verdict: t("verdict." + result.verdict), seconds: (result.latency || 0).toFixed(1) })}
          <span class="muted"> ${result.reason}</span></${Flash}>`
      : html`<${Flash} kind="danger" small>${t("models.testFail", { error: result.error || "" })}</${Flash}>`}</div>`
    : null}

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
    <p class="field-help gap-top">${t("models.measuredText")} <a href=${link("docs", ["models"])}>${t("nav.docs")}</a></p>`;
}
