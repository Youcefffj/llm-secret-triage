// this machine and this application: the checks, the data folder, language and theme
import { html, useEffect, useState } from "../vendor/preact-htm.js";
import { api, useApp } from "../lib/core.js";
import { Button, Card, ErrorNote, Field, Icon, Loading, PageHeader, Rich } from "../components/ui.js";
import { ModelSettings } from "./models.js";

export function Settings() {
  const { t, version, lang, setLang, theme, setTheme, toast } = useApp();
  const [machine, setMachine] = useState(null);
  const [error, setError] = useState(null);
  const [checking, setChecking] = useState(false);
  const load = () => {
    setChecking(true);
    setError(null);
    api("machine").then(setMachine).catch(setError).finally(() => setChecking(false));
  };
  useEffect(load, [version]);

  const copy = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      toast(t("common.copied"), "success");
    } catch { /* the clipboard may be off: nothing to do */ }
  };

  return html`
    <${PageHeader} title=${t("settings.title")} subtitle=${t("settings.subtitle")} />
    <${ModelSettings} />
    <h2 class="section-title">${t("settings.subtitle")}</h2>
    <div class="grid grid-2">
      <${Card} title=${t("settings.machine")}
        actions=${html`<${Button} kind="ghost" icon="refresh" busy=${checking} onClick=${load}>${t("settings.recheck")}</${Button}>`}>
        ${error ? html`<${ErrorNote} error=${error} onRetry=${load} />`
        : !machine ? html`<${Loading} />`
        : html`<ul class="checks">
            ${machine.checks.map((check) => html`<li key=${check.name} class=${check.ok ? "ok" : check.required ? "bad" : "optional"}>
              <span class="check-icon"><${Icon} name=${check.ok ? "check" : check.required ? "x" : "alert"} size=${16} /></span>
              <div>
                <strong>${t("check.name." + check.name)}</strong>
                ${!check.required ? html` <span class="muted">· ${t("check.optional")}</span>` : null}
                <p class="mono check-detail">${check.detail}</p>
                ${check.ok ? null : html`<p class="check-fix"><${Rich} text=${t("check.fix." + check.name)} /></p>`}
              </div>
            </li>`)}
          </ul>
          <p class=${machine.checks.every((c) => c.ok || !c.required) ? "status-line ok" : "status-line bad"}>
            ${machine.checks.every((c) => c.ok || !c.required) ? t("settings.ready") : t("settings.notReady")}</p>`}
      </${Card}>

      <div class="stack">
        <${Card} title=${t("settings.appearance")}>
          <${Field} label=${t("settings.language")} htmlFor="language">
            <select id="language" value=${lang} onChange=${(e) => setLang(e.target.value)}>
              <option value="en">English</option>
              <option value="fr">Français</option>
            </select>
          </${Field}>
          <${Field} label=${t("settings.theme")} htmlFor="theme">
            <select id="theme" value=${theme} onChange=${(e) => setTheme(e.target.value)}>
              ${["auto", "light", "dark"].map((value) => html`<option value=${value}>${t("theme." + value)}</option>`)}
            </select>
          </${Field}>
        </${Card}>
        <${Card} title=${t("settings.data")}>
          <p class="muted card-intro">${t("settings.dataHelp")}</p>
          ${machine ? html`<div class="input-row">
            <code class="code-box">${machine.data_dir}</code>
            <${Button} kind="ghost" icon="copy" onClick=${() => copy(machine.data_dir)}>${t("common.copy")}</${Button}>
          </div>` : null}
        </${Card}>
        <${Card} title=${t("settings.about")}>
          <p>secret-triage · ${machine ? t("settings.version", { version: machine.version }) : ""}</p>
          <p class="muted">MIT · github.com/Youcefffj/llm-secret-triage</p>
        </${Card}>
      </div>
    </div>`;
}
