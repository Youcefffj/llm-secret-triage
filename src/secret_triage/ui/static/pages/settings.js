// settings: the model, house formats, this machine, the language and theme, the data folder. A menu on the left
import { html, useEffect, useState } from "../vendor/preact-htm.js";
import { api, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import { Button, ErrorNote, Field, Flash, Icon, Loading, Rich } from "../components/ui.js";
import { HouseFormats } from "./formats.js";
import { ModelSettings } from "./models.js";

const SECTIONS = [
  ["model", "settings.models", "models", ModelSettings],
  ["formats", "settings.formats", "code", HouseFormats],
  ["machine", "settings.machine", "machine", Machine],
  ["appearance", "settings.appearance", "sun", Appearance],
  ["data", "settings.data", "lock", DataFolder],
];

export function Settings({ route }) {
  const { t } = useApp();
  const section = SECTIONS.find(([id]) => id === route.rest[0]) || SECTIONS[0];
  const Section = section[3];
  return html`<div class="split">
    <nav class="side-nav" aria-label=${t("nav.settings")}>
      ${SECTIONS.map(([id, label, icon]) => html`<a key=${id} href=${link("settings", [id])}
        class=${id === section[0] ? "active" : ""} aria-current=${id === section[0] ? "page" : undefined}>
        <${Icon} name=${icon} />${t(label)}</a>`)}
    </nav>
    <div><${Section} /></div>
  </div>`;
}

export function useMachine() {
  const { version } = useApp();
  const [machine, setMachine] = useState(null);
  const [error, setError] = useState(null);
  const [checking, setChecking] = useState(false);
  const load = () => {
    setChecking(true);
    setError(null);
    api("machine").then(setMachine).catch(setError).finally(() => setChecking(false));
  };
  useEffect(load, [version]);
  return { machine, error, checking, load };
}

function Machine() {
  const { t } = useApp();
  const machine = useMachine();
  return html`
    <div class="subhead"><h2>${t("settings.machine")}</h2>
      <div class="page-actions"><${Button} small busy=${machine.checking} onClick=${machine.load}>${t("settings.recheck")}</${Button}></div>
    </div>
    <${MachineChecks} ...${machine} />`;
}

// what this machine has and lacks: in Settings, and as the setup's first step
export function MachineChecks({ machine, error, load }) {
  const { t } = useApp();
  if (error) return html`<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!machine) return html`<${Loading} />`;
  const ready = machine.checks.every((c) => c.ok || !c.required);
  return html`
    <${Flash} kind=${ready ? "success" : "danger"}>${ready ? t("settings.ready") : t("settings.notReady")}</${Flash}>
    <ul class="box checks">
      ${machine.checks.map((check) => html`<li key=${check.name} class="box-row static">
        <span class=${check.ok ? "c-ok" : check.required ? "c-bad" : "c-warn"}>
          <${Icon} name=${check.ok ? "check" : check.required ? "x" : "alert"} /></span>
        <div class="row-main">
          <strong>${t("check.name." + check.name)}</strong>
          ${!check.required ? html` <span class="label">${t("check.optional")}</span>` : null}
          <p class="check-detail mono">${check.detail}</p>
          ${check.ok ? null : html`<p class="check-fix"><${Rich} text=${t("check.fix." + check.name)} /></p>`}
        </div>
      </li>`)}
    </ul>`;
}

function Appearance() {
  const { t, lang, setLang, theme, setTheme } = useApp();
  return html`
    <div class="subhead"><h2>${t("settings.appearance")}</h2></div>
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
    </${Field}>`;
}

function DataFolder() {
  const { t, toast } = useApp();
  const { machine, error, load } = useMachine();
  const copy = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      toast(t("common.copied"), "success");
    } catch { /* the clipboard may be off: nothing to do */ }
  };
  return html`
    <div class="subhead"><h2>${t("settings.data")}</h2></div>
    <p class="intro">${t("settings.dataHelp")}</p>
    ${error ? html`<${ErrorNote} error=${error} onRetry=${load} />`
    : !machine ? html`<${Loading} />`
    : html`<div class="field"><div class="input-row">
        <code class="code-box">${machine.data_dir}</code>
        <${Button} icon="copy" onClick=${() => copy(machine.data_dir)}>${t("common.copy")}</${Button}>
      </div></div>
      <div class="subhead subhead-gap"><h3>${t("settings.about")}</h3></div>
      <p><strong>secret-triage</strong> · ${t("settings.version", { version: machine.version })}</p>
      <p class="muted">MIT · <a href="https://github.com/Youcefffj/llm-secret-triage" target="_blank" rel="noreferrer">github.com/Youcefffj/llm-secret-triage</a></p>`}`;
}
