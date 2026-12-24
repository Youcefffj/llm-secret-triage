// house formats: shapes of value the company knows, set aside (staff ids, its hashes) or confirmed
// (its own tokens) without asking a model. In Settings
import { html, useEffect, useState } from "../vendor/preact-htm.js";
import { api, post, useApp } from "../lib/core.js";
import { Blankslate, Button, ErrorNote, Field, Loading, Rich } from "../components/ui.js";

const EMPTY = { name: "", pattern: "", action: "ignore" };

export function HouseFormats() {
  const { t, version, toast, bump } = useApp();
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [draft, setDraft] = useState(EMPTY);
  const [busy, setBusy] = useState(false);
  const load = () => { setError(null); api("formats").then(setData).catch(setError); };
  useEffect(load, [version]);

  const head = html`<div class="subhead"><h2>${t("settings.formats")}</h2></div>
    <p class="intro"><${Rich} text=${t("formats.intro")} /></p>`;
  if (error) return html`${head}<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!data) return html`${head}<${Loading} />`;

  const save = async (formats, done) => {
    setBusy(true);
    try {
      setData(await post("formats", { formats }));
      toast(t("formats.saved"), "success");
      bump();  // the findings they settle change too
      if (done) done();
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    } finally {
      setBusy(false);
    }
  };
  const add = () => save([...data.formats, draft], () => setDraft(EMPTY));
  const remove = (name) => save(data.formats.filter((f) => f.name !== name));

  return html`${head}
    <div class="box">
      <div class="box-header"><h3 class="box-title">${t("formats.count", { n: data.formats.length })}</h3></div>
      ${!data.formats.length ? html`<${Blankslate} icon="code" title=${t("formats.empty")} />`
      : data.formats.map((f) => html`<div key=${f.name} class="box-row">
        <div class="row-main">
          <strong>${f.name}</strong>${" "}
          <span class=${f.action === "confirm" ? "label label-severe" : "label"}>${t("formats." + f.action)}</span>
          <div class="row-meta"><span class="mono">${f.pattern}</span>
            <span class="sep"></span>${t("formats.settles", { n: data.settled[f.name] || 0 })}</div>
        </div>
        <div class="row-side">
          <${Button} small kind="invisible" disabled=${busy} onClick=${() => remove(f.name)}>${t("formats.remove")}</${Button}>
        </div>
      </div>`)}
    </div>

    <div class="subhead subhead-gap"><h3>${t("formats.add")}</h3></div>
    <${Field} label=${t("formats.name")} htmlFor="format-name">
      <input id="format-name" type="text" value=${draft.name} placeholder=${t("formats.namePlaceholder")}
        onInput=${(e) => { const value = e.target.value; setDraft((d) => ({ ...d, name: value })); }} />
    </${Field}>
    <${Field} label=${t("formats.pattern")} htmlFor="format-pattern" help=${t("formats.patternHelp")}>
      <input id="format-pattern" type="text" class="mono" value=${draft.pattern} placeholder="EMP-[A-Z]\\d{5}"
        onInput=${(e) => { const value = e.target.value; setDraft((d) => ({ ...d, pattern: value })); }} />
    </${Field}>
    <${Field} label=${t("formats.action")} htmlFor="format-action">
      <select id="format-action" value=${draft.action} onChange=${(e) => { const value = e.target.value; setDraft((d) => ({ ...d, action: value })); }}>
        <option value="ignore">${t("formats.ignoreLong")}</option>
        <option value="confirm">${t("formats.confirmLong")}</option>
      </select>
    </${Field}>
    <div class="form-actions">
      <${Button} kind="primary" busy=${busy} disabled=${!draft.name.trim() || !draft.pattern} onClick=${add}>${t("formats.addButton")}</${Button}>
    </div>`;
}
