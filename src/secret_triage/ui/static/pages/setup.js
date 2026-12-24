// the first launch: this machine checked, then who sorts the findings and what it may see
import { html } from "../vendor/preact-htm.js";
import { api, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import { MachineChecks, useMachine } from "./settings.js";
import { ModelSettings } from "./models.js";

export function Setup() {
  const { t, navigate } = useApp();
  const machine = useMachine();
  // set up: on to the first source, unless there is one already
  const done = () => api("sources")
    .then((sources) => navigate(sources.length ? link("dashboard") : link("sources", ["new"])))
    .catch(() => navigate(link("dashboard")));

  return html`<div class="setup">
    <div class="page-head">
      <div>
        <h1>${t("setup.title")}</h1>
        <p class="page-meta">${t("setup.intro")}</p>
      </div>
      <div class="page-actions"><a class="btn btn-invisible" href=${link("dashboard")}>${t("setup.later")}</a></div>
    </div>
    <div class="subhead"><h2>${t("setup.machine")}</h2></div>
    <${MachineChecks} ...${machine} />
    <div class="subhead subhead-gap"><h2>${t("setup.model")}</h2></div>
    <p class="intro">${t("hint.models")}</p>
    <${ModelSettings} onDone=${done} />
  </div>`;
}
