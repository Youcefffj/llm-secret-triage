// the overview: what is left to do, where the findings stand, the state of each source
import { html, useEffect, useState } from "../vendor/preact-htm.js";
import { api, post, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import { Button, Card, ErrorNote, Icon, Loading, PageHeader, Stat } from "../components/ui.js";
import { StatusBar } from "../components/charts.js";

const STATUS_ORDER = ["confirmed", "new", "accepted", "fixed", "false_positive"];

export function Dashboard() {
  const { t, version, navigate, toast, watchJob } = useApp();
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const load = () => {
    setError(null);
    Promise.all([api("overview"), api("scans"), api("sources")])
      .then(([overview, scans, sources]) => setData({ overview, scans, sources }))
      .catch(setError);
  };
  useEffect(load, [version]);

  if (error) return html`<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!data) return html`<${Loading} />`;
  const { overview, scans, sources } = data;

  const header = html`<${PageHeader} title=${t("home.title")} subtitle=${t("home.subtitle")}>
    <${Button} kind="primary" icon="plus" onClick=${() => navigate(link("sources", [], { add: "1" }))}>${t("sources.add")}</${Button}>
  </${PageHeader}>`;
  if (!scans.length) return html`${header}<${Welcome} hasSources=${sources.length > 0} />`;

  const count = overview.by_status;
  const toHandle = count.new + count.confirmed;
  const unread = Object.values(overview.unread).reduce((a, b) => a + b, 0);
  const notAsked = overview.by_verdict.untriaged;
  const goFindings = (params) => navigate(link("findings", [], params));

  const scan = async (source) => {
    try {
      await post(`sources/${source.id}/scan`);
      watchJob();
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    }
  };
  const askModel = async () => {
    try {
      await post("triage", {});
      watchJob();
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    }
  };

  return html`${header}
    <div class="stats">
      <${Stat} label=${t("home.toHandle")} value=${t.number(toHandle)} hint=${t("home.toHandleHelp")}
        tone=${toHandle ? "tone-warn" : ""} onClick=${() => goFindings({ status: "open" })} />
      <${Stat} label=${t("home.confirmed")} value=${t.number(count.confirmed)} hint=${t("home.confirmedHelp")}
        tone=${count.confirmed ? "tone-danger" : ""} onClick=${() => goFindings({ status: "confirmed" })} />
      <${Stat} label=${t("home.fixed")} value=${t.number(count.fixed)} hint=${t("home.fixedHelp")}
        tone=${count.fixed ? "tone-ok" : ""} onClick=${() => goFindings({ status: "fixed" })} />
      <${Stat} label=${t("home.unread")} value=${t.number(unread)} hint=${t("home.unreadHelp")}
        onClick=${() => navigate(link("scans"))} />
    </div>

    <${Card} className="next">
      <h2 class="next-title">${t("home.next")}</h2>
      ${count.new ? html`<div class="next-row">
        <p>${t("home.nextReview", { n: t.number(count.new) })}
          ${notAsked ? html` <span class="muted">${t("home.nextModel", { n: t.number(notAsked) })}</span>` : null}</p>
        <div class="next-actions">
          ${notAsked ? html`<${Button} icon="verdict" onClick=${askModel}>${t("findings.askModel")}</${Button}>` : null}
          <${Button} kind="primary" onClick=${() => goFindings({ status: "new" })}>${t("home.review")}</${Button}>
        </div>
      </div>` : null}
      ${count.confirmed ? html`<div class="next-row">
        <p>${t("home.nextFix", { n: t.number(count.confirmed) })}</p>
        <div class="next-actions">
          <${Button} onClick=${() => goFindings({ status: "confirmed" })}>${t("home.see")}</${Button}>
        </div>
      </div>` : null}
      ${!count.new && !count.confirmed ? html`<p class="muted">${t("home.allClear")}</p>` : null}
    </${Card}>

    <${Card} title=${t("home.status")}>
      <${StatusBar} label=${t("home.status")}
        segments=${STATUS_ORDER.map((status) => ({ key: status, label: t("status." + status), value: count[status] }))}
        onSelect=${(status) => goFindings({ status })} />
      ${overview.set_aside ? html`<p class="card-note">${t("dash.setAside", { n: t.number(overview.set_aside) })}</p>` : null}
    </${Card}>

    <${Card} title=${t("home.sources")} padded=${false}
      actions=${html`<a class="card-link" href=${link("sources")}>${t("nav.sources")} <${Icon} name="chevron" size=${14} /></a>`}>
      ${!sources.length ? html`<p class="card-body muted">${t("sources.empty")}</p>` : html`<div class="table-wrap"><table class="table">
        <thead><tr>
          <th>${t("findings.source")}</th>
          <th class="hide-sm">${t("home.lastScan")}</th>
          <th class="num">${t("home.toHandle")}</th>
          <th class="actions-col"></th>
        </tr></thead>
        <tbody>
          ${sources.map((source) => {
            const row = overview.by_source.find(([place]) => place === source.name);
            return html`<tr key=${source.id}>
              <td><span class="cell-title">${source.name}</span><span class="cell-sub">${t("type." + source.type)}</span></td>
              <td class="hide-sm">${source.last_scan ? t.date(source.last_scan.started_at) : html`<span class="muted">${t("home.noScan")}</span>`}</td>
              <td class="num">${row && row[1]
                ? html`<a href=${link("findings", [], { source: source.name, status: "open" })}><strong>${t.number(row[1])}</strong></a>`
                : html`<span class="muted">0</span>`}</td>
              <td class="actions-col"><${Button} kind="ghost" icon="play" onClick=${() => scan(source)}>${t("home.scan")}</${Button}></td>
            </tr>`;
          })}
        </tbody>
      </table></div>`}
    </${Card}>`;
}

function Welcome({ hasSources }) {
  const { t } = useApp();
  const steps = [
    ["dash.step1", "dash.step1Text", link("settings")],
    ["dash.step2", "dash.step2Text", link("sources", [], { add: "1" })],
    ["dash.step3", "dash.step3Text", link("sources")],
    ["dash.step4", "dash.step4Text", link("docs", ["review"])],
  ];
  return html`<${Card} className="welcome">
    <h2 class="welcome-title">${t("dash.welcome")}</h2>
    <p class="muted">${t("dash.welcomeText")}</p>
    <ol class="steps">
      ${steps.map(([title, text, href], index) => html`<li key=${title} class=${index === 1 && !hasSources ? "step current" : "step"}>
        <span class="step-number">${index + 1}</span>
        <div class="step-body"><strong>${t(title)}</strong><p>${t(text)}</p></div>
        <a class="btn btn-ghost" href=${href}>${t("dash.go")} <${Icon} name="chevron" size=${14} /></a>
      </li>`)}
    </ol>
  </${Card}>`;
}
