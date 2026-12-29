// the overview: what is waiting, where the findings stand, the state of each source
import { html, useEffect, useState } from "../vendor/preact-htm.js";
import { api, post, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import { Blankslate, Button, ErrorNote, Flash, Loading } from "../components/ui.js";
import { StatusBar } from "../components/charts.js";

const STATUS_ORDER = ["confirmed", "sensitive", "new", "accepted", "fixed", "false_positive"];

export function Dashboard() {
  const { t, version, navigate, toast, watchJob, modelChosen } = useApp();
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

  if (!scans.length) {
    return html`<div class="box"><${Blankslate} icon="sources" title=${t("home.emptyTitle")}
      actions=${html`
        <a class="btn btn-primary" href=${link("sources", ["new"])}>${t("sources.add")}</a>
        <a class="btn" href=${link("docs", ["start"])}>${t("home.emptyDocs")}</a>`}>
      ${t("home.emptyText")}
    </${Blankslate}></div>`;
  }

  const count = overview.by_status;
  const notAsked = overview.by_verdict.untriaged;
  const goFindings = (params) => navigate(link("findings", [], params));
  const run = (path, body) => post(path, body).then(watchJob)
    .catch((failure) => toast(t("common.error", { message: failure.message }), "danger"));

  return html`
    ${count.new ? html`<${Flash} actions=${html`
        ${notAsked && modelChosen ? html`<${Button} onClick=${() => run("triage", {})}>${t("findings.askModel")}</${Button}>` : null}
        ${overview.to_review
          ? html`<a class="btn btn-primary" href=${link("review")}>${t("home.verify")}</a>`
          : html`<${Button} kind="primary" onClick=${() => goFindings({ status: "new" })}>${t("home.review")}</${Button}>`}`}>
      <p><strong>${overview.to_review ? t("home.nextVerify", { n: t.number(overview.to_review) })
        : t("home.nextReview", { n: t.number(count.new) })}</strong></p>
      ${notAsked && modelChosen ? html`<p class="muted">${t("home.nextModel", { n: t.number(notAsked) })}</p>` : null}
    </${Flash}>` : null}
    ${count.confirmed ? html`<${Flash} kind="warn"
      actions=${html`<${Button} onClick=${() => goFindings({ status: "confirmed" })}>${t("home.see")}</${Button}>`}>
      <strong>${t("home.nextFix", { n: t.number(count.confirmed) })}</strong>
    </${Flash}>` : null}
    ${!count.new && !count.confirmed ? html`<${Flash} kind="success">${t("home.allClear")}</${Flash}>` : null}

    <div class="box">
      <div class="box-header">
        <h2 class="box-title">${t("home.status")}</h2>
        <div class="box-header-side"><a href=${link("findings", [], { status: "all" })}>${t("home.seeAll")}</a></div>
      </div>
      <div class="box-body">
        <${StatusBar} label=${t("home.status")}
          segments=${STATUS_ORDER.map((status) => ({ key: status, label: t("status." + status), value: count[status] }))}
          onSelect=${(status) => goFindings({ status })} />
      </div>
      ${overview.set_aside ? html`<div class="box-footer">${t("dash.setAside", { n: t.number(overview.set_aside) })}</div>` : null}
    </div>

    <div class="box">
      <div class="box-header">
        <h2 class="box-title">${t("home.sources")}</h2>
        <div class="box-header-side">
          <a class="btn btn-sm" href=${link("sources", ["new"])}>${t("sources.add")}</a>
        </div>
      </div>
      ${!sources.length ? html`<div class="box-body muted">${t("sources.empty")}</div>` : html`<div class="table-wrap"><table class="table">
        <thead><tr>
          <th>${t("findings.source")}</th>
          <th class="hide-sm">${t("home.lastScan")}</th>
          <th class="num">${t("home.toHandle")}</th>
          <th class="num hide-sm">${t("scans.unread")}</th>
          <th class="actions-col"></th>
        </tr></thead>
        <tbody>
          ${sources.map((source) => {
            const row = overview.by_source.find(([place]) => place === source.name);
            const scan = source.last_scan;
            return html`<tr key=${source.id}>
              <td><a class="cell-title" href=${link("sources", [source.id])}>${source.name}</a>
                <span class="cell-sub">${t("type." + source.type)}</span></td>
              <td class="hide-sm">${scan ? html`<a href=${link("scans", [scan.name])}>${t.date(scan.started_at)}</a>`
                : html`<span class="muted">${t("home.noScan")}</span>`}</td>
              <td class="num">${row && row[1]
                ? html`<a href=${link("findings", [], { source: source.name, status: "open" })}><strong>${t.number(row[1])}</strong></a>`
                : html`<span class="muted">0</span>`}</td>
              <td class="num hide-sm">${scan && scan.unread
                ? html`<a href=${link("scans", [scan.name], { tab: "unread" })}>${t.number(scan.unread)}</a>`
                : html`<span class="muted">0</span>`}</td>
              <td class="actions-col"><${Button} small onClick=${() => run(`sources/${source.id}/scan`)}>${t("home.scan")}</${Button}></td>
            </tr>`;
          })}
        </tbody>
      </table></div>`}
    </div>`;
}
