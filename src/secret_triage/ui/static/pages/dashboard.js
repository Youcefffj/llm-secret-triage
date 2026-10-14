// the dashboard: the numbers that matter, the charts, the latest scans
import { html, useEffect, useState } from "../vendor/preact-htm.js";
import { api, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import { Button, Card, ErrorNote, Icon, Loading, PageHeader, Stat, Hint } from "../components/ui.js";
import { Bars, Columns, Donut } from "../components/charts.js";

const STATUS_ORDER = ["new", "confirmed", "false_positive", "fixed", "accepted"];

export function Dashboard() {
  const { t, version, navigate } = useApp();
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

  const header = html`<${PageHeader} title=${t("dash.title")} subtitle=${t("dash.subtitle")}>
    <${Button} kind="primary" icon="plus" onClick=${() => navigate(link("sources", [], { add: "1" }))}>${t("sources.add")}</${Button}>
  </${PageHeader}>`;
  if (!scans.length) return html`${header}<${Welcome} hasSources=${sources.length > 0} />`;

  const count = overview.by_status;
  const open = count.new + count.confirmed;
  const unread = Object.values(overview.unread).reduce((a, b) => a + b, 0);
  const goFindings = (params) => navigate(link("findings", [], params));

  return html`${header}
    <div class="stats">
      <${Stat} label=${t("dash.open")} value=${t.number(open)} hint=${t("dash.openHelp")}
        tone=${open ? "tone-warn" : ""} onClick=${() => goFindings({ status: "open" })} />
      <${Stat} label=${t("dash.confirmed")} value=${t.number(count.confirmed)} hint=${t("dash.confirmedHelp")}
        tone=${count.confirmed ? "tone-danger" : ""} onClick=${() => goFindings({ status: "confirmed" })} />
      <${Stat} label=${t("dash.fixed")} value=${t.number(count.fixed)} hint=${t("dash.fixedHelp")}
        tone="tone-ok" onClick=${() => goFindings({ status: "fixed" })} />
      <${Stat} label=${t("dash.places")} value=${t.number(overview.places)}
        hint=${t("dash.filesRead", { n: t.number(overview.files_read) })} onClick=${() => navigate(link("scans"))} />
      <${Stat} label=${t("dash.unread")} value=${t.number(unread)} hint=${t("dash.unreadHelp")}
        onClick=${() => navigate(link("scans"))} />
    </div>

    <div class="grid grid-2">
      <${Card} title=${t("dash.byStatus")}>
        <${Hint}>${t("hint.dashStatus")}</${Hint}>
        <${Donut} label=${t("dash.byStatus")}
          segments=${STATUS_ORDER.map((status) => ({ key: status, label: t("status." + status), value: count[status], tone: "tone-" + status }))}
          onSelect=${(status) => goFindings({ status })} />
        ${overview.set_aside ? html`<p class="card-note">${t("dash.setAside", { n: t.number(overview.set_aside) })}</p>` : null}
      </${Card}>
      <${Card} title=${t("dash.byVerdict")}>
        <${Hint}>${t("hint.dashVerdict")}</${Hint}>
        <${Donut} label=${t("dash.byVerdict")}
          segments=${["secret", "not_secret", "failed", "untriaged"].map((v) => ({
            key: v, label: t("verdict." + v), value: overview.by_verdict[v], tone: "tone-verdict-" + v }))}
          onSelect=${(verdict) => goFindings({ status: "open", verdict })} />
      </${Card}>
      <${Card} title=${t("dash.byType")}>
        <${Hint}>${t("hint.dashType")}</${Hint}>
        <${Bars} rows=${overview.by_type.slice(0, 8).map(([rule, value]) => ({ key: rule, label: t.rule(rule), value, tone: "tone-accent" }))}
          onSelect=${(type) => goFindings({ status: "open", type })} />
      </${Card}>
      <${Card} title=${t("dash.bySource")}>
        <${Hint}>${t("hint.dashSource")}</${Hint}>
        <${Bars} rows=${overview.by_source.slice(0, 8).map(([place, openCount, all]) => ({ key: place, label: place, value: openCount, extra: all, tone: "tone-warn" }))}
          onSelect=${(source) => goFindings({ status: "open", source })} />
      </${Card}>
      <${Card} title=${t("dash.trend")}>
        <${Hint}>${t("hint.dashTrend")}</${Hint}>
        <${Columns} label=${t("dash.trend")}
          points=${overview.trend.map((p) => ({ value: p.findings, title: `${p.place} · ${t.date(p.started_at)}`, tick: t.day(p.started_at) }))} />
      </${Card}>
      <${Card} title=${t("dash.unreadReasons")}>
        <${Hint}>${t("hint.dashUnread")}</${Hint}>
        <${Bars} rows=${Object.entries(overview.unread).map(([reason, value]) => ({ key: reason, label: t("reason." + reason), value, tone: "tone-muted" }))}
          empty=${t("scans.unreadEmpty")} />
      </${Card}>
    </div>

    <${Card} title=${t("dash.recent")} padded=${false}
      actions=${html`<a class="card-link" href=${link("scans")}>${t("nav.scans")} <${Icon} name="chevron" size=${14} /></a>`}>
      <ul class="list">
        ${scans.slice(0, 5).map((scan) => html`<li key=${scan.name}>
          <a class="list-row" href=${link("scans", [scan.name])}>
            <span class="list-icon"><${Icon} name=${{ archive: "archive", folder: "folder", confluence: "docs", git: "code", bitbucket: "code", sharepoint: "cloud" }[scan.type] || "share"} /></span>
            <span class="list-main">
              <span class="list-title">${scan.source_name || scan.location || scan.name}</span>
              <span class="list-sub">${t.date(scan.started_at)} · ${t("dash.filesRead", { n: t.number(scan.files_read) })}</span>
            </span>
            <span class="list-side">${t("sources.findings", { n: t.number(scan.findings) })}</span>
          </a></li>`)}
      </ul>
    </${Card}>`;
}

function Welcome({ hasSources }) {
  const { t } = useApp();
  const steps = [
    ["settings", "dash.step1", "dash.step1Text", link("settings")],
    ["sources", "dash.step2", "dash.step2Text", link("sources", [], { add: "1" })],
    ["play", "dash.step3", "dash.step3Text", link("sources")],
    ["findings", "dash.step4", "dash.step4Text", link("docs", ["review"])],
  ];
  return html`<${Card} className="welcome">
    <h2 class="welcome-title">${t("dash.welcome")}</h2>
    <p class="muted">${t("dash.welcomeText")}</p>
    <ol class="steps">
      ${steps.map(([icon, title, text, href], index) => html`<li key=${title} class=${index === 1 && !hasSources ? "step current" : "step"}>
        <span class="step-number">${index + 1}</span>
        <div class="step-body">
          <strong><${Icon} name=${icon} size=${16} /> ${t(title)}</strong>
          <p>${t(text)}</p>
        </div>
        <a class="btn btn-ghost" href=${href}>${t("dash.go")} <${Icon} name="chevron" size=${14} /></a>
      </li>`)}
    </ol>
  </${Card}>`;
}
