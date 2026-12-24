// every scan, and one scan in detail: its findings, the files it could not read, its triage
import { html, useEffect, useMemo, useState } from "../vendor/preact-htm.js";
import { api, post, secondsBetween, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import {
  Blankslate, Button, ErrorNote, Flash, Icon, Loading, PageHead, StatusIcon, StatusLabel, UnderlineNav, VerdictLabel,
} from "../components/ui.js";
import { shortPath } from "./findings.js";
import { TYPE_ICON } from "./sources.js";

export function Scans({ route }) {
  return route.rest[0] ? html`<${ScanDetail} name=${route.rest[0]} route=${route} />` : html`<${ScanList} />`;
}

function ScanList() {
  const { t, version } = useApp();
  const [scans, setScans] = useState(null);
  const [error, setError] = useState(null);
  const load = () => { setError(null); api("scans").then(setScans).catch(setError); };
  useEffect(load, [version]);
  if (error) return html`<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!scans) return html`<${Loading} />`;

  return html`<${PageHead} title=${t("scans.title")} meta=${t("hint.scans")} />
    <div class="box">
      <div class="box-header"><h2 class="box-title">${t("scans.count", { n: scans.length })}</h2></div>
      ${!scans.length ? html`<${Blankslate} icon="scans" title=${t("scans.empty")}
          actions=${html`<a class="btn btn-primary" href=${link("sources")}>${t("nav.sources")}</a>`} />`
      : scans.map((scan) => html`<div key=${scan.name} class="box-row">
        <${Icon} name=${TYPE_ICON[scan.type] || "folder"} />
        <div class="row-main">
          <a class="row-title" href=${link("scans", [scan.name])}>${scan.source_name || shortPath(scan.location || scan.name)}</a>
          <div class="row-meta">
            ${t.date(scan.started_at)}
            <span class="sep"></span>${t.duration(secondsBetween(scan.started_at, scan.finished_at))}
            <span class="sep"></span><span class="mono">${scan.location}</span>
          </div>
        </div>
        <div class="row-side">
          <span class="hide-sm">${t("scans.readN", { n: t.number(scan.files_read) })}</span>
          ${scan.unread ? html`<span class="label label-attention">${t("scans.unreadN", { n: t.number(scan.unread) })}</span>` : null}
          <span class="label">${t("scans.findingsN", { n: t.number(scan.findings) })}</span>
          ${scan.triage ? html`<span class="label hide-sm" title=${t("scans.model")}>${scan.triage.model}</span>` : null}
        </div>
      </div>`)}
    </div>`;
}

function ScanDetail({ name, route }) {
  const { t, version, toast, watchJob, navigate, modelChosen } = useApp();
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [reasonFilter, setReasonFilter] = useState("");
  const tab = route.params.tab || "findings";
  const load = () => { setError(null); api("scans/" + encodeURIComponent(name)).then(setData).catch(setError); };
  useEffect(load, [version, name]);

  const reasons = useMemo(() => {
    const counts = {};
    (data?.unread || []).forEach((u) => { counts[u.reason] = (counts[u.reason] || 0) + 1; });
    return Object.entries(counts).sort((a, b) => b[1] - a[1]);
  }, [data]);

  const back = html`<a class="back" href=${link("scans")}><${Icon} name="back" /> ${t("scans.back")}</a>`;
  if (error) return html`${back}<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!data) return html`<${Loading} />`;
  const { scan, run, unread, findings } = data;

  const ask = () => post("triage", { scans: [name] }).then(watchJob)
    .catch((failure) => toast(t("common.error", { message: failure.message }), "danger"));
  const shownUnread = unread.filter((u) => !reasonFilter || u.reason === reasonFilter);

  return html`${back}
    <${PageHead} title=${scan.source_name || scan.location || scan.name} meta=${scan.location}>
      ${modelChosen ? html`<${Button} onClick=${ask}>${t("scans.ask")}</${Button}>` : null}
    </${PageHead}>
    ${!data.latest ? html`<${Flash}>${t("scans.older")}</${Flash}>` : null}

    <div class="box">
      <div class="summary">
        <div><span class="summary-label">${t("scans.date")}</span><span class="summary-value">${t.date(scan.started_at)}</span></div>
        <div><span class="summary-label">${t("scans.duration")}</span><span class="summary-value">${t.duration(secondsBetween(scan.started_at, scan.finished_at))}</span></div>
        <div><span class="summary-label">${t("scans.read")}</span><span class="summary-value">${t.number(scan.files_read)}</span></div>
        <div><span class="summary-label">${t("scans.unread")}</span><span class="summary-value">${t.number(scan.unread)}</span></div>
        <div><span class="summary-label">${t("scans.findings")}</span><span class="summary-value">${t.number(scan.findings)}</span></div>
      </div>
    </div>

    <${UnderlineNav} current=${tab} onChange=${(next) => navigate(link("scans", [name], { tab: next }))}
      tabs=${[["findings", t("scans.tabFindings"), findings.length], ["unread", t("scans.tabUnread"), unread.length], ["triage", t("scans.tabTriage")]]} />

    ${tab === "findings" ? html`<div class="box">
      ${!findings.length ? html`<${Blankslate} title=${t("findings.empty")} />`
      : findings.map((f) => html`<div key=${f.fingerprint} class="box-row">
        <${StatusIcon} status=${f.status} />
        <div class="row-main">
          <a class="row-title" href=${link("findings", [f.fingerprint])}>${t.rule(f.rule)}</a>
          <${StatusLabel} status=${f.status} />
          ${!f.kept ? html` <span class="label">${t("status.set_aside")}</span>` : null}
          <div class="row-meta"><span class="mono" title=${f.path}>${shortPath(f.path)}:${f.line}</span></div>
        </div>
        <div class="row-side"><${VerdictLabel} verdict=${f.verdict} settled=${f.settled} /></div>
      </div>`)}
    </div>` : null}

    ${tab === "unread" ? html`<p class="intro">${t("hint.unread")}</p>
      <div class="box">
      ${!unread.length ? html`<${Blankslate} icon="check" title=${t("scans.unreadEmpty")} />` : html`
        <div class="box-header">
          <a href="#" class=${!reasonFilter ? "state-link active" : "state-link"}
            onClick=${(e) => { e.preventDefault(); setReasonFilter(""); }}>${t("common.all")} <span class="counter">${unread.length}</span></a>
          ${reasons.map(([reason, count]) => html`<a href="#" key=${reason} class=${reasonFilter === reason ? "state-link active" : "state-link"}
            onClick=${(e) => { e.preventDefault(); setReasonFilter(reason); }}>${t("reason." + reason)} <span class="counter">${count}</span></a>`)}
        </div>
        <div class="table-wrap"><table class="table">
          <thead><tr><th>${t("scans.file")}</th><th>${t("scans.reason")}</th><th class="hide-sm">${t("scans.detail")}</th></tr></thead>
          <tbody>${shownUnread.slice(0, 500).map((u, i) => html`<tr key=${i}>
            <td class="mono">${u.path}</td>
            <td class="nowrap">${t("reason." + u.reason)}</td>
            <td class="hide-sm muted">${u.detail}</td>
          </tr>`)}</tbody></table></div>`}
      </div>` : null}

    ${tab === "triage" ? html`<p class="intro">${t("hint.triage")}</p>
      <div class="box">
      ${run ? html`<div class="summary">
        <div><span class="summary-label">${t("models.model")}</span><span class="summary-value">${run.run.model}</span>
          <span class="cell-sub">${run.run.provider} · prompt ${run.run.prompt_version}${(run.run.batch || 1) > 1 ? ` · ${t("scans.batch", { n: run.run.batch })}` : ""}</span></div>
        <div><span class="summary-label">${t("scans.date")}</span><span class="summary-value">${t.date(run.run.started_at)}</span></div>
        <div><span class="summary-label">${t("models.exposure")}</span><span class="summary-value">${t("models.exposure." + run.run.exposure)}</span></div>
        <div><span class="summary-label">${t("scans.duration")}</span><span class="summary-value">${t.duration(run.timing.wall_seconds)}</span>
          <span class="cell-sub">${t("scans.latency", { p50: run.timing.latency_p50.toFixed(1), p95: run.timing.latency_p95.toFixed(1) })}</span></div>
        <div><span class="summary-label">Tokens</span><span class="summary-value">${t.number(run.timing.tokens_in + run.timing.tokens_out)}</span>
          <span class="cell-sub">${t("scans.tokens", { in: t.number(run.timing.tokens_in), out: t.number(run.timing.tokens_out) })}</span></div>
      </div>` : html`<${Blankslate} icon="models" title=${t("scans.noRun")}
          actions=${modelChosen ? html`<${Button} kind="primary" onClick=${ask}>${t("scans.ask")}</${Button}>` : null} />`}
      </div>` : null}`;
}
