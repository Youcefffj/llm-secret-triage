// every scan, and one scan in detail: its findings, the files it could not read, its triage
import { html, useEffect, useMemo, useState } from "../vendor/preact-htm.js";
import { api, post, secondsBetween, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import {
  Button, Callout, Card, Empty, ErrorNote, Icon, Loading, PageHeader, StatusBadge, Tabs,
  VerdictBadge,
  Hint,
} from "../components/ui.js";
import { FindingDrawer, shortPath } from "./findings.js";

const TYPE_ICON = {
  folder: "folder", "windows-share": "share", smb: "share", archive: "archive", confluence: "docs",
  git: "code", bitbucket: "code", sharepoint: "cloud",
};

export function Scans({ route }) {
  return route.rest[0] ? html`<${ScanDetail} name=${route.rest[0]} route=${route} />` : html`<${ScanList} />`;
}

function ScanList() {
  const { t, version, navigate } = useApp();
  const [scans, setScans] = useState(null);
  const [error, setError] = useState(null);
  const load = () => { setError(null); api("scans").then(setScans).catch(setError); };
  useEffect(load, [version]);
  if (error) return html`<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!scans) return html`<${Loading} />`;

  return html`<${PageHeader} title=${t("scans.title")} subtitle=${t("scans.subtitle")} />
    <${Hint}>${t("hint.scans")}</${Hint}>
    <${Card} padded=${false}>
      ${!scans.length ? html`<${Empty} icon="scans" title=${t("scans.empty")}
          action=${html`<a class="btn btn-primary" href=${link("sources")}>${t("nav.sources")}</a>`} />`
      : html`<div class="table-wrap"><table class="table">
        <thead><tr>
          <th>${t("scans.place")}</th><th>${t("scans.date")}</th>
          <th class="num hide-sm">${t("scans.duration")}</th>
          <th class="num hide-sm">${t("scans.read")}</th><th class="num hide-sm">${t("scans.unread")}</th>
          <th class="num">${t("scans.findings")}</th><th class="hide-md">${t("scans.model")}</th>
        </tr></thead>
        <tbody>
          ${scans.map((scan) => html`<tr key=${scan.name} class="row" onClick=${() => navigate(link("scans", [scan.name]))}>
            <td><span class="cell-place"><${Icon} name=${TYPE_ICON[scan.type] || "folder"} size=${16} />
              <span><span class="cell-title">${scan.source_name || shortPath(scan.location || scan.name)}</span>
              ${scan.source_name ? html`<span class="cell-sub mono">${shortPath(scan.location)}</span>` : null}</span></span></td>
            <td class="nowrap">${t.date(scan.started_at)}</td>
            <td class="num hide-sm">${t.duration(secondsBetween(scan.started_at, scan.finished_at))}</td>
            <td class="num hide-sm">${t.number(scan.files_read)}</td>
            <td class="num hide-sm">${t.number(scan.unread)}</td>
            <td class="num"><strong>${t.number(scan.findings)}</strong></td>
            <td class="hide-md">${scan.triage ? html`<span class="badge badge-muted">${scan.triage.model}</span>` : html`<span class="muted">${t("scans.notTriaged")}</span>`}</td>
          </tr>`)}
        </tbody>
      </table></div>`}
    </${Card}>`;
}

function ScanDetail({ name, route }) {
  const { t, version, toast, watchJob, navigate } = useApp();
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [open, setOpen] = useState(null);
  const [reasonFilter, setReasonFilter] = useState("");
  const tab = route.params.tab || "findings";
  const load = () => { setError(null); api("scans/" + encodeURIComponent(name)).then(setData).catch(setError); };
  useEffect(load, [version, name]);

  const reasons = useMemo(() => {
    const counts = {};
    (data?.unread || []).forEach((u) => { counts[u.reason] = (counts[u.reason] || 0) + 1; });
    return Object.entries(counts).sort((a, b) => b[1] - a[1]);
  }, [data]);

  if (error) return html`<a class="back" href=${link("scans")}><${Icon} name="back" size=${16} /> ${t("scans.back")}</a><${ErrorNote} error=${error} onRetry=${load} />`;
  if (!data) return html`<${Loading} />`;
  const { scan, run, unread, findings } = data;

  const ask = async () => {
    try {
      await post("triage", { scans: [name] });
      watchJob();
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    }
  };
  const setStatus = async (fingerprints, status) => {
    try {
      await post("findings/status", { fingerprints, status });
      setData({ ...data, findings: findings.map((f) => fingerprints.includes(f.fingerprint) ? { ...f, status } : f) });
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    }
  };
  const current = open ? findings.find((f) => f.fingerprint === open) : null;
  const shownUnread = unread.filter((u) => !reasonFilter || u.reason === reasonFilter);

  return html`
    <a class="back" href=${link("scans")}><${Icon} name="back" size=${16} /> ${t("scans.back")}</a>
    <${PageHeader} title=${scan.source_name || scan.location || scan.name} subtitle=${`${t.date(scan.started_at)} · ${scan.location}`}>
      <${Button} icon="verdict" onClick=${ask}>${t("scans.ask")}</${Button}>
    </${PageHeader}>
    ${!data.latest ? html`<${Callout} kind="info">${t("scans.older")}</${Callout}>` : null}
    <div class="stats stats-4">
      <div class="stat"><span class="stat-label">${t("scans.read")}</span><span class="stat-value">${t.number(scan.files_read)}</span></div>
      <div class="stat"><span class="stat-label">${t("scans.unread")}</span><span class="stat-value">${t.number(scan.unread)}</span></div>
      <div class="stat"><span class="stat-label">${t("scans.findings")}</span><span class="stat-value">${t.number(scan.findings)}</span></div>
      <div class="stat"><span class="stat-label">${t("scans.duration")}</span><span class="stat-value">${t.duration(secondsBetween(scan.started_at, scan.finished_at))}</span></div>
    </div>

    <${Tabs} current=${tab} onChange=${(next) => navigate(link("scans", [name], { tab: next }))}
      tabs=${[["findings", t("scans.tabFindings"), findings.length], ["unread", t("scans.tabUnread"), unread.length], ["triage", t("scans.tabTriage")]]} />

    ${tab === "findings" ? html`<${Card} padded=${false}>
      ${!findings.length ? html`<${Empty} title=${t("findings.empty")} />` : html`<div class="table-wrap"><table class="table">
        <thead><tr><th>${t("findings.status")}</th><th>${t("findings.type")}</th><th>${t("findings.location")}</th><th class="hide-sm">${t("findings.model")}</th></tr></thead>
        <tbody>${findings.map((f) => html`<tr key=${f.fingerprint} class="row" onClick=${() => setOpen(f.fingerprint)}>
          <td><${StatusBadge} status=${f.status} />${!f.kept ? html` <span class="badge badge-muted">${t("status.set_aside")}</span>` : null}</td>
          <td class="nowrap">${t.rule(f.rule)}</td>
          <td><span class="mono path" title=${f.path}>${shortPath(f.path)}<span class="muted">:${f.line}</span></span></td>
          <td class="hide-sm"><${VerdictBadge} verdict=${f.verdict} /></td>
        </tr>`)}</tbody></table></div>`}
    </${Card}>` : null}

    ${tab === "unread" ? html`<${Card} padded=${false}>
      ${!unread.length ? html`<${Empty} icon="check" title=${t("scans.unreadEmpty")} />` : html`
        <div class="card-body"><${Hint}>${t("hint.unread")}</${Hint}></div>
        <div class="chips">
          <button type="button" class=${!reasonFilter ? "chip active" : "chip"} onClick=${() => setReasonFilter("")}>${t("common.all")} <span>${unread.length}</span></button>
          ${reasons.map(([reason, count]) => html`<button type="button" key=${reason} class=${reasonFilter === reason ? "chip active" : "chip"}
            onClick=${() => setReasonFilter(reason)}>${t("reason." + reason)} <span>${count}</span></button>`)}
        </div>
        <div class="table-wrap"><table class="table">
          <thead><tr><th>${t("scans.reason")}</th><th>${t("scans.file")}</th><th class="hide-sm">${t("scans.detail")}</th></tr></thead>
          <tbody>${shownUnread.slice(0, 500).map((u, i) => html`<tr key=${i}>
            <td class="nowrap">${t("reason." + u.reason)}</td>
            <td class="mono path-cell">${u.path}</td>
            <td class="hide-sm muted">${u.detail}</td>
          </tr>`)}</tbody></table></div>`}
    </${Card}>` : null}

    ${tab === "triage" ? html`<${Card} title=${t("scans.lastRun")}>
      <${Hint}>${t("hint.triage")}</${Hint}>
      ${run ? html`<dl class="facts">
        <dt>${t("models.model")}</dt><dd>${run.run.model} <span class="muted">(${run.run.provider}, prompt ${run.run.prompt_version})</span></dd>
        <dt>${t("scans.date")}</dt><dd>${t.date(run.run.started_at)}</dd>
        <dt>${t("models.sees")}</dt><dd>${run.run.masked ? t("models.seesMasked") : t("models.seesRaw")}</dd>
        <dt>Tokens</dt><dd>${t("scans.tokens", { in: t.number(run.timing.tokens_in), out: t.number(run.timing.tokens_out) })}</dd>
        <dt>${t("scans.duration")}</dt><dd>${t("scans.latency", { p50: run.timing.latency_p50.toFixed(1), p95: run.timing.latency_p95.toFixed(1) })} · ${t("scans.wall", { time: t.duration(run.timing.wall_seconds) })}</dd>
      </dl>` : html`<p class="muted">${t("scans.noRun")}</p>`}
      <div class="row-end"><${Button} kind="primary" icon="verdict" onClick=${ask}>${t("scans.ask")}</${Button}></div>
    </${Card}>` : null}

    ${current ? html`<${FindingDrawer} finding=${current} all=${findings} onClose=${() => setOpen(null)}
      onStatus=${(status) => setStatus([current.fingerprint], status)}
      onNote=${(note) => setData({ ...data, findings: findings.map((f) => f.fingerprint === current.fingerprint ? { ...f, note } : f) })} />` : null}`;
}
