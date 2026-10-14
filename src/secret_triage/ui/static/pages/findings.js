// the findings of every place's latest scan: filter, decide, export
import { html, useEffect, useMemo, useState } from "../vendor/preact-htm.js";
import { api, download, maskAll, post, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import {
  Button, Card, Context, Drawer, Empty, ErrorNote, Icon, Loading, PageHeader, Rich,
  StatusBadge, Tabs, VerdictBadge,
  Hint,
} from "../components/ui.js";

export const STATUSES = ["new", "confirmed", "false_positive", "fixed", "accepted"];
// the tabs follow the work: new, then confirmed, then how it ended
const TAB_ORDER = ["new", "confirmed", "fixed", "accepted", "false_positive"];
const PRIORITY = { confirmed: 0, new: 1, accepted: 2, fixed: 3, false_positive: 4 };
const PAGE_SIZE = 50;

function verdictOf(finding) {
  return finding.verdict ? finding.verdict.verdict || "failed" : "untriaged";
}

// most urgent first: confirmed, then new ones the model calls secrets, surest first
function sortFindings(list) {
  const rank = { secret: 0, failed: 1, untriaged: 2, not_secret: 3 };
  return [...list].sort((a, b) =>
    PRIORITY[a.status] - PRIORITY[b.status]
    || rank[verdictOf(a)] - rank[verdictOf(b)]
    || (b.verdict?.confidence ?? 0) - (a.verdict?.confidence ?? 0)
    || a.path.localeCompare(b.path) || a.line - b.line);
}

export function Findings({ route }) {
  const { t, version, navigate, toast, watchJob } = useApp();
  const [all, setAll] = useState(null);
  const [error, setError] = useState(null);
  const params = route.params;
  const filters = {
    status: params.status || "open",
    type: params.type || "",
    source: params.source || "",
    verdict: params.verdict || "",
    q: params.q || "",
    aside: params.aside === "1",
  };
  const setFilter = (changes) => navigate(link("findings", [], { ...params, ...changes, page: "" }));
  const page = Math.max(1, parseInt(params.page || "1", 10));
  const [selected, setSelected] = useState(new Set());
  const [open, setOpen] = useState(null);
  const [busy, setBusy] = useState("");
  const [moreFilters, setMoreFilters] = useState(Boolean(params.type || params.source || params.verdict || params.aside));

  const load = () => { setError(null); api("findings").then(setAll).catch(setError); };
  useEffect(load, [version]);

  const shown = useMemo(() => {
    if (!all) return [];
    const q = filters.q.toLowerCase();
    return sortFindings(all.filter((f) => {
      if (!filters.aside && !f.kept && f.status === "new") return false;
      if (filters.status === "open" && !["new", "confirmed"].includes(f.status)) return false;
      if (!["open", "all"].includes(filters.status) && f.status !== filters.status) return false;
      if (filters.type && f.rule !== filters.type) return false;
      if (filters.source && f.source !== filters.source) return false;
      if (filters.verdict && verdictOf(f) !== filters.verdict) return false;
      if (q && ![f.path, f.source, t.rule(f.rule), f.note].some((text) => (text || "").toLowerCase().includes(q))) return false;
      return true;
    }));
  }, [all, params, t]);

  // how many findings each status tab holds, with the other filters applied
  const counts = useMemo(() => {
    if (!all) return {};
    const base = all.filter((f) => filters.aside || f.kept || f.status !== "new");
    const result = { all: base.length, open: base.filter((f) => ["new", "confirmed"].includes(f.status)).length };
    STATUSES.forEach((status) => { result[status] = base.filter((f) => f.status === status).length; });
    return result;
  }, [all, filters.aside]);

  if (error) return html`<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!all) return html`<${Loading} />`;

  const narrowed = [filters.type, filters.source, filters.verdict, filters.aside].filter(Boolean).length;
  const pages = Math.max(1, Math.ceil(shown.length / PAGE_SIZE));
  const visible = shown.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  const types = [...new Set(all.map((f) => f.rule))].sort();
  const sources = [...new Set(all.map((f) => f.source))].sort();

  const setStatus = async (fingerprints, status) => {
    setBusy(status);
    try {
      await post("findings/status", { fingerprints, status });
      setAll((list) => list.map((f) => fingerprints.includes(f.fingerprint)
        ? { ...f, status, updated_at: new Date().toISOString().slice(0, 19) } : f));
      toast(t("findings.updatedN", { n: fingerprints.length }), "success");
      setSelected(new Set());
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    } finally {
      setBusy("");
    }
  };

  const exportCsv = async () => {
    try {
      const blob = await post("findings/export", { fingerprints: shown.map((f) => f.fingerprint), lang: t.lang });
      download(blob, "secret-triage-findings.csv");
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

  const toggle = (fingerprint) => {
    const next = new Set(selected);
    next.has(fingerprint) ? next.delete(fingerprint) : next.add(fingerprint);
    setSelected(next);
  };
  const allShownSelected = visible.length > 0 && visible.every((f) => selected.has(f.fingerprint));
  const current = open ? all.find((f) => f.fingerprint === open) : null;

  return html`
    <${PageHeader} title=${t("findings.title")} subtitle=${t("findings.subtitle")}>
      <${Button} icon="verdict" onClick=${askModel} title=${t("findings.askModelHelp")}>${t("findings.askModel")}</${Button}>
      <${Button} icon="download" onClick=${exportCsv} disabled=${!shown.length} title=${t("findings.exportHelp")}>${t("findings.export")}</${Button}>
    </${PageHeader}>
    <${Hint}>${t("hint.findings")}</${Hint}>

    <${Tabs} current=${filters.status} onChange=${(status) => setFilter({ status })}
      tabs=${[["open", t("home.toHandle")], ...TAB_ORDER.map((s) => [s, t("status." + s)]), ["all", t("common.all")]]
        .map(([id, label]) => [id, label, counts[id]])} />

    <div class="filters">
      <div class="search">
        <${Icon} name="findings" size=${16} />
        <input type="search" placeholder=${t("findings.searchPlaceholder")} aria-label=${t("common.search")}
          value=${filters.q} onInput=${(e) => setFilter({ q: e.target.value })} />
      </div>
      <${Button} kind="ghost" icon="scans" aria-expanded=${moreFilters} onClick=${() => setMoreFilters(!moreFilters)}>
        ${t("findings.filters")}${narrowed ? ` (${narrowed})` : ""}</${Button}>
    </div>
    ${moreFilters ? html`<div class="filters filters-more">
      <select aria-label=${t("findings.type")} value=${filters.type} onChange=${(e) => setFilter({ type: e.target.value })}>
        <option value="">${t("findings.type")} · ${t("common.all")}</option>
        ${types.map((rule) => html`<option value=${rule}>${t.rule(rule)}</option>`)}
      </select>
      <select aria-label=${t("findings.source")} value=${filters.source} onChange=${(e) => setFilter({ source: e.target.value })}>
        <option value="">${t("findings.source")} · ${t("common.all")}</option>
        ${sources.map((s) => html`<option value=${s}>${s}</option>`)}
      </select>
      <select aria-label=${t("findings.model")} value=${filters.verdict} onChange=${(e) => setFilter({ verdict: e.target.value })}>
        <option value="">${t("findings.model")} · ${t("common.all")}</option>
        ${["secret", "not_secret", "failed", "untriaged"].map((v) => html`<option value=${v}>${t("verdict." + v)}</option>`)}
      </select>
      <label class="check">
        <input type="checkbox" checked=${filters.aside} onChange=${(e) => setFilter({ aside: e.target.checked ? "1" : "" })} />
        ${t("findings.includeSetAside")}
      </label>
    </div>` : null}

    ${selected.size ? html`<div class="bulk-bar">
      <span>${t("findings.selected", { n: selected.size })}</span>
      <span class="bulk-label">${t("findings.markAs")}</span>
      ${STATUSES.map((s) => html`<${Button} key=${s} kind="ghost" busy=${busy === s}
        onClick=${() => setStatus([...selected], s)}>${t("status." + s)}</${Button}>`)}
      <button type="button" class="icon-btn" aria-label=${t("common.close")} onClick=${() => setSelected(new Set())}><${Icon} name="x" /></button>
    </div>` : null}

    <${Card} padded=${false}>
      ${!all.length ? html`<${Empty} title=${t("findings.emptyAll")}
          action=${html`<a class="btn btn-primary" href=${link("sources", [], { add: "1" })}>${t("sources.add")}</a>`} />`
      : !shown.length ? html`<${Empty} title=${t("findings.empty")} />`
      : html`<div class="table-wrap"><table class="table">
        <thead><tr>
          <th class="col-check"><input type="checkbox" aria-label=${t("findings.selectAll")} checked=${allShownSelected}
            onChange=${() => {
              const next = new Set(selected);
              visible.forEach((f) => (allShownSelected ? next.delete(f.fingerprint) : next.add(f.fingerprint)));
              setSelected(next);
            }} /></th>
          <th>${t("findings.status")}</th>
          <th>${t("findings.what")}</th>
          <th class="hide-md">${t("findings.source")}</th>
          <th class="hide-sm">${t("findings.opinion")}</th>
          <th class="col-go"></th>
        </tr></thead>
        <tbody>
          ${visible.map((f) => html`<tr key=${f.fingerprint} class=${selected.has(f.fingerprint) ? "row selected" : "row"}
              onClick=${() => setOpen(f.fingerprint)}>
            <td class="col-check" onClick=${(e) => e.stopPropagation()}>
              <input type="checkbox" aria-label=${f.path} checked=${selected.has(f.fingerprint)} onChange=${() => toggle(f.fingerprint)} /></td>
            <td class="nowrap"><${StatusBadge} status=${f.status} /></td>
            <td class="cell-what">
              <span class="cell-title">${t.rule(f.rule)}${!f.kept ? html` <span class="muted">· ${t("status.set_aside")}</span>` : null}</span>
              <span class="cell-sub mono" title=${f.path}>${shortPath(f.path)}:${f.line}</span>
            </td>
            <td class="hide-md">${f.source}</td>
            <td class="hide-sm"><${VerdictBadge} verdict=${f.verdict} /></td>
            <td class="col-go"><${Icon} name="chevron" size=${16} /></td>
          </tr>`)}
        </tbody>
      </table></div>
      <div class="table-foot">
        <span class="muted">${t("findings.count", { shown: t.number(shown.length), total: t.number(all.length) })}</span>
        ${pages > 1 ? html`<div class="pager">
          <${Button} kind="ghost" icon="back" disabled=${page <= 1} onClick=${() => navigate(link("findings", [], { ...params, page: page - 1 }))}>${t("common.previous")}</${Button}>
          <span class="muted">${t("common.page", { page, pages })}</span>
          <${Button} kind="ghost" disabled=${page >= pages} onClick=${() => navigate(link("findings", [], { ...params, page: page + 1 }))}>${t("common.next")}</${Button}>
        </div>` : null}
      </div>`}
    </${Card}>

    ${current ? html`<${FindingDrawer} finding=${current} all=${all} onClose=${() => setOpen(null)}
      onStatus=${(status) => setStatus([current.fingerprint], status)} busy=${busy}
      onNote=${(note) => setAll((list) => list.map((f) => f.fingerprint === current.fingerprint ? { ...f, note } : f))} />` : null}`;
}

// the file name and its last folders: the full path is in the tooltip and the detail
export function shortPath(path) {
  const parts = path.split(/[\\/]/);
  return parts.length <= 3 ? path : "…/" + parts.slice(-3).join("/");
}

export function FindingDrawer({ finding, all, onClose, onStatus, onNote, busy }) {
  const { t, toast } = useApp();
  const [reveal, setReveal] = useState(false);
  const [note, setNote] = useState(finding.note || "");
  const [saving, setSaving] = useState(false);
  useEffect(() => { setNote(finding.note || ""); setReveal(false); }, [finding.fingerprint]);
  const verdict = finding.verdict;
  const hide = (text) => maskAll(text, all, reveal);

  const saveNote = async () => {
    setSaving(true);
    try {
      await post("findings/note", { fingerprint: finding.fingerprint, note });
      onNote(note);
      toast(t("detail.noteSaved"), "success");
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    } finally {
      setSaving(false);
    }
  };

  return html`<${Drawer} title=${t.rule(finding.rule)} onClose=${onClose} wide>
    <div class="detail-head">
      <${StatusBadge} status=${finding.status} />
      <span class="mono path-full">${finding.path}<span class="muted">:${finding.line}</span></span>
    </div>

    <section class="detail-section">
      <div class="section-head">
        <h3>${t("detail.context")}</h3>
        <label class="check"><input type="checkbox" checked=${reveal} onChange=${(e) => setReveal(e.target.checked)} />
          <${Icon} name="eye" size=${14} /> ${t("common.showValues")}</label>
      </div>
      <${Context} finding=${finding} all=${all} reveal=${reveal} />
      <p class="field-help">${t("detail.contextHelp")}</p>
    </section>

    <section class="detail-section">
      <h3>${t("detail.model")}</h3>
      <${Hint}>${t("hint.detailModel")}</${Hint}>
      ${verdict ? html`<div class="model-view">
        <${VerdictBadge} verdict=${verdict} />
        <p>${hide(verdict.reason || verdict.error || "")}</p>
      </div>` : html`<p class="muted">${t("detail.notAsked")}</p>`}
    </section>

    <section class="detail-section">
      <h3>${t("detail.decide")}</h3>
      <div class="decide">
        ${STATUSES.map((s) => html`<button type="button" key=${s} class=${finding.status === s ? `decide-btn active status-${s}` : `decide-btn status-${s}`}
          aria-pressed=${finding.status === s} disabled=${busy === s} onClick=${() => onStatus(s)}>
          <span class="dot"></span><span class="decide-label">${t("status." + s)}</span>
          <span class="decide-help">${t("status.help." + s)}</span></button>`)}
      </div>
    </section>

    <section class="detail-section">
      <h3><label for="note">${t("detail.note")}</label></h3>
      <textarea id="note" rows="3" placeholder=${t("detail.notePlaceholder")} value=${note}
        onInput=${(e) => setNote(e.target.value)}></textarea>
      <div class="row-end">
        <${Button} icon="note" busy=${saving} disabled=${note === (finding.note || "")} onClick=${saveNote}>${t("detail.saveNote")}</${Button}>
      </div>
    </section>

    <section class="detail-section">
      <h3>${t("detail.facts")}</h3>
      <dl class="facts">
        <dt>${t("findings.source")}</dt><dd>${finding.source}</dd>
        <dt>${t("detail.scan")}</dt><dd><a href=${link("scans", [finding.scan])}>${t.date(finding.scanned_at)}</a></dd>
        <dt>${t("detail.rule")}</dt><dd class="mono">${finding.rule}</dd>
        <dt>${t("detail.line")}</dt><dd>${finding.line}</dd>
        <dt>${t("detail.prefilter")}</dt><dd>${finding.kept ? t("detail.kept") : t("detail.droppedBy", { rule: finding.dropped_by })}</dd>
        <dt>${t("detail.fingerprint")}</dt><dd class="mono">${finding.fingerprint}</dd>
      </dl>
      <p class="field-help"><${Rich} text=${t("detail.lineNote")} /></p>
    </section>
  </${Drawer}>`;
}
