// the findings of every place's latest scan: a list to filter and decide on, and one finding on its own page
import { html, useEffect, useMemo, useState } from "../vendor/preact-htm.js";
import { api, download, maskAll, post, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import {
  Blankslate, Button, Context, ErrorNote, Icon, Loading, Rich, StatusIcon, StatusLabel, VerdictLabel,
} from "../components/ui.js";

export const STATUSES = ["new", "confirmed", "sensitive", "false_positive", "fixed", "accepted"];
// open: still to deal with. closed: dealt with, one way or another
const GROUPS = { open: ["new", "confirmed", "sensitive"], closed: ["fixed", "accepted", "false_positive"] };
const PRIORITY = { confirmed: 0, sensitive: 1, new: 2, accepted: 3, fixed: 4, false_positive: 5 };
const PAGE_SIZE = 50;

export function verdictOf(finding) {
  if (finding.settled) return finding.settled.verdict;
  return finding.verdict ? finding.verdict.verdict || "failed" : "untriaged";
}

function groupOf(status) {
  return Object.keys(GROUPS).find((group) => group === status || GROUPS[group].includes(status)) || "";
}

// most urgent first: confirmed, then new ones the model calls secrets, surest first
export function sortFindings(list) {
  const rank = { secret: 0, failed: 1, untriaged: 2, not_secret: 3 };
  return [...list].sort((a, b) =>
    PRIORITY[a.status] - PRIORITY[b.status]
    || rank[verdictOf(a)] - rank[verdictOf(b)]
    || (b.verdict?.confidence ?? 0) - (a.verdict?.confidence ?? 0)
    || a.path.localeCompare(b.path) || a.line - b.line);
}

// the file name and its last folders: the full path is on the finding's page
export function shortPath(path) {
  const parts = path.split(/[\\/]/);
  return parts.length <= 3 ? path : "…/" + parts.slice(-3).join("/");
}

export function Findings({ route }) {
  return route.rest[0]
    ? html`<${FindingPage} fingerprint=${route.rest[0]} params=${route.params} />`
    : html`<${FindingList} params=${route.params} />`;
}

function FindingList({ params }) {
  const { t, version, navigate, toast, watchJob, modelChosen } = useApp();
  const [all, setAll] = useState(null);
  const [error, setError] = useState(null);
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

  const load = () => { setError(null); api("findings").then(setAll).catch(setError); };
  useEffect(load, [version]);

  // every filter but the status: the open and closed counts are taken from it
  const filtered = useMemo(() => {
    if (!all) return [];
    const q = filters.q.toLowerCase();
    return all.filter((f) => {
      if (!filters.aside && !f.kept && f.status === "new") return false;
      if (filters.type && f.rule !== filters.type) return false;
      if (filters.source && f.source !== filters.source) return false;
      if (filters.verdict && verdictOf(f) !== filters.verdict) return false;
      if (q && ![f.path, f.source, t.rule(f.rule), f.note].some((text) => (text || "").toLowerCase().includes(q))) return false;
      return true;
    });
  }, [all, params, t]);
  const shown = useMemo(() => sortFindings(filtered.filter((f) => filters.status === "all"
    || (GROUPS[filters.status] || [filters.status]).includes(f.status))), [filtered, filters.status]);

  if (error) return html`<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!all) return html`<${Loading} />`;

  const pages = Math.max(1, Math.ceil(shown.length / PAGE_SIZE));
  const visible = shown.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  const types = [...new Set(all.map((f) => f.rule))].sort();
  const sources = [...new Set(all.map((f) => f.source))].sort();
  const setAside = all.filter((f) => !f.kept && f.status === "new").length;
  const group = groupOf(filters.status);
  const inGroup = (name) => filtered.filter((f) => GROUPS[name].includes(f.status)).length;

  const setStatus = async (fingerprints, status) => {
    try {
      await post("findings/status", { fingerprints, status });
      setAll((list) => list.map((f) => fingerprints.includes(f.fingerprint)
        ? { ...f, status, updated_at: new Date().toISOString().slice(0, 19) } : f));
      toast(t("findings.updatedN", { n: fingerprints.length }), "success");
      setSelected(new Set());
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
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
  const askModel = () => post("triage", {}).then(watchJob)
    .catch((failure) => toast(t("common.error", { message: failure.message }), "danger"));

  const toggle = (fingerprint) => {
    const next = new Set(selected);
    next.has(fingerprint) ? next.delete(fingerprint) : next.add(fingerprint);
    setSelected(next);
  };
  const allShownSelected = visible.length > 0 && visible.every((f) => selected.has(f.fingerprint));
  const selectAll = () => {
    const next = new Set(selected);
    visible.forEach((f) => (allShownSelected ? next.delete(f.fingerprint) : next.add(f.fingerprint)));
    setSelected(next);
  };
  const plain = (value) => (value ? "select-plain set" : "select-plain");

  return html`
    <div class="toolbar">
      <div class="search">
        <${Icon} name="findings" />
        <input type="search" placeholder=${t("findings.searchPlaceholder")} aria-label=${t("common.search")}
          value=${filters.q} onInput=${(e) => setFilter({ q: e.target.value })} />
      </div>
      ${modelChosen ? html`<${Button} onClick=${askModel} title=${t("findings.askModelHelp")}>${t("findings.askModel")}</${Button}>` : null}
      <a class="btn btn-primary" href=${link("review")}>${t("findings.verify")}</a>
      <${Button} icon="download" onClick=${exportCsv} disabled=${!shown.length} title=${t("findings.exportHelp")}>${t("findings.export")}</${Button}>
    </div>

    <div class="box">
      <div class="box-header">
        <input type="checkbox" aria-label=${t("findings.selectAll")} checked=${allShownSelected}
          disabled=${!visible.length} onChange=${selectAll} />
        ${selected.size ? html`
          <strong>${t("findings.selected", { n: selected.size })}</strong>
          <div class="box-header-side">
            <select class="select-plain set" aria-label=${t("findings.markAs")} value=""
              onChange=${(e) => e.target.value && setStatus([...selected], e.target.value)}>
              <option value="">${t("findings.markAs")}</option>
              ${STATUSES.map((s) => html`<option value=${s}>${t("status." + s)}</option>`)}
            </select>
          </div>`
        : html`
          <a href=${link("findings", [], { ...params, status: "open", page: "" })}
            class=${group === "open" ? "state-link active" : "state-link"}>
            <${StatusIcon} status="new" /> ${t("findings.open", { n: t.number(inGroup("open")) })}</a>
          <a href=${link("findings", [], { ...params, status: "closed", page: "" })}
            class=${group === "closed" ? "state-link active" : "state-link"}>
            <${Icon} name="check" /> ${t("findings.closed", { n: t.number(inGroup("closed")) })}</a>
          <div class="box-header-side">
            <select class=${plain(STATUSES.includes(filters.status))} aria-label=${t("findings.status")}
              value=${STATUSES.includes(filters.status) ? filters.status : ""}
              onChange=${(e) => setFilter({ status: e.target.value || group || "all" })}>
              <option value="">${t("findings.status")}</option>
              ${[...GROUPS.open, ...GROUPS.closed].map((s) => html`<option value=${s}>${t("status." + s)}</option>`)}
            </select>
            <select class=${plain(filters.source)} aria-label=${t("findings.source")} value=${filters.source}
              onChange=${(e) => setFilter({ source: e.target.value })}>
              <option value="">${t("findings.source")}</option>
              ${sources.map((s) => html`<option value=${s}>${s}</option>`)}
            </select>
            <select class=${plain(filters.type)} aria-label=${t("findings.type")} value=${filters.type}
              onChange=${(e) => setFilter({ type: e.target.value })}>
              <option value="">${t("findings.type")}</option>
              ${types.map((rule) => html`<option value=${rule}>${t.rule(rule)}</option>`)}
            </select>
            <select class=${plain(filters.verdict)} aria-label=${t("findings.model")} value=${filters.verdict}
              onChange=${(e) => setFilter({ verdict: e.target.value })}>
              <option value="">${t("findings.model")}</option>
              ${["secret", "not_secret", "failed", "untriaged"].map((v) => html`<option value=${v}>${t("verdict." + v)}</option>`)}
            </select>
          </div>`}
      </div>

      ${!all.length ? html`<${Blankslate} title=${t("findings.emptyAll")}
          actions=${html`<a class="btn btn-primary" href=${link("sources", ["new"])}>${t("sources.add")}</a>`} />`
      : !shown.length ? html`<${Blankslate} title=${t("findings.empty")} />`
      : visible.map((f) => html`<div key=${f.fingerprint} class=${selected.has(f.fingerprint) ? "box-row selected" : "box-row"}>
          <input type="checkbox" aria-label=${f.path} checked=${selected.has(f.fingerprint)} onChange=${() => toggle(f.fingerprint)} />
          <${StatusIcon} status=${f.status} />
          <div class="row-main">
            <a class="row-title" href=${link("findings", [f.fingerprint], params)}>${t.rule(f.rule)}</a>
            <${StatusLabel} status=${f.status} />
            ${!f.kept ? html` <span class="label">${t("status.set_aside")}</span>` : null}
            <div class="row-meta">
              <span class="mono" title=${f.path}>${shortPath(f.path)}:${f.line}</span>
              <span class="sep"></span>${f.source}
              <span class="sep"></span>${t.day(f.scanned_at)}
              ${f.note ? html`<span class="sep"></span><span title=${f.note}>${t("findings.hasNote")}</span>` : null}
            </div>
          </div>
          <div class="row-side"><${VerdictLabel} verdict=${f.verdict} settled=${f.settled} /></div>
        </div>`)}

      ${all.length ? html`<div class="box-footer">
        ${t("findings.count", { shown: t.number(shown.length), total: t.number(all.length) })}
        ${setAside ? html`<span class="sep"></span><a href=${link("findings", [], { ...params, aside: filters.aside ? "" : "1", page: "" })}>
          ${filters.aside ? t("findings.setAsideHide") : t("findings.setAsideShow", { n: t.number(setAside) })}</a>` : null}
      </div>` : null}
    </div>

    ${pages > 1 ? html`<div class="pager">
      <${Button} kind="invisible" disabled=${page <= 1} onClick=${() => navigate(link("findings", [], { ...params, page: page - 1 }))}>${t("common.previous")}</${Button}>
      <span class="muted">${t("common.page", { page, pages })}</span>
      <${Button} kind="invisible" disabled=${page >= pages} onClick=${() => navigate(link("findings", [], { ...params, page: page + 1 }))}>${t("common.next")}</${Button}>
    </div>` : null}`;
}

function FindingPage({ fingerprint, params }) {
  const { t, version, toast } = useApp();
  const [all, setAll] = useState(null);
  const [error, setError] = useState(null);
  const [reveal, setReveal] = useState(false);
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);
  const load = () => {
    setError(null);
    api("findings").then((list) => {
      setAll(list);
      setNote(list.find((f) => f.fingerprint === fingerprint)?.note || "");
    }).catch(setError);
  };
  useEffect(load, [version, fingerprint]);

  const back = html`<a class="back" href=${link("findings", [], params)}><${Icon} name="back" /> ${t("nav.findings")}</a>`;
  if (error) return html`${back}<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!all) return html`<${Loading} />`;
  const finding = all.find((f) => f.fingerprint === fingerprint);
  if (!finding) return html`${back}<div class="box"><${Blankslate} title=${t("detail.gone")} /></div>`;
  const verdict = finding.verdict;
  const update = (changes) => setAll(all.map((f) => (f.fingerprint === fingerprint ? { ...f, ...changes } : f)));

  const setStatus = async (status) => {
    try {
      await post("findings/status", { fingerprints: [fingerprint], status });
      update({ status });
      toast(t("detail.statusSaved", { status: t("status." + status) }), "success");
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    }
  };
  const saveNote = async () => {
    setSaving(true);
    try {
      await post("findings/note", { fingerprint, note });
      update({ note });
      toast(t("detail.noteSaved"), "success");
    } catch (failure) {
      toast(t("common.error", { message: failure.message }), "danger");
    } finally {
      setSaving(false);
    }
  };
  const file = finding.path.split(/[\\/]/).pop();

  return html`${back}
    <h1 class="detail-title">${t.rule(finding.rule)} <span class="muted">${t("detail.in", { file })}</span></h1>
    <div class="detail-state">
      <span class=${`state state-${finding.status}`}><${StatusIcon} status=${finding.status} /> ${t("status." + finding.status)}</span>
      <span>${t("detail.foundIn")} <strong>${finding.source}</strong>, ${t.date(finding.scanned_at)}</span>
    </div>

    <div class="detail">
      <div>
        <div class="comment">
          <div class="comment-head">
            <span class="mono">${/^https?:\/\//.test(finding.path)
              ? html`<a href=${finding.path} target="_blank" rel="noopener noreferrer">${finding.path}</a>` : finding.path}<span class="muted"> · ${t("detail.line")} ${finding.line}</span></span>
            <span class="comment-side"><label class="check">
              <input type="checkbox" checked=${reveal} onChange=${(e) => setReveal(e.target.checked)} />
              ${t("common.showValues")}</label></span>
          </div>
          <${Context} finding=${finding} all=${all} reveal=${reveal} />
        </div>

        <div class="comment">
          <div class="comment-head">
            <strong>${finding.settled ? t("detail.settled") : t("detail.model")}</strong>
            <span class="comment-side"><${VerdictLabel} verdict=${verdict} settled=${finding.settled} /></span>
          </div>
          <div class="comment-body">
            ${finding.settled ? html`<p><${Rich} text=${t("settled." + finding.settled.by + "Text", { name: finding.settled.name })} /></p>`
              : verdict ? html`<p>${maskAll(verdict.reason || verdict.error || "", all, reveal)}</p>`
              : html`<p class="muted">${t("detail.notAsked")}</p>`}
            ${finding.settled ? null : html`<p class="field-help">${t("hint.detailModel")}</p>`}
          </div>
        </div>

        <div class="comment">
          <div class="comment-head"><label for="note"><strong>${t("detail.note")}</strong></label></div>
          <div class="comment-body">
            <textarea id="note" rows="3" placeholder=${t("detail.notePlaceholder")} value=${note}
              onInput=${(e) => setNote(e.target.value)}></textarea>
          </div>
          <div class="comment-foot">
            <${Button} kind="primary" busy=${saving} disabled=${note === (finding.note || "")} onClick=${saveNote}>${t("detail.saveNote")}</${Button}>
          </div>
        </div>
      </div>

      <aside>
        <div class="side-section">
          <span class="side-title">${t("detail.decide")}</span>
          <ul class="status-pick">
            ${STATUSES.map((s) => html`<li key=${s}><button type="button" aria-pressed=${finding.status === s}
              onClick=${() => finding.status !== s && setStatus(s)}>
              <${StatusIcon} status=${s} />
              <span><strong>${t("status." + s)}</strong><span class="muted">${t("status.help." + s)}</span></span>
            </button></li>`)}
          </ul>
        </div>
        <${People} finding=${finding} file=${file} />
        <div class="side-section">
          <span class="side-title">${t("findings.source")}</span>
          <a class="side-value" href=${link("findings", [], { source: finding.source, status: "all" })}>${finding.source}</a>
        </div>
        ${Object.entries(finding.about || {}).filter(([key]) => !PEOPLE.includes(key)).map(([key, value]) => html`
          <div key=${key} class="side-section">
            <span class="side-title">${t.about(key)}</span>
            <span class="side-value">${key.endsWith("_at") ? t.date(value) : value}</span>
          </div>`)}
        <div class="side-section">
          <span class="side-title">${t("detail.scan")}</span>
          <a class="side-value" href=${link("scans", [finding.scan])}>${t.date(finding.scanned_at)}</a>
        </div>
        <div class="side-section">
          <span class="side-title">${t("detail.rule")}</span>
          <span class="side-value mono">${finding.rule}</span>
        </div>
        <div class="side-section">
          <span class="side-title">${t("detail.prefilter")}</span>
          <span class="side-value">${finding.kept ? t("detail.kept")
            : finding.dropped_by === "house" ? t("detail.droppedByHouse", { name: finding.settled.name })
            : t("detail.droppedBy", { rule: finding.dropped_by })}</span>
        </div>
        <div class="side-section">
          <span class="side-title">${t("detail.fingerprint")}</span>
          <span class="side-value mono">${finding.fingerprint}</span>
          <p class="field-help"><${Rich} text=${t("detail.lineNote")} /></p>
        </div>
      </aside>
    </div>`;
}

// who made the file and who changed it last, as its source says, and a message to them in
// the mail client of whoever reads this: the tool itself sends nothing
const PEOPLE = ["created_by", "modified_by"];
const EMAIL = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g;

function People({ finding, file }) {
  const { t } = useApp();
  const people = PEOPLE.filter((key) => finding.about?.[key]);
  const emails = [...new Set(people.flatMap((key) => finding.about[key].match(EMAIL) || []))];
  const subject = t("warn.subject", { file });
  const body = t("warn.body", { path: finding.path, rule: t.rule(finding.rule), value: finding.masked });
  const mailto = `mailto:${emails.join(",")}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
  return html`<div class="side-section">
    <span class="side-title">${t("warn.people")}</span>
    ${people.length ? people.map((key) => html`<p key=${key} class="side-value">${finding.about[key]}
        <span class="muted"> · ${t.about(key)}</span></p>`)
      : html`<p class="side-value muted">${t("warn.nobody")}</p>`}
    <a class="btn btn-sm gap-top" href=${mailto}>${t("warn.button")}</a>
  </div>`;
}
