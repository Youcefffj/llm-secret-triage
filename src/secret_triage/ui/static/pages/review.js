// verify: one value at a time, shown in clear, two answers. An answer holds for every file the
// value is in, and the next one comes up
import { html, useEffect, useMemo, useRef, useState } from "../vendor/preact-htm.js";
import { api, post, useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import { Blankslate, Button, Context, ErrorNote, Loading, UnderlineNav, VerdictLabel } from "../components/ui.js";
import { shortPath, sortFindings, verdictOf } from "./findings.js";

// what each tab holds: what was called a secret, or the rest, to check the model's no's
const TABS = {
  flagged: (f) => verdictOf(f) === "secret",
  rest: (f) => verdictOf(f) !== "secret",
};
// either language's letter works: V/Y yes, F/N no, S sensitive, P pass
const KEYS = { v: "confirmed", y: "confirmed", s: "sensitive", f: "false_positive", n: "false_positive", p: "skip" };

// the new findings a tab holds, one group per value, the surest first
function groups(all, tab) {
  const byValue = new Map();
  for (const f of sortFindings(all.filter((f) => f.kept && f.status === "new" && TABS[tab](f)))) {
    if (!byValue.has(f.value)) byValue.set(f.value, []);
    byValue.get(f.value).push(f);
  }
  return [...byValue.values()];
}

export function Review({ route }) {
  const { t, navigate, toast, bump } = useApp();
  const tab = TABS[route.params.tab] ? route.params.tab : "flagged";
  const [all, setAll] = useState(null);
  const [error, setError] = useState(null);
  const [skipped, setSkipped] = useState(new Set());
  const [history, setHistory] = useState([]);  // { value, fingerprints, status }, latest last
  const [focus, setFocus] = useState(null);    // the value to show first: the one taken back

  const load = () => { setError(null); api("findings").then(setAll).catch(setError); };
  useEffect(load, []);
  useEffect(() => bump, []);  // leaving: the counter in the header counts again

  const queue = useMemo(() => (all ? groups(all, tab) : []), [all, tab]);
  const counts = useMemo(() => (all ? Object.keys(TABS).map((name) => [name, groups(all, name).length]) : []), [all]);
  // another tab, another round: what was skipped or decided in this one stays behind
  useEffect(() => { setSkipped(new Set()); setHistory([]); setFocus(null); }, [tab]);
  const waiting = queue.filter((group) => !skipped.has(group[0].value));
  const current = waiting.find((group) => group[0].value === focus) || waiting[0];

  const setStatus = (fingerprints, status) =>
    setAll((list) => list.map((f) => (fingerprints.includes(f.fingerprint) ? { ...f, status } : f)));
  // sent one after the other: an answer taken back right away lands after the answer
  const sending = useRef(Promise.resolve());
  const save = (fingerprints, status, undo) => {
    sending.current = sending.current.then(() => post("findings/status", { fingerprints, status })).catch((failure) => {
      undo();
      toast(t("common.error", { message: failure.message }), "danger");
    });
  };

  const decide = (status) => {
    if (!current) return;
    const value = current[0].value;
    const fingerprints = current.map((f) => f.fingerprint);
    setFocus(null);
    setHistory((h) => [...h, { value, fingerprints, status }]);
    if (status === "skip") {
      setSkipped((s) => new Set(s).add(value));
      return;
    }
    setStatus(fingerprints, status);
    save(fingerprints, status, () => setStatus(fingerprints, "new"));
  };
  const undo = () => {
    const last = history.at(-1);
    if (!last) return;
    setHistory((h) => h.slice(0, -1));
    setSkipped((s) => { const next = new Set(s); next.delete(last.value); return next; });
    setFocus(last.value);
    if (last.status === "skip") return;
    setStatus(last.fingerprints, "new");
    save(last.fingerprints, "new", () => setStatus(last.fingerprints, last.status));
  };

  useEffect(() => {
    const onKey = (event) => {
      if (event.metaKey || event.ctrlKey || event.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName)) return;
      if (event.key === "Backspace") { event.preventDefault(); undo(); return; }
      const answer = KEYS[event.key.toLowerCase()];
      if (answer) { event.preventDefault(); decide(answer); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  if (error) return html`<${ErrorNote} error=${error} onRetry=${load} />`;
  if (!all) return html`<${Loading} />`;

  const tabs = html`<${UnderlineNav} current=${tab}
    tabs=${counts.map(([name, n]) => [name, t("review." + name), t.number(n)])}
    onChange=${(name) => navigate(link("review", [], { tab: name }))} />`;
  const decided = history.filter((step) => step.status !== "skip");
  const share = queue.length + decided.length ? (100 * decided.length) / (queue.length + decided.length) : 100;

  return html`<div class="review">
    <h1 class="review-title">${t("review.title")}</h1>
    <p class="muted">${t("review.intro")}</p>
    ${tabs}
    ${current ? html`
      <div class="review-progress">
        <svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">
          <rect class="bar-bg" width="100" height="6" rx="3" /><rect class="bar-fill" width=${share} height="6" rx="3" /></svg>
        <span>${t("review.left", { n: t.number(waiting.length) })}</span>
      </div>
      <${Card} group=${current} decide=${decide} undo=${undo} canUndo=${history.length > 0} />`
    : html`<div class="box"><${Blankslate} icon="check" title=${t("review.doneTitle")}
        actions=${html`
          ${skipped.size ? html`<${Button} kind="primary" onClick=${() => setSkipped(new Set())}>${t("review.again", { n: skipped.size })}</${Button}>` : null}
          ${history.length ? html`<${Button} onClick=${undo}>${t("review.undo")}</${Button}>` : null}
          <a class="btn" href=${link("findings", [], { status: "confirmed" })}>${t("review.seeConfirmed")}</a>`}>
        ${decided.length ? t("review.doneText", {
          yes: t.number(decided.filter((step) => step.status === "confirmed").length),
          sensitive: t.number(decided.filter((step) => step.status === "sensitive").length),
          no: t.number(decided.filter((step) => step.status === "false_positive").length),
        }) : null}
      </${Blankslate}></div>`}
  </div>`;
}

function Card({ group, decide, undo, canUndo }) {
  const { t } = useApp();
  const [first] = group;
  const key = (name) => html` <kbd>${t("review.key." + name)}</kbd>`;
  return html`<div class="box review-card">
    <div class="review-value">
      <span class="muted">${t("review.value")}</span>
      <code class="review-secret">${first.value}</code>
    </div>

    <div class="review-actions">
      <${Button} kind="danger-solid" onClick=${() => decide("confirmed")}>${t("review.yes")}${key("yes")}</${Button}>
      <${Button} kind="severe-solid" onClick=${() => decide("sensitive")} title=${t("status.help.sensitive")}>${t("review.sensitive")}${key("sensitive")}</${Button}>
      <${Button} kind="success-solid" onClick=${() => decide("false_positive")}>${t("review.no")}${key("no")}</${Button}>
      <div class="review-more">
        <${Button} kind="invisible" onClick=${() => decide("skip")}>${t("review.skip")}${key("skip")}</${Button}>
        <${Button} kind="invisible" disabled=${!canUndo} onClick=${undo}>${t("review.undo")}${key("undo")}</${Button}>
      </div>
    </div>

    <div class="review-section">
      <span class="side-title">${t("review.why")}</span>
      <p><${VerdictLabel} verdict=${first.verdict} settled=${first.settled} />
        ${first.verdict && !first.settled && first.verdict.reason ? html` <span class="muted">${first.verdict.reason}</span>` : null}</p>
    </div>

    <div class="review-section">
      <span class="side-title">${t("review.files", { n: group.length })}</span>
      <ul class="review-files">
        ${group.map((f) => html`<li key=${f.fingerprint}>
          <a class="mono" href=${link("findings", [f.fingerprint])} title=${f.path}>${shortPath(f.path)}:${f.line}</a></li>`)}
      </ul>
    </div>
    <${Context} finding=${first} all=${[]} reveal=${true} />
  </div>`;
}
