// the pieces every page is made of
import { html } from "../vendor/preact-htm.js";
import { maskAll, useApp } from "../lib/core.js";

// ---------- icons: 24px stroke paths, drawn with currentColor

const PATHS = {
  findings: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM21 21l-5-5",
  sources: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
  scans: "M4 6h16M4 12h16M4 18h10",
  models: "M9 3v2M15 3v2M9 19v2M15 19v2M3 9h2M3 15h2M19 9h2M19 15h2M7 5h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2zM10 10h4v4h-4z",
  docs: "M4 5a2 2 0 0 1 2-2h12v16H6a2 2 0 0 0-2 2zM4 5v16M8 7h6M8 11h6",
  folder: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
  share: "M4 5h16v6H4zM4 13h16v6H4zM8 8h.01M8 16h.01",
  archive: "M4 4h16v4H4zM5 8v11h14V8M10 12h4",
  code: "M8 8l-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14",
  cloud: "M7 18a5 5 0 0 1-.6-10A6 6 0 0 1 18 9a4.5 4.5 0 0 1-.5 9z",
  check: "M5 12l5 5L20 7",
  x: "M6 6l12 12M18 6L6 18",
  alert: "M12 9v4M12 17h.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z",
  info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v6M12 7.5h.01",
  download: "M12 4v12M6 10l6 6 6-6M4 20h16",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  lock: "M6 11h12v10H6zM8 11V7a4 4 0 0 1 8 0v4",
  back: "M15 6l-6 6 6 6",
  chevron: "M9 6l6 6-6 6",
  sun: "M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
  machine: "M3 5h18v11H3zM8 20h8M12 16v4",
};

export function Icon({ name, size = 16 }) {
  return html`<svg class="icon" width=${size} height=${size} viewBox="0 0 24 24" fill="none"
    stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"
    aria-hidden="true"><path d=${PATHS[name] || PATHS.alert} /></svg>`;
}

// a status as a circle with its mark: open, confirmed, fixed, accepted, not a secret
// functions, not shared elements: one element can't sit in two places at once
const STATUS_MARKS = {
  new: () => html`<circle cx="8" cy="8" r="1.6" fill="currentColor" stroke="none" />`,
  confirmed: () => html`<path d="M8 4.6v4.2M8 11.2v.1" />`,
  fixed: () => html`<path d="M5.2 8.2l2 2 3.6-3.8" />`,
  accepted: () => html`<path d="M5.2 8h5.6" />`,
  false_positive: () => html`<path d="M5.4 10.6l5.2-5.2" />`,
  sensitive: () => html`<path d="M8 5.6l2.4 2.4L8 10.4 5.6 8z" fill="currentColor" stroke="none" />`,
};

export function StatusIcon({ status, size = 16 }) {
  return html`<svg class=${`icon c-${status}`} width=${size} height=${size} viewBox="0 0 16 16" fill="none"
    stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true">
    <circle cx="8" cy="8" r="6.6" />${STATUS_MARKS[status]?.()}</svg>`;
}

// ---------- text with `code` and **bold**, built as elements: never innerHTML

export function Rich({ text }) {
  const parts = String(text ?? "").split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  return parts.map((part) => {
    if (part.startsWith("`") && part.endsWith("`") && part.length > 1) {
      return html`<code>${part.slice(1, -1)}</code>`;
    }
    if (part.startsWith("**") && part.endsWith("**") && part.length > 3) {
      return html`<strong>${part.slice(2, -2)}</strong>`;
    }
    return part;
  });
}

export function Button({ kind = "default", small, icon, children, busy, ...props }) {
  return html`<button ...${props} type=${props.type || "button"}
    class=${`btn${kind === "default" ? "" : " btn-" + kind}${small ? " btn-sm" : ""}`}
    disabled=${busy || props.disabled} aria-busy=${busy ? "true" : undefined}>
    ${busy ? html`<span class="spinner" aria-hidden="true"></span>` : icon ? html`<${Icon} name=${icon} />` : null}
    ${children}
  </button>`;
}

export function PageHead({ title, meta, children }) {
  return html`<div class="page-head">
    <div>
      <h1>${title}</h1>
      ${meta ? html`<p class="page-meta">${meta}</p>` : null}
    </div>
    ${children ? html`<div class="page-actions">${children}</div>` : null}
  </div>`;
}

const STATUS_LABEL = {
  new: "label-accent", confirmed: "label-danger", sensitive: "label-severe", fixed: "label-done",
  accepted: "label-attention", false_positive: "",
};

export function StatusLabel({ status }) {
  const { t } = useApp();
  return html`<span class=${`label ${STATUS_LABEL[status]}`} title=${t("status.help." + status)}>${t("status." + status)}</span>`;
}

const VERDICT_LABEL = { secret: "label-severe", not_secret: "label-success", failed: "label-attention" };

// what a finding is: settled without a model (a key's format, a label...), else the model's answer
export function VerdictLabel({ verdict, settled }) {
  const { t } = useApp();
  if (settled) {
    const by = t("settled." + settled.by) + (settled.name ? ` ${settled.name}` : "");
    return html`<span class=${`label ${VERDICT_LABEL[settled.verdict]}`} title=${t("settled.title")}>${t("verdict." + settled.verdict)} · ${by}</span>`;
  }
  if (!verdict) return html`<span class="muted">${t("verdict.untriaged")}</span>`;
  const kind = verdict.verdict || "failed";
  const confidence = verdict.confidence === null || verdict.confidence === undefined
    ? "" : ` · ${Math.round(verdict.confidence * 100)} %`;
  return html`<span class=${`label ${VERDICT_LABEL[kind]}`} title=${t("verdict.model")}>${t("verdict." + kind)}${confidence}</span>`;
}

export function Counter({ value }) {
  return html`<span class="counter">${value}</span>`;
}

// one message across the page: info, success, warn or danger
const FLASH_ICON = { info: "info", success: "check", warn: "alert", danger: "alert" };

export function Flash({ kind = "info", small, children, actions }) {
  return html`<div class=${`flash flash-${kind}${small ? " flash-sm" : ""}`} role=${kind === "danger" ? "alert" : undefined}>
    <${Icon} name=${FLASH_ICON[kind]} />
    <div class="flash-text">${children}</div>
    ${actions ? html`<div class="flash-actions">${actions}</div>` : null}
  </div>`;
}

export function Blankslate({ icon = "findings", title, children, actions }) {
  return html`<div class="blankslate">
    <${Icon} name=${icon} size=${24} />
    ${title ? html`<h2>${title}</h2>` : null}
    ${children ? html`<p>${children}</p>` : null}
    ${actions ? html`<div class="form-actions">${actions}</div>` : null}
  </div>`;
}

export function Loading() {
  const { t } = useApp();
  return html`<div class="loading"><span class="spinner" aria-hidden="true"></span>${t("common.loading")}</div>`;
}

export function ErrorNote({ error, onRetry }) {
  const { t } = useApp();
  return html`<${Flash} kind="danger"
    actions=${onRetry ? html`<${Button} small onClick=${onRetry}>${t("common.retry")}</${Button}>` : null}>
    ${t("common.error", { message: error.message || String(error) })}
  </${Flash}>`;
}

export function UnderlineNav({ tabs, current, onChange }) {
  return html`<nav class="underline-nav" role="tablist">
    ${tabs.map(([id, label, count]) => html`<button type="button" role="tab" key=${id}
      aria-selected=${id === current} class=${id === current ? "active" : ""}
      onClick=${() => onChange(id)}>${label}${count !== undefined ? html` <${Counter} value=${count} />` : null}</button>`)}
  </nav>`;
}

export function Field({ label, help, children, htmlFor }) {
  return html`<div class="field">
    ${label ? html`<label for=${htmlFor}>${label}</label>` : null}
    ${children}
    ${help ? html`<p class="field-help"><${Rich} text=${help} /></p>` : null}
  </div>`;
}

// the context of a finding, its value marked; hidden, every value of the list is masked
export function Context({ finding, all, reveal }) {
  const value = reveal ? finding.value : finding.masked;
  const parts = String(finding.context || "").split(finding.value);
  return html`<pre class="context">${parts.map((part, index) => html`${maskAll(part, all, reveal)}${index < parts.length - 1 ? html`<mark>${value}</mark>` : null}`)}</pre>`;
}
