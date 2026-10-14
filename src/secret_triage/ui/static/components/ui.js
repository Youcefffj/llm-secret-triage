// the pieces every page is made of
import { html, useEffect, useRef } from "../vendor/preact-htm.js";
import { maskAll, useApp } from "../lib/core.js";

// ---------- icons: 24px stroke paths, drawn with currentColor

const PATHS = {
  dashboard: "M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-4H4zM14 7h6V4h-6z",
  findings: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM21 21l-5-5M11 8v3M11 14h.01",
  sources: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
  scans: "M4 6h16M4 12h16M4 18h10",
  models: "M9 3v2M15 3v2M9 19v2M15 19v2M3 9h2M3 15h2M19 9h2M19 15h2M7 5h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2zM10 10h4v4h-4z",
  docs: "M4 5a2 2 0 0 1 2-2h12v16H6a2 2 0 0 0-2 2zM4 5v16M8 7h6M8 11h6",
  settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z",
  folder: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
  share: "M4 5h16v6H4zM4 13h16v6H4zM8 8h.01M8 16h.01",
  archive: "M4 4h16v4H4zM5 8v11h14V8M10 12h4",
  play: "M7 4l12 8-12 8z",
  check: "M5 12l5 5L20 7",
  x: "M6 6l12 12M18 6L6 18",
  alert: "M12 9v4M12 17h.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z",
  refresh: "M21 12a9 9 0 1 1-3-6.7L21 8M21 3v5h-5",
  download: "M12 4v12M6 10l6 6 6-6M4 20h16",
  plus: "M12 5v14M5 12h14",
  trash: "M4 7h16M10 11v6M14 11v6M5 7l1 13h12l1-13M9 7V4h6v3",
  edit: "M4 20h4L19 9l-4-4L4 16zM14 6l4 4",
  verdict: "M9 11l3 3 8-8M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h9",
  cloud: "M7 18a5 5 0 0 1-.6-10A6 6 0 0 1 18 9a4.5 4.5 0 0 1-.5 9z",
  info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v6M12 7.5h.01",
  eye: "M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
  lock: "M6 11h12v10H6zM8 11V7a4 4 0 0 1 8 0v4",
  chevron: "M9 6l6 6-6 6",
  back: "M15 6l-6 6 6 6",
  globe: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18",
  moon: "M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z",
  sun: "M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
  menu: "M4 6h16M4 12h16M4 18h16",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  note: "M5 4h14v16H5zM9 8h6M9 12h6M9 16h3",
  code: "M8 8l-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14",
};

export function Icon({ name, size = 18 }) {
  return html`<svg class="icon" width=${size} height=${size} viewBox="0 0 24 24" fill="none"
    stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"
    aria-hidden="true"><path d=${PATHS[name] || PATHS.alert} /></svg>`;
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

export function Button({ kind = "secondary", icon, children, busy, ...props }) {
  return html`<button ...${props} type=${props.type || "button"} class=${`btn btn-${kind}`}
    disabled=${busy || props.disabled} aria-busy=${busy ? "true" : undefined}>
    ${busy ? html`<span class="spinner" aria-hidden="true"></span>` : icon ? html`<${Icon} name=${icon} size=${16} />` : null}
    ${children ? html`<span>${children}</span>` : null}
  </button>`;
}

export function PageHeader({ title, subtitle, children }) {
  return html`<header class="page-header">
    <div>
      <h1>${title}</h1>
      ${subtitle ? html`<p class="page-subtitle">${subtitle}</p>` : null}
    </div>
    ${children ? html`<div class="page-actions">${children}</div>` : null}
  </header>`;
}

export function Card({ title, actions, children, className = "", padded = true }) {
  return html`<section class=${`card ${className}`}>
    ${title || actions ? html`<div class="card-head">
      ${title ? html`<h2>${title}</h2>` : html`<span></span>`}
      ${actions || null}
    </div>` : null}
    <div class=${padded ? "card-body" : ""}>${children}</div>
  </section>`;
}

export function Stat({ label, value, hint, tone = "", onClick }) {
  const body = html`
    <span class="stat-label">${label}</span>
    <span class=${`stat-value ${tone}`}>${value}</span>
    ${hint ? html`<span class="stat-hint">${hint}</span>` : null}`;
  return onClick
    ? html`<button type="button" class="stat stat-link" onClick=${onClick}>${body}</button>`
    : html`<div class="stat">${body}</div>`;
}

export function StatusBadge({ status }) {
  const { t } = useApp();
  return html`<span class=${`badge status-${status}`} title=${t("status.help." + status)}>
    <span class="dot"></span>${t("status." + status)}</span>`;
}

export function VerdictBadge({ verdict }) {
  const { t } = useApp();
  if (!verdict) return html`<span class="badge verdict-untriaged">${t("verdict.untriaged")}</span>`;
  const kind = verdict.verdict || "failed";
  const confidence = verdict.confidence === null || verdict.confidence === undefined
    ? "" : ` · ${Math.round(verdict.confidence * 100)} %`;
  return html`<span class=${`badge verdict-${kind}`}>${t("verdict." + kind)}${confidence}</span>`;
}

export function Empty({ icon = "findings", title, children, action }) {
  return html`<div class="empty">
    <div class="empty-icon"><${Icon} name=${icon} size=${28} /></div>
    ${title ? html`<p class="empty-title">${title}</p>` : null}
    ${children ? html`<p class="empty-text">${children}</p>` : null}
    ${action || null}
  </div>`;
}

export function Loading() {
  const { t } = useApp();
  return html`<div class="loading"><span class="spinner" aria-hidden="true"></span>${t("common.loading")}</div>`;
}

export function ErrorNote({ error, onRetry }) {
  const { t } = useApp();
  return html`<div class="callout callout-danger" role="alert">
    <${Icon} name="alert" />
    <span>${t("common.error", { message: error.message || String(error) })}</span>
    ${onRetry ? html`<${Button} kind="ghost" icon="refresh" onClick=${onRetry}>${t("common.retry")}</${Button}>` : null}
  </div>`;
}

export function Tabs({ tabs, current, onChange }) {
  return html`<div class="tabs" role="tablist">
    ${tabs.map(([id, label, count]) => html`<button type="button" role="tab" key=${id}
      aria-selected=${id === current} class=${id === current ? "tab active" : "tab"}
      onClick=${() => onChange(id)}>${label}${count !== undefined ? html`<span class="tab-count">${count}</span>` : null}</button>`)}
  </div>`;
}

// a panel over the page, from the right. Escape or the shade closes it
export function Drawer({ title, onClose, children, footer, wide }) {
  const panel = useRef(null);
  useEffect(() => {
    const onKey = (event) => { if (event.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    panel.current?.focus();
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  const { t } = useApp();
  return html`<div class="overlay" onClick=${(e) => { if (e.target === e.currentTarget) onClose(); }}>
    <aside class=${wide ? "drawer drawer-wide" : "drawer"} role="dialog" aria-modal="true"
      aria-label=${title} tabindex="-1" ref=${panel}>
      <header class="drawer-head">
        <h2>${title}</h2>
        <button type="button" class="icon-btn" onClick=${onClose} aria-label=${t("common.close")}>
          <${Icon} name="x" /></button>
      </header>
      <div class="drawer-body">${children}</div>
      ${footer ? html`<footer class="drawer-foot">${footer}</footer>` : null}
    </aside>
  </div>`;
}

export function Field({ label, help, children, htmlFor }) {
  return html`<div class="field">
    ${label ? html`<label for=${htmlFor}>${label}</label>` : null}
    ${children}
    ${help ? html`<p class="field-help"><${Rich} text=${help} /></p>` : null}
  </div>`;
}

// one sentence under a title: what this is, or what to do with it
export function Hint({ children }) {
  return html`<p class="hint"><${Icon} name="info" size=${14} /><span>${children}</span></p>`;
}

export function Callout({ kind = "info", icon = "alert", children }) {
  return html`<div class=${`callout callout-${kind}`}><${Icon} name=${icon} /><div>${children}</div></div>`;
}

// the context of a finding, its value marked; hidden, every value of the list is masked
export function Context({ finding, all, reveal }) {
  const value = reveal ? finding.value : finding.masked;
  const parts = String(finding.context || "").split(finding.value);
  return html`<pre class="context">${parts.map((part, index) => html`${maskAll(part, all, reveal)}${index < parts.length - 1 ? html`<mark>${value}</mark>` : null}`)}</pre>`;
}
