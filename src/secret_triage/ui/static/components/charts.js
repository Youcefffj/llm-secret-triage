// charts drawn in SVG: a ring, horizontal bars, columns over time. No library
import { html } from "../vendor/preact-htm.js";
import { useApp } from "../lib/core.js";

// a ring split by share, the total in its middle, a legend beside it
export function Donut({ segments, total, label, onSelect }) {
  const { t } = useApp();
  const sum = segments.reduce((acc, s) => acc + s.value, 0);
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;
  const arcs = sum === 0 ? [] : segments.filter((s) => s.value > 0).map((s) => {
    const length = (s.value / sum) * circumference;
    const arc = html`<circle key=${s.key} class=${`arc ${s.tone}`} cx="60" cy="60" r=${radius}
      stroke-dasharray=${`${Math.max(length - 1.5, 0.5)} ${circumference}`}
      stroke-dashoffset=${-offset} transform="rotate(-90 60 60)">
      <title>${s.label}: ${s.value}</title></circle>`;
    offset += length;
    return arc;
  });
  return html`<div class="donut">
    <svg viewBox="0 0 120 120" role="img" aria-label=${label}>
      <circle class="arc-track" cx="60" cy="60" r=${radius} />
      ${arcs}
      <text x="60" y="58" class="donut-total">${t.number(total ?? sum)}</text>
      <text x="60" y="74" class="donut-caption">${label}</text>
    </svg>
    <ul class="legend">
      ${segments.map((s) => html`<li key=${s.key}>
        <button type="button" class="legend-item" disabled=${!onSelect} onClick=${() => onSelect && onSelect(s.key)}>
          <span class=${`swatch ${s.tone}`}></span>
          <span class="legend-label">${s.label}</span>
          <span class="legend-value">${t.number(s.value)}</span>
        </button></li>`)}
    </ul>
  </div>`;
}

// one row per item, its bar sized against the largest
export function Bars({ rows, onSelect, empty }) {
  const { t } = useApp();
  if (!rows.length) return html`<p class="chart-empty">${empty || t("dash.emptyChart")}</p>`;
  const top = Math.max(...rows.map((r) => r.value), 1);
  return html`<ul class="bars">
    ${rows.map((row) => html`<li key=${row.key}>
      <button type="button" class="bar-row" disabled=${!onSelect} onClick=${() => onSelect && onSelect(row.key)}
        title=${`${row.label}: ${row.value}`}>
        <span class="bar-label">${row.label}</span>
        <svg class="bar-track" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">
          <rect class="bar-bg" x="0" y="0" width="100" height="8" rx="4" />
          <rect class=${`bar-fill ${row.tone || ""}`} x="0" y="0" width=${Math.max((row.value / top) * 100, 1.5)} height="8" rx="4" />
        </svg>
        <span class="bar-value">${t.number(row.value)}${row.extra ? html`<span class="bar-extra"> / ${t.number(row.extra)}</span>` : null}</span>
      </button></li>`)}
  </ul>`;
}

// one column per point in time, the latest on the right
export function Columns({ points, label }) {
  const { t } = useApp();
  if (!points.length) return html`<p class="chart-empty">${t("dash.emptyChart")}</p>`;
  const shown = points.slice(-24);
  const top = Math.max(...shown.map((p) => p.value), 1);
  const width = 100 / shown.length;
  return html`<div class="columns">
    <svg viewBox="0 0 100 48" preserveAspectRatio="none" role="img" aria-label=${label}>
      ${[12, 24, 36].map((y) => html`<line key=${y} class="gridline" x1="0" x2="100" y1=${y} y2=${y} />`)}
      ${shown.map((p, i) => {
        const height = Math.max((p.value / top) * 44, p.value ? 1.5 : 0.4);
        return html`<rect key=${i} class="column" x=${i * width + width * 0.18} y=${48 - height}
          width=${width * 0.64} height=${height} rx="0.8">
          <title>${p.title}: ${p.value}</title></rect>`;
      })}
    </svg>
    <div class="columns-axis">
      <span>${shown[0].tick}</span>
      <span>${t.number(top)} max</span>
      <span>${shown[shown.length - 1].tick}</span>
    </div>
  </div>`;
}
