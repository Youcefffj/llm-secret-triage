// the one chart of the overview: a bar split by status, its legend clickable. Drawn in SVG
import { html } from "../vendor/preact-htm.js";
import { useApp } from "../lib/core.js";

export function StatusBar({ segments, label, onSelect }) {
  const { t } = useApp();
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  let offset = 0;
  return html`<div class="status-bar">
    <svg viewBox="0 0 100 6" preserveAspectRatio="none" role="img" aria-label=${label}>
      <rect class="bar-bg" width="100" height="6" rx="1.5" />
      ${total ? segments.filter((s) => s.value).map((s) => {
        const width = (s.value / total) * 100;
        const part = html`<rect key=${s.key} class=${`fill-${s.key}`} x=${offset} width=${width} height="6">
          <title>${s.label}: ${s.value}</title></rect>`;
        offset += width;
        return part;
      }) : null}
    </svg>
    <ul class="status-legend">
      ${segments.map((s) => html`<li key=${s.key}>
        <button type="button" class="legend-item" disabled=${!onSelect || !s.value} onClick=${() => onSelect(s.key)}>
          <span class=${`swatch fill-${s.key}`}></span>
          <span>${s.label}</span>
          <strong>${t.number(s.value)}</strong>
        </button></li>`)}
    </ul>
  </div>`;
}
