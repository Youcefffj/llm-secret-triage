// the one chart of the overview: a bar split by status, its legend clickable. Drawn in SVG
import { html } from "../vendor/preact-htm.js";
import { useApp } from "../lib/core.js";

export function StatusBar({ segments, label, onSelect }) {
  const { t } = useApp();
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  let offset = 0;
  return html`<div class="status-bar">
    <svg viewBox="0 0 100 8" preserveAspectRatio="none" role="img" aria-label=${label}>
      <rect class="bar-bg" width="100" height="8" />
      ${total ? segments.filter((s) => s.value).map((s) => {
        const width = (s.value / total) * 100;
        const part = html`<rect key=${s.key} class=${`fill-${s.key}`} x=${offset} width=${width} height="8">
          <title>${s.label}: ${s.value}</title></rect>`;
        offset += width;
        return part;
      }) : null}
    </svg>
    <ul class="status-legend">
      ${segments.map((s) => html`<li key=${s.key}>
        <button type="button" class="legend-item" disabled=${!onSelect || !s.value} onClick=${() => onSelect(s.key)}>
          <svg class="swatch" viewBox="0 0 8 8" aria-hidden="true"><circle class=${`fill-${s.key}`} cx="4" cy="4" r="4" /></svg>
          <strong>${s.label}</strong>
          <span class="muted">${t.number(s.value)}</span>
        </button></li>`)}
    </ul>
  </div>`;
}
