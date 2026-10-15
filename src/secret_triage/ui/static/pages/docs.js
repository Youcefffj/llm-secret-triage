// the documentation tab: a list of articles, one shown at a time
import { html } from "../vendor/preact-htm.js";
import { useApp } from "../lib/core.js";
import { link } from "../lib/route.js";
import { ARTICLES } from "../content/docs.js";
import { Flash, Icon, Rich } from "../components/ui.js";

function Block({ block }) {
  const [kind, ...rest] = block;
  if (kind === "h") return html`<h2>${rest[0]}</h2>`;
  if (kind === "p") return html`<p><${Rich} text=${rest[0]} /></p>`;
  if (kind === "note") return html`<${Flash}><${Rich} text=${rest[0]} /></${Flash}>`;
  if (kind === "code") return html`<pre><code>${rest[0]}</code></pre>`;
  if (kind === "ul" || kind === "ol") {
    const items = rest[0].map((item, i) => html`<li key=${i}><${Rich} text=${item} /></li>`);
    return kind === "ul" ? html`<ul>${items}</ul>` : html`<ol>${items}</ol>`;
  }
  if (kind === "table") {
    const [header, rows] = rest;
    return html`<div class="table-wrap"><table class="table">
      <thead><tr>${header.map((cell, i) => html`<th key=${i}>${cell}</th>`)}</tr></thead>
      <tbody>${rows.map((row, i) => html`<tr key=${i}>${row.map((cell, j) => html`<td key=${j}><${Rich} text=${cell} /></td>`)}</tr>`)}</tbody>
    </table></div>`;
  }
  return null;
}

export function Docs({ route }) {
  const { t, lang } = useApp();
  const article = ARTICLES.find((a) => a.id === route.rest[0]) || ARTICLES[0];
  const text = article[lang] || article.en;
  const index = ARTICLES.indexOf(article);
  const next = ARTICLES[index + 1];

  return html`<div class="split">
    <nav class="side-nav" aria-label=${t("docs.title")}>
      ${ARTICLES.map((a) => html`<a key=${a.id} href=${link("docs", [a.id])}
        class=${a === article ? "active" : ""} aria-current=${a === article ? "page" : undefined}>
        ${(a[lang] || a.en).title}</a>`)}
    </nav>
    <article class="markdown">
      <h1>${text.title}</h1>
      ${text.blocks.map((block, i) => html`<${Block} key=${i} block=${block} />`)}
      ${next ? html`<a class="docs-next" href=${link("docs", [next.id])}>
        ${(next[lang] || next.en).title} <${Icon} name="chevron" /></a>` : null}
    </article>
  </div>`;
}
