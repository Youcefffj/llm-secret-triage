// the application: the frame around the pages, the route, the job under way, the toasts
import { html, render, useCallback, useEffect, useMemo, useRef, useState } from "./vendor/preact-htm.js";
import { AppContext, api, browserLanguage, remember, translator, useApp } from "./lib/core.js";
import { Icon } from "./components/ui.js";
import { link } from "./lib/route.js";
import { Dashboard } from "./pages/dashboard.js";
import { Findings } from "./pages/findings.js";
import { Sources } from "./pages/sources.js";
import { Scans } from "./pages/scans.js";
import { Models } from "./pages/models.js";
import { Docs } from "./pages/docs.js";
import { Settings } from "./pages/settings.js";

const PAGES = {
  dashboard: Dashboard,
  findings: Findings,
  sources: Sources,
  scans: Scans,
  models: Models,
  docs: Docs,
  settings: Settings,
};
const NAV = [
  ["dashboard", "dashboard"],
  ["findings", "findings"],
  ["sources", "sources"],
  ["scans", "scans"],
  ["models", "models"],
  ["docs", "docs"],
  ["settings", "settings"],
];

// "#/findings/x?status=new" → { page: "findings", rest: ["x"], params: {status: "new"} }
function parse(hash) {
  const [path, search = ""] = hash.replace(/^#\/?/, "").split("?");
  const [page, ...rest] = path.split("/").map(decodeURIComponent);
  return {
    page: PAGES[page] ? page : "dashboard",
    rest,
    params: Object.fromEntries(new URLSearchParams(search)),
  };
}

function App() {
  const [route, setRoute] = useState(parse(location.hash));
  const [menuOpen, setMenuOpen] = useState(false);
  useEffect(() => {
    let page = parse(location.hash).page;
    const onChange = () => {
      const next = parse(location.hash);
      setRoute(next);
      setMenuOpen(false);
      // a new page starts at the top. a filter typed on the same page keeps its place
      if (next.page !== page) window.scrollTo(0, 0);
      page = next.page;
    };
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);

  const [lang, setLangState] = useState(remember("lang") || browserLanguage());
  const [theme, setThemeState] = useState(remember("theme") || "auto");
  const t = useMemo(() => translator(lang), [lang]);
  const words = useRef(t);
  words.current = t;
  const setLang = useCallback((value) => { remember("lang", value); setLangState(value); }, []);
  const setTheme = useCallback((value) => { remember("theme", value); setThemeState(value); }, []);
  useEffect(() => {
    document.documentElement.lang = lang;
    document.title = `${t("nav." + route.page)} · secret-triage`;
  }, [lang, route.page, t]);
  useEffect(() => {
    if (theme === "auto") delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = theme;
  }, [theme]);

  // a counter the pages read: bumped, they fetch again
  const [version, setVersion] = useState(0);
  const bump = useCallback(() => setVersion((v) => v + 1), []);

  const [toasts, setToasts] = useState([]);
  const toast = useCallback((text, kind = "info", action = null) => {
    const id = Math.random().toString(36).slice(2);
    setToasts((all) => [...all.slice(-3), { id, text, kind, action }]);
    setTimeout(() => setToasts((all) => all.filter((item) => item.id !== id)), kind === "danger" ? 9000 : 5000);
  }, []);

  // the job under way, polled while it runs. its end is shown only if this page saw it run
  const [job, setJob] = useState(null);
  const watching = useRef(false);
  const timer = useRef(null);
  const poll = useCallback(async () => {
    let current;
    try { current = await api("job"); } catch { return; }
    setJob(current);
    if (current && current.state === "running") {
      watching.current = true;
      if (!timer.current) timer.current = setInterval(poll, 1000);
      return;
    }
    clearInterval(timer.current);
    timer.current = null;
    if (!watching.current || !current) return;
    watching.current = false;
    bump();
    const say = words.current;
    if (current.state === "failed") {
      toast(say("job.failed", { message: current.message }), "danger");
    } else {
      toast(
        say(current.kind === "scan" ? "job.scanDone" : "job.triageDone", { label: current.label }),
        "success",
        { label: say("job.see"), href: link("findings") },
      );
    }
  }, [bump, toast]);
  const watchJob = useCallback(() => { watching.current = true; poll(); }, [poll]);
  useEffect(() => { poll(); return () => clearInterval(timer.current); }, [poll]);

  const navigate = useCallback((hash) => { location.hash = hash; }, []);
  const context = { t, lang, setLang, theme, setTheme, version, bump, job, watchJob, toast, navigate };
  const Page = PAGES[route.page];

  return html`<${AppContext.Provider} value=${context}>
    <div class=${menuOpen ? "app menu-open" : "app"}>
      <aside class="sidebar">
        <a class="brand" href=${link("dashboard")}>
          <span class="brand-mark"><${Icon} name="lock" size=${16} /></span>
          <span class="brand-text">secret-triage<small>${t("app.tagline")}</small></span>
        </a>
        <nav class="nav">
          ${NAV.map(([page, icon]) => html`<a key=${page} href=${link(page)}
            class=${route.page === page ? "nav-link active" : "nav-link"}
            aria-current=${route.page === page ? "page" : undefined}>
            <${Icon} name=${icon} /><span>${t("nav." + page)}</span></a>`)}
        </nav>
        <div class="sidebar-foot">
          <button type="button" class="nav-link" onClick=${() => setLang(lang === "fr" ? "en" : "fr")}>
            <${Icon} name="globe" /><span>${t("lang.switch")}</span></button>
          <button type="button" class="nav-link"
            onClick=${() => setTheme(theme === "auto" ? "dark" : theme === "dark" ? "light" : "auto")}>
            <${Icon} name=${theme === "light" ? "sun" : "moon"} /><span>${t("theme." + theme)}</span></button>
        </div>
      </aside>
      <div class="shade" onClick=${() => setMenuOpen(false)}></div>
      <div class="main">
        <div class="topbar">
          <button type="button" class="icon-btn menu-btn" aria-label="Menu" onClick=${() => setMenuOpen(!menuOpen)}>
            <${Icon} name="menu" /></button>
          <span class="topbar-title">${t("nav." + route.page)}</span>
          <${JobIndicator} job=${job} />
        </div>
        <main class="content" id="content">
          <${Page} route=${route} key=${route.page} />
        </main>
      </div>
      <div class="toasts" aria-live="polite">
        ${toasts.map((item) => html`<div key=${item.id} class=${`toast toast-${item.kind}`} role="status">
          <span>${item.text}</span>
          ${item.action ? html`<a href=${item.action.href}>${item.action.label}</a>` : null}
        </div>`)}
      </div>
    </div>
  </${AppContext.Provider}>`;
}

function JobIndicator({ job }) {
  const { t } = useApp();
  if (!job || job.state !== "running") return html`<span class="job-idle"></span>`;
  const share = job.total ? Math.round((100 * job.done) / job.total) : null;
  return html`<div class="job-indicator" role="status">
    <span class="spinner" aria-hidden="true"></span>
    <span class="job-text">${t("job." + job.kind, { label: job.label, done: t.number(job.done), total: job.total ?? "…" })}</span>
    ${share !== null ? html`<svg class="job-bar" viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true">
      <rect class="bar-bg" width="100" height="4" rx="2" /><rect class="bar-fill" width=${share} height="4" rx="2" /></svg>` : null}
  </div>`;
}

render(html`<${App} />`, document.getElementById("root"));
