// what every page needs: the API, the words, dates and numbers in the reader's language
import { createContext, useContext } from "../vendor/preact-htm.js";
import { RULE_NAMES, STRINGS } from "./strings.js";

// ---------- the token: from the first address only, then kept for this tab

const query = new URLSearchParams(location.search);
let token = query.get("token");
if (token) {
  try { sessionStorage.setItem("token", token); } catch { /* kept in memory */ }
  history.replaceState(null, "", location.pathname + location.hash);
} else {
  try { token = sessionStorage.getItem("token"); } catch { token = null; }
}

export class ApiError extends Error {}

export async function api(path, { method = "GET", body } = {}) {
  const response = await fetch("/api/" + path, {
    method,
    headers: { "X-Token": token || "", "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) {
    let message = response.statusText;
    try { message = (await response.json()).error || message; } catch { /* not JSON */ }
    throw new ApiError(message);
  }
  const type = response.headers.get("Content-Type") || "";
  return type.startsWith("application/json") ? response.json() : response.blob();
}

export const post = (path, body = {}) => api(path, { method: "POST", body });

export function download(blob, name) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

// ---------- browser storage: optional, the page works without it

export function remember(key, value) {
  try {
    if (value === undefined) return localStorage.getItem(key);
    localStorage.setItem(key, value);
  } catch {
    return null;
  }
  return value;
}

// ---------- words

export function browserLanguage() {
  return (navigator.language || "").toLowerCase().startsWith("fr") ? "fr" : "en";
}

export function translator(lang) {
  const words = STRINGS[lang] || STRINGS.en;
  const rules = RULE_NAMES[lang] || RULE_NAMES.en;
  // one or several: French counts 0 and 1 as one, English only 1
  const single = (n) => {
    const value = Number(String(n).replace(/[^\d-]/g, ""));
    return lang === "fr" ? Math.abs(value) < 2 : value === 1;
  };
  const t = (key, params = {}) => {
    if (params.n !== undefined && single(params.n) && (words[key + ".one"] ?? STRINGS.en[key + ".one"])) key += ".one";
    const text = words[key] ?? STRINGS.en[key] ?? key;
    return text.replace(/\{(\w+)\}/g, (_, name) => String(params[name] ?? ""));
  };
  t.lang = lang;
  t.rule = (id) => rules[id] || id.replace(/[-_]+/g, " ").replace(/^\w/, (c) => c.toUpperCase());
  // what a source knows about a file: known keys named, any other shown as it is
  t.about = (key) => words["about." + key] ?? STRINGS.en["about." + key] ?? key;
  t.date = (iso) => {
    if (!iso) return "";
    const date = new Date(iso);
    return isNaN(date) ? iso : date.toLocaleString(lang === "fr" ? "fr-FR" : "en-GB", {
      dateStyle: "medium", timeStyle: "short",
    });
  };
  t.day = (iso) => {
    const date = new Date(iso);
    return isNaN(date) ? "" : date.toLocaleDateString(lang === "fr" ? "fr-FR" : "en-GB", {
      day: "numeric", month: "short",
    });
  };
  t.number = (value) => value === null || value === undefined
    ? "—"
    : Number(value).toLocaleString(lang === "fr" ? "fr-FR" : "en-GB");
  t.duration = (seconds) => {
    if (seconds === null || seconds === undefined || isNaN(seconds)) return "—";
    const whole = Math.round(seconds);
    if (whole < 60) return `${whole} s`;
    const minutes = Math.floor(whole / 60);
    if (minutes < 60) return `${minutes} min ${String(whole % 60).padStart(2, "0")} s`;
    return `${Math.floor(minutes / 60)} h ${String(minutes % 60).padStart(2, "0")}`;
  };
  return t;
}

// ---------- what the pages share: the words, a refresh counter, the job, the toasts

export const AppContext = createContext(null);
export const useApp = () => useContext(AppContext);

// the context with a value masked: every value of the list masked, unless shown
export function maskAll(text, findings, reveal) {
  if (reveal || !text) return text;
  const values = findings.filter((f) => f.value).sort((a, b) => b.value.length - a.value.length);
  for (const finding of values) text = text.split(finding.value).join(finding.masked);
  return text;
}

export function secondsBetween(start, end) {
  const a = new Date(start);
  const b = new Date(end);
  return isNaN(a) || isNaN(b) ? null : (b - a) / 1000;
}
