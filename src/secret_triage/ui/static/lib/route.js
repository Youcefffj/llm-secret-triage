// addresses inside the application: #/page/part?key=value
export function link(page, rest = [], params = {}) {
  const path = [page, ...rest].map(encodeURIComponent).join("/");
  const kept = Object.entries(params).filter(([, value]) => value !== "" && value !== undefined && value !== null);
  const search = new URLSearchParams(kept).toString();
  return `#/${path}${search ? "?" + search : ""}`;
}
