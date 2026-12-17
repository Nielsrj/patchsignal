// Searches the CVE list in the browser. Nothing typed here leaves the device.
const $ = (s) => document.querySelector(s);
const PAGE = 50;
let rows = [], limit = PAGE, from = "";      // from: show only CVEs on this vendor page

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Words match from their start, so "net" finds .NET but not "internet".
// ".net" means the product: .NET and ASP.NET, not somesite.net.
function matcher(word) {
  if (word === ".net") return /(^|[\s(/,"'])(asp|ado|vb)?\.net(?![a-z0-9])/;
  return new RegExp((/^[a-z0-9]/.test(word) ? "(^|[^a-z0-9])" : "") + esc(word));
}

const severity = (c) => (c == null ? "unscored" : c >= 9 ? "critical" : c >= 7 ? "high" : c >= 4 ? "medium" : c > 0 ? "low" : "none");
const day = (d) => new Date(d.length > 10 ? d + "Z" : d).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (text) n.textContent = text;
  if (cls) n.className = cls;
  return n;
}

function draw1(w, full) {
  const sev = severity(w.c), li = el("li", "", "vuln"), box = el("p", "", `score ${sev}`), body = el("div"), meta = el("p", "", "meta");
  box.append(el("b", w.c == null ? "?" : w.c.toFixed(1)), el("span", w.c == null ? "Not scored" : sev[0].toUpperCase() + sev.slice(1)));
  if (w.v) box.title = `CVSS ${w.v}`;
  const a = el("a", w.i), h = el("h3", w.t || "");
  a.href = `https://nvd.nist.gov/vuln/detail/${w.i}`;
  (w.t ? meta : h).append(a);
  if (w.p) meta.append(" ", el("span", `Published ${day(w.p)}`));
  if (w.a) meta.append(" ", el("span", `Confirmed exploited ${day(w.a)}`), " ", el("strong", w.r ? "Used in ransomware" : "Being exploited", "ransom"));
  // Show the whole description on a search, so you can see why it matched
  body.append(h, meta, el("p", full || w.x.length <= 260 ? w.x : w.x.slice(0, 260).replace(/\s\S*$/, "") + "…"));
  const fix = el("p", "", w.f ? "fix" : "fix none");
  if (w.f && w.f[0].startsWith("https://")) {
    const link = el("a", new URL(w.f[0]).hostname.replace(/^www\./, ""));
    link.href = w.f[0];
    fix.append(["Official advisory: ", "Official fix page: ", "Official code fix: "][w.f[1]], link);
  } else fix.textContent = "No official fix page listed yet";
  body.append(fix);
  li.append(box, body);
  return li;
}

function draw() {
  const q = $("#q").value.trim(), tests = q.toLowerCase().split(/\s+/).filter(Boolean).map(matcher);
  const sev = $("#sev").value.split(" ").filter(Boolean), set = $("#set").value;
  let found = rows.filter((w) => (!from || (w.f && w.f[0] === from)) && tests.every((t) => t.test(w.text)));
  if (q) found = [...found.filter((w) => w.a), ...found.filter((w) => !w.a)];   // exploited first
  const hits = found.filter((w) => (!sev.length || sev.includes(severity(w.c))) && (!set || (set === "ransomware" ? w.r : w.a)));
  $("#cves").replaceChildren(...hits.slice(0, limit).map((w) => draw1(w, Boolean(q))));
  $("#more").hidden = hits.length <= limit;
  const ex = hits.filter((w) => w.a).length;
  $("#shown").textContent = `${hits.length.toLocaleString("en-GB")} ${hits.length === 1 ? "CVE" : "CVEs"}${ex ? `, ${ex.toLocaleString("en-GB")} confirmed as exploited` : ""}`;
  const note = $("#none"), hidden = found.length - hits.length;
  note.replaceChildren();
  if (from) {
    const b = el("button", "Show all CVEs");
    b.type = "button";
    b.addEventListener("click", () => { from = ""; change(); });
    note.append(el("p", `Only showing CVEs that link to one page on ${new URL(from).hostname.replace(/^www\./, "")}.`), b);
  }
  if (!hits.length) note.append(el("p", `No CVEs match${q ? ` ${q}` : ""} here. Older ones that are not critical or exploited are only on the NVD.`));
  if (q && hidden) {
    const b = el("button", `Show ${hidden.toLocaleString("en-GB")} more hidden by your filters`);
    b.type = "button";
    b.addEventListener("click", () => { $("#sev").value = ""; $("#set").value = ""; draw(); });
    note.append(b);
  }
  note.hidden = !note.childNodes.length;
}

function change() {
  limit = PAGE;
  const q = $("#q").value.trim(), p = new URLSearchParams();
  if (from) p.set("from", from);
  if (q) p.set("q", q);
  history.replaceState(null, "", String(p) ? `?${p}` : location.pathname);
  draw();
}

async function start() {
  const r = await fetch("cves.json");
  if (!r.ok) return;                       // the server-rendered list stays as it is
  rows = await r.json();
  for (const w of rows) w.text = [w.i, w.t, w.n, w.x].filter(Boolean).join(" ").toLowerCase();
  $("#q").value = new URLSearchParams(location.search).get("q") || "";
  const page = new URLSearchParams(location.search).get("from");
  if (rows.some((w) => w.f && w.f[0] === page)) from = page;
  $(".filter").hidden = false;
  $(".filter").addEventListener("submit", (e) => e.preventDefault());
  for (const id of ["#q", "#sev", "#set"]) $(id).addEventListener("input", change);
  $("#more").addEventListener("click", () => { limit += PAGE; draw(); });
  draw();
}
start().catch(() => {});
if (Date.now() - Date.parse($("time").dateTime) > 12 * 3600e3) $("#stale").hidden = false;
