// Searches the CVE list in the browser. Nothing typed here leaves the device.
const $ = (s) => document.querySelector(s);
const PAGE = 50;
let rows = [], limit = PAGE, from = "", ids = null;      // from: only CVEs on this vendor page. ids: only these, such as one release's

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Words match from their start, so "net" finds .NET but not "internet".
// ".net" means the product: .NET and ASP.NET, not somesite.net.
function matcher(word) {
  if (word === ".net") return /(^|[\s(/,"'])(asp|ado|vb)?\.net(?![a-z0-9])/;
  return new RegExp((/^[a-z0-9]/.test(word) ? "(^|[^a-z0-9])" : "") + esc(word));
}

const severityOf = (w) => (w.c == null && w.s ? w.s : severity(w.c));      // w.s: rated in words by GitHub, no score
const severity = (c) => (c == null ? "unscored" : c >= 9 ? "critical" : c >= 7 ? "high" : c >= 4 ? "medium" : c > 0 ? "low" : "none");
const day = (d) => new Date(d.length > 10 ? d + "Z" : d).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (text) n.textContent = text;
  if (cls) n.className = cls;
  return n;
}

// The labels live in the menu, so they are only written down once
const roleText = (hub, role) => $(`#hub option[value="${hub}/${role}"]`).textContent;

// With no role picked, a platform means the platform and its close connections, not the loose ones
function connected(w, hub, role) {
  const loose = $(`#hub optgroup[label="${hub}"]`).dataset.loose.split(" ");
  return (w.k || []).some((k) => k[0] === hub && (role ? k[1] === role : !loose.includes(k[1])));
}

function draw1(w, full) {
  const sev = severityOf(w), li = el("li", "", "vuln"), box = el("p", "", `score ${w.s ? "word " : ""}${sev}`), body = el("div"), meta = el("p", "", "meta");
  box.append(el("b", w.s ? "Rated" : w.c == null ? "?" : w.c.toFixed(1)), el("span", sev === "unscored" ? "Not scored" : sev[0].toUpperCase() + sev.slice(1)));
  const by = { nist: "NIST", cisa: "CISA", publisher: "the organisation that published the CVE", github: "GitHub" }[w.b];
  if (w.v) box.title = `CVSS ${w.v}${by ? `, scored by ${by}` : ""}`;
  else if (w.s) box.title = "Rated by GitHub";
  const a = el("a", w.i), h = el("h3", w.t || "");
  a.href = w.u ? `https://github.com/advisories/${w.u}` : `https://nvd.nist.gov/vuln/detail/${w.i}`;
  (w.t ? meta : h).append(a);
  if (w.p) meta.append(" ", el("span", `Published ${day(w.p)}`));
  if (w.a) meta.append(" ", el("span", `${w.l && !w.l.includes("CISA") ? "On the EU list" : "Confirmed exploited"} ${day(w.a)}`), " ", el("strong", w.r ? "Used in ransomware" : "Being exploited", "ransom"));
  // Show the whole description on a search, so you can see why it matched
  body.append(h, meta, el("p", full || w.x.length <= 260 ? w.x : w.x.slice(0, 260).replace(/\s\S*$/, "") + "…"));
  const fix = el("p", "", w.f ? "fix" : "fix none");
  if (w.f && w.f[0].startsWith("https://")) {
    const link = el("a", new URL(w.f[0]).hostname.replace(/^www\./, ""));
    link.href = w.f[0];
    fix.append(["Official advisory: ", "Official fix page: ", "Official code fix: "][w.f[1]], link);
  } else fix.textContent = "No official fix page listed yet";
  body.append(fix);
  if (w.g) {
    const [ghsa, names] = w.g, p = el("p", `${names.length > 1 ? "Packages" : "Package"}: ${names.slice(0, 4).join(", ")}${names.length > 4 ? ` and ${names.length - 4} more` : ""}. `, "conn");
    const link = el("a", "GitHub advisory");
    link.href = `https://github.com/advisories/${ghsa}`;
    p.append(link);
    body.append(p);
  }
  for (const [hub, role, name, why, source] of (w.k || []).filter((k) => k.length === 5)) {
    const p = el("p", "", "conn"), a = el("a", "Source");
    a.href = source;
    a.append(el("span", ` for how ${name} connects to ${hub}`, "sr"));
    p.append(el("strong", roleText(hub, role)), ` ${name}: ${why} `, a);
    body.append(p);
  }
  li.append(box, body);
  return li;
}

function draw() {
  const q = $("#q").value.trim(), tests = q.toLowerCase().split(/\s+/).filter(Boolean).map(matcher);
  const sev = $("#sev").value.split(" ").filter(Boolean), set = $("#set").value, [hub, role] = $("#hub").value.split("/");
  const systems = $("#os").value ? $("#os").selectedOptions[0].dataset.members.split(" ") : null;
  let found = rows.filter((w) => (!from || (w.f && w.f[0] === from)) && (!ids || ids.has(w.i)) && tests.every((t) => t.test(w.text)));
  if (q) found = [...found.filter((w) => w.a), ...found.filter((w) => !w.a)];   // exploited first
  const hits = found.filter((w) => (!sev.length || sev.includes(severityOf(w))) && (!set || (set === "ransomware" ? w.r : w.a))
    && (!hub || connected(w, hub, role)) && (!systems || (w.o || []).some((o) => systems.includes(o))));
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
  if (ids) {
    const b = el("button", "Show all CVEs");
    b.type = "button";
    b.addEventListener("click", () => { ids = null; change(); });
    note.append(el("p", `Only showing the ${ids.size === 1 ? "CVE" : `${ids.size.toLocaleString("en-GB")} CVEs`} one vendor release fixed.`), b);
  }
  // Searching a platform's name finds the platform. Offer what surrounds it too.
  const near = hub ? "" : [...document.querySelectorAll("#hub optgroup")].map((g) => g.label).find((n) => n.toLowerCase() === q.toLowerCase());
  const around = near ? rows.filter((w) => connected(w, near)).length : 0;
  if (around) {
    const b = el("button", `Show ${around.toLocaleString("en-GB")} CVEs in ${near} and what is close to it`);
    b.type = "button";
    b.addEventListener("click", () => { $("#q").value = ""; $("#hub").value = near; change(); });
    note.append(el("p", `Products that work closely with ${near} may not mention it by name.`), b);
  }
  if (!hits.length) note.append(el("p", `No CVEs match${q ? ` ${q}` : ""} here. Older ones that are not critical or exploited are only on the NVD.`));
  if (q && hidden) {
    const b = el("button", `Show ${hidden.toLocaleString("en-GB")} more hidden by your filters`);
    b.type = "button";
    b.addEventListener("click", () => { $("#sev").value = ""; $("#set").value = ""; $("#hub").value = ""; $("#os").value = ""; change(); });
    note.append(b);
  }
  note.hidden = !note.childNodes.length;
}

function change() {
  limit = PAGE;
  const q = $("#q").value.trim(), p = new URLSearchParams();
  if (from) p.set("from", from);
  if (ids) p.set("ids", [...ids].join(","));
  if (q) p.set("q", q);
  if ($("#hub").value) p.set("near", $("#hub").value);
  if ($("#os").value) p.set("os", $("#os").value);
  history.replaceState(null, "", String(p) ? `?${p}` : location.pathname);
  draw();
}

async function start() {
  const r = await fetch("cves.json");
  if (!r.ok) return;                       // the server-rendered list stays as it is
  rows = await r.json();
  for (const w of rows) w.text = [w.i, w.t, w.n, w.x, ...(w.g ? [w.g[0], ...w.g[1]] : [])].filter(Boolean).join(" ").toLowerCase();
  $("#q").value = new URLSearchParams(location.search).get("q") || "";
  const page = new URLSearchParams(location.search).get("from");
  if (rows.some((w) => w.f && w.f[0] === page)) from = page;
  const want = new Set((new URLSearchParams(location.search).get("ids") || "").split(",").filter((i) => /^(CVE-\d{4}-\d{4,}|GHSA(-[2-9cfghjmpqrvwx]{4}){3})$/.test(i)));
  if (rows.some((w) => want.has(w.i))) ids = want;
  const near = new URLSearchParams(location.search).get("near");
  if ([...$("#hub").options].some((o) => o.value === near)) $("#hub").value = near;
  const os = new URLSearchParams(location.search).get("os");
  if ([...$("#os").options].some((o) => o.value === os)) $("#os").value = os;
  $(".filter").hidden = false;
  $(".filter").addEventListener("submit", (e) => e.preventDefault());
  for (const id of ["#q", "#sev", "#set", "#os", "#hub"]) $(id).addEventListener("input", change);
  $("#more").addEventListener("click", () => { limit += PAGE; draw(); });
  draw();
}
start().catch(() => {});
if (Date.now() - Date.parse($("time").dateTime) > 12 * 3600e3) $("#stale").hidden = false;
