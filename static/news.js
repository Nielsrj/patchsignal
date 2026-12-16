// Searches the news archive in the browser. Nothing typed here leaves the device.
const $ = (s) => document.querySelector(s);
const PAGE = 50;
const state = { items: [], sources: {}, months: [], loaded: 0, limit: PAGE, failed: false };

// "M&S" becomes "mands", accents and punctuation go, so spelling variants still match
const norm = (s) => " " + s.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f'’]/g, "")
  .replace(/&/g, "and").replace(/[^a-z0-9]+/g, " ").trim() + " ";

// "quoted text" must match as a phrase, anything else matches word by word
function terms(q) {
  const out = [];
  const rest = q.replace(/["“]([^"”]+)["”]/g, (_, p) => { out.push(norm(p)); return " "; });
  return out.concat(norm(rest).trim().split(" ").filter(Boolean).map((w) => " " + w)).filter((w) => w.trim());
}

const day = (iso) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (text) n.textContent = text;
  if (cls) n.className = cls;
  return n;
}

function row(i) {
  const src = state.sources[i.s], li = el("li"), a = el("a", i.t);
  a.href = i.l.startsWith("https://") ? i.l : "#";
  li.append(a);
  if (i.x) li.append(el("p", i.x));
  const place = src.name.includes(`(${src.country})`) ? "" : ` (${src.country})`;
  li.append(el("span", `${src.name}${place}, ${day(i.d)}`));
  return li;
}

async function loadMonths(all) {
  while (state.loaded < (all ? state.months.length : Math.min(2, state.months.length))) {
    const m = state.months[state.loaded++];
    try {
      const r = await fetch(`news/${m}.json`);
      if (!r.ok) throw new Error(r.status);
      for (const i of await r.json()) if (state.sources[i.s]) state.items.push({ ...i, n: norm(`${i.t} ${i.x}`) });
    } catch { state.failed = true; }
    draw();
  }
}

function draw() {
  const q = $("#nq").value.trim(), country = $("#country").value, kind = $("#kind").value;
  const want = terms(q);
  const text = state.items.filter((i) => want.every((w) => i.n.includes(w)));
  const hits = text.filter((i) => (!country || state.sources[i.s].country === country) && (!kind || state.sources[i.s].kind === kind));
  $("#results").replaceChildren(...hits.slice(0, state.limit).map(row));
  $("#nmore").hidden = hits.length <= state.limit;
  const busy = q && state.loaded < state.months.length;
  $("#nshown").textContent = busy ? "Searching older news…" : `${hits.length.toLocaleString("en-GB")} ${hits.length === 1 ? "story" : "stories"}`
    + (state.failed ? ". Some months could not be loaded, so this search is incomplete." : "");

  const note = $("#nnone"), hidden = text.length - hits.length;
  note.replaceChildren();
  if (!busy && q && !hits.length) {
    note.append(el("p", `No reports matching ${q}${country ? ` in ${country} sources` : ""}. That does not mean nothing happened.`, "strong"),
      el("p", `This site only has headlines and short summaries collected since ${day($("#archive").dataset.started)}. Many attacks are never reported, or are reported without naming the organisation.`));
  }
  if (!busy && q && hidden > 0) {
    const b = el("button", `Show ${hidden} more from sources you have filtered out`);
    b.type = "button";
    b.addEventListener("click", () => { $("#country").value = ""; $("#kind").value = ""; remember(); draw(); });
    note.append(b);
  }
  note.hidden = !note.childNodes.length;
}

const remember = () => { try { localStorage.setItem("country", $("#country").value); } catch { /* private mode */ } };

async function start() {
  const r = await fetch("news/index.json");
  if (!r.ok) return;                       // the server-rendered list stays as it is
  const index = await r.json();
  state.sources = index.sources;
  state.months = index.months;
  try { $("#country").value = localStorage.getItem("country") || ""; } catch { /* private mode */ }
  if ($("#country").selectedIndex < 0) $("#country").value = "";
  $("#nq").value = new URLSearchParams(location.search).get("q") || "";
  $(".filter").hidden = false;
  $(".filter").addEventListener("submit", (e) => e.preventDefault());
  const change = () => {
    state.limit = PAGE;
    const q = $("#nq").value.trim();
    history.replaceState(null, "", q ? `?q=${encodeURIComponent(q)}` : location.pathname);
    remember();
    draw();
    if (q || $("#country").value || $("#kind").value) loadMonths(true);
  };
  for (const id of ["#nq", "#country", "#kind"]) $(id).addEventListener("input", change);
  $("#nmore").addEventListener("click", () => { state.limit += PAGE; draw(); loadMonths(true); });
  await loadMonths($("#nq").value || $("#country").value);
}
start().catch(() => {});
if (Date.now() - Date.parse($("time").dateTime) > 12 * 3600e3) $("#stale").hidden = false;
