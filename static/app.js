// Filtering only. The page is complete without this file.
const $ = (s) => document.querySelector(s);
const form = $(".filter");
if (form) {
  form.hidden = false;
  form.addEventListener("submit", (e) => e.preventDefault());
  const rows = [...document.querySelectorAll("#cves > li")].map((el) => ({
    el, sev: el.dataset.sev, text: el.textContent.toLowerCase(),
  }));
  const apply = () => {
    const words = $("#q").value.toLowerCase().split(/\s+/).filter(Boolean);
    const sev = $("#sev").value.split(" ").filter(Boolean);
    let n = 0;
    for (const r of rows) {
      const show = (!sev.length || sev.includes(r.sev)) && words.every((w) => r.text.includes(w));
      r.el.hidden = !show;
      n += show;
    }
    $("#shown").textContent = `Showing ${n.toLocaleString("en-GB")}`;
    $("#none").hidden = n > 0;
  };
  $("#q").addEventListener("input", apply);
  $("#sev").addEventListener("change", apply);
  apply();
}
const kinds = $(".kinds");
if (kinds) {
  kinds.hidden = false;
  const apply = () => {
    const k = kinds.querySelector(":checked").value;
    document.querySelectorAll(".news li[data-kind]").forEach((li) => {
      li.hidden = Boolean(k) && li.dataset.kind !== k;
    });
  };
  kinds.addEventListener("change", apply);
  apply();
}
// If the scheduled build dies, the page must say so rather than look current.
if (Date.now() - Date.parse($("time").dateTime) > 12 * 3600e3) $("#stale").hidden = false;
