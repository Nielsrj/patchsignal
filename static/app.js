// If the scheduled build dies, the page must say so rather than look current.
if (Date.now() - Date.parse(document.querySelector("time").dateTime) > 12 * 3600e3) document.querySelector("#stale").hidden = false;

// "Copy prompt" buttons on the API page. Hidden until the script runs, since the text can be copied by hand anyway.
for (const b of document.querySelectorAll("[data-copy]")) {
  b.hidden = false;
  b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(document.getElementById(b.dataset.copy).textContent); b.textContent = "Copied"; }
    catch { b.textContent = "Select the text above to copy it"; }
    setTimeout(() => { b.textContent = "Copy prompt"; }, 2500);
  });
}
