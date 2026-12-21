// If the hourly refresh stops, the page must say so rather than look current. sources.toml sets the hours.
{
  const stale = document.querySelector("#stale"), built = document.querySelector(".updated time");
  if (stale && built && Date.now() - Date.parse(built.dateTime) > (Number(stale.dataset.hours) || 3) * 3600e3) stale.hidden = false;
}

// "Copy prompt" buttons on the API page. Hidden until the script runs, since the text can be copied by hand anyway.
for (const b of document.querySelectorAll("[data-copy]")) {
  b.hidden = false;
  b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(document.getElementById(b.dataset.copy).textContent); b.textContent = "Copied"; }
    catch { b.textContent = "Select the text above to copy it"; }
    setTimeout(() => { b.textContent = "Copy prompt"; }, 2500);
  });
}
