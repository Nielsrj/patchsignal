// If the scheduled build dies, the page must say so rather than look current.
if (Date.now() - Date.parse(document.querySelector("time").dateTime) > 12 * 3600e3) document.querySelector("#stale").hidden = false;
