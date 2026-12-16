#!/usr/bin/env python3
"""Build the site: fetch allowlisted sources, normalise, write static HTML.

Standard library only, so there is no dependency tree to patch.
Run:  python build.py            writes ./public
Env:  NVD_API_KEY (optional)     raises the NVD rate limit
"""
import hashlib
import html
import json
import os
import re
import shutil
import sys
import time
import tomllib
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
UTC = timezone.utc
MAX_BYTES = 60_000_000
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
esc = lambda s: html.escape(str(s if s is not None else ""), quote=True)


# ---------- fetching ----------

class HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise ValueError(f"refused redirect to a non-HTTPS address: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(HttpsOnly)


def http_get(url, headers=None, tries=3):
    if not url.startswith("https://"):
        raise ValueError("sources must use HTTPS")
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "patch-signal/1.0 (static site builder)", **(headers or {})})
            with OPENER.open(req, timeout=60) as r:
                body = r.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise ValueError("response too large")
            return body
        except OSError:   # covers URLError, HTTPError and timeouts
            if attempt == tries - 1:
                raise
            time.sleep(8 * (attempt + 1))


# ---------- parsing ----------

def parse_kev(raw):
    rows = json.loads(raw)["vulnerabilities"]
    out = []
    for v in rows:
        if not CVE_RE.fullmatch(v["cveID"]):
            continue
        out.append({
            "id": v["cveID"],
            "vendor": v.get("vendorProject", ""), "product": v.get("product", ""),
            "title": v.get("vulnerabilityName", ""), "desc": v.get("shortDescription", ""),
            "added": v["dateAdded"], "due": v.get("dueDate", ""),
            "action": v.get("requiredAction", ""),
            "ransomware": v.get("knownRansomwareCampaignUse") == "Known"})
    if not out:
        raise ValueError("KEV catalogue came back empty")
    return out


def severity(score):
    if score is None:
        return "unscored"
    return ("critical" if score >= 9 else "high" if score >= 7
            else "medium" if score >= 4 else "low" if score > 0 else "none")


def pick_score(metrics):
    """Prefer CVSS 3.1 so scores compare like for like; NVD's own score over the vendor's."""
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"),
                     ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        found = sorted(metrics.get(key) or [], key=lambda m: m.get("type") != "Primary")
        if found:
            return float(found[0]["cvssData"]["baseScore"]), ver
    return None, None


def parse_nvd(raw):
    doc = json.loads(raw)
    out = []
    for item in doc["vulnerabilities"]:
        c = item["cve"]
        if c.get("vulnStatus") == "Rejected" or not CVE_RE.fullmatch(c["id"]):
            continue
        score, ver = pick_score(c.get("metrics") or {})
        desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
        out.append({"id": c["id"], "published": c["published"], "score": score, "cvss": ver,
                    "desc": " ".join(desc.split())})
    return out, doc["totalResults"]


def fetch_nvd(base, params, get):
    key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": key} if key else {}
    rows, start = [], 0
    while True:
        q = urllib.parse.urlencode({**params, "resultsPerPage": 2000, "startIndex": start})
        # hasKev and noRejected are bare flags, they take no value
        flags = "&noRejected" + ("&hasKev" if "pubStartDate" not in params else "")
        page, total = parse_nvd(get(f"{base}?{q}{flags}", headers))
        rows += page
        start += 2000
        if start >= total:
            return rows
        time.sleep(1 if key else 7)


def parse_when(text):
    text = (text or "").strip()
    if not text:
        return None
    try:
        d = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            d = parsedate_to_datetime(text)
        except (ValueError, TypeError):
            return None
    return (d if d.tzinfo else d.replace(tzinfo=UTC)).astimezone(UTC)


def host_ok(link, allowed):
    u = urllib.parse.urlsplit(link)
    h = (u.hostname or "").lower()
    return u.scheme == "https" and any(h == a or h.endswith("." + a) for a in allowed)


def parse_feed(raw, src, now):
    """RSS 2.0, RSS 1.0 or Atom. Returns (items, number dropped for off-list links)."""
    # No legitimate feed here needs a DTD, and DTDs are how XML bombs work.
    # UTF-16 would hide one from this check, so only single-byte encodings get in.
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw or b"\x00" in raw:
        raise ValueError("feed contains a DTD or unexpected encoding, refused")
    local = lambda e: e.tag.rsplit("}", 1)[-1]
    items, dropped = [], 0
    for node in ET.fromstring(raw.strip()).iter():
        if local(node) not in ("item", "entry"):
            continue
        f, link = {}, ""
        for ch in node:
            n = local(ch)
            if n == "link":
                if ch.get("href"):
                    if ch.get("rel", "alternate") == "alternate" and not link:
                        link = ch.get("href").strip()
                elif ch.text and not link:
                    link = ch.text.strip()
            elif n in ("title", "pubDate", "published", "updated", "date"):
                f.setdefault(n, "".join(ch.itertext()))
        title = re.sub(r"<[^>]+>", "", html.unescape(f.get("title", "")))
        title = " ".join(title.split())
        when = parse_when(f.get("pubDate") or f.get("published") or f.get("updated") or f.get("date"))
        if link.startswith("http://"):
            link = "https://" + link[7:]
        if not (title and link and when):
            continue
        if not host_ok(link, src["link_hosts"]):
            dropped += 1
            continue
        items.append({"title": title[:240], "link": link, "when": min(when, now).isoformat(),
                      "source": src["name"], "kind": src["kind"]})
    if not items and not dropped:
        raise ValueError("feed had no readable items")
    return items, dropped


# ---------- collecting, with a fallback to the last good copy ----------

class Store:
    def __init__(self, path, now):
        self.path, self.now, self.status = Path(path), now, []
        self.path.mkdir(parents=True, exist_ok=True)

    def read(self, key):
        p = self.path / f"{key}.json"
        try:
            return json.loads(p.read_text("utf-8"))
        except (OSError, ValueError):
            return None

    def write(self, key, data):
        (self.path / f"{key}.json").write_text(
            json.dumps({"at": self.now.isoformat(), "data": data}), "utf-8")

    def collect(self, key, name, fn):
        try:
            data, note = fn()
            self.write(key, data)
            self.status.append({"name": name, "ok": True, "at": self.now.isoformat(), "note": note})
            print(f"ok    {name}: {len(data)} items {note}")
            return data
        except Exception as e:   # one broken source must never take the site down
            old = self.read(key)
            self.status.append({"name": name, "ok": False, "at": old["at"] if old else None, "note": ""})
            print(f"FAIL  {name}: {type(e).__name__}: {e}" + ("; using last good copy" if old else ""),
                  file=sys.stderr)
            return old["data"] if old else None


def track_ransomware(store, before, kev):
    """CISA can flip an entry to 'used in ransomware' without announcing it. Spot the flip."""
    flips = (store.read("ransomware_flips") or {"data": []})["data"]
    if before:
        was = {v["id"]: v["ransomware"] for v in before}
        for v in kev:
            if v["ransomware"] and was.get(v["id"]) is False:
                flips.append({"id": v["id"], "on": store.now.isoformat()})
    cutoff = (store.now - timedelta(days=30)).isoformat()
    flips = [f for f in flips if f["on"] >= cutoff]
    store.write("ransomware_flips", flips)
    return flips


def collect_all(cfg, store, get=http_get):
    now, site = store.now, cfg["site"]
    old_kev = store.read("kev")
    kev = store.collect("kev", cfg["kev"]["name"], lambda: (parse_kev(get(cfg["kev"]["url"])), ""))
    flips = track_ransomware(store, old_kev and old_kev["data"], kev) if kev else []

    iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
    window = {"pubStartDate": iso(now - timedelta(days=site["cve_days"])), "pubEndDate": iso(now)}
    cves = store.collect("cves", cfg["nvd"]["name"] + ", new CVEs",
                         lambda: (fetch_nvd(cfg["nvd"]["url"], window, get), ""))
    scores = store.collect("kev_scores", cfg["nvd"]["name"] + ", scores for exploited CVEs",
                           lambda: (fetch_nvd(cfg["nvd"]["url"], {}, get), ""))
    news = []
    since = (now - timedelta(days=site["news_days"])).isoformat()
    for src in cfg["news"]:
        def load(src=src):
            items, dropped = parse_feed(get(src["url"]), src, now)
            return items, f"({dropped} dropped, link not on allowlist)" if dropped else ""
        got = store.collect("news_" + src["id"], src["name"], load) or []
        got = sorted((i for i in got if i["when"] >= since), key=lambda i: i["when"], reverse=True)
        news += got[:src.get("max", site["news_per_source"])]
    news.sort(key=lambda i: i["when"], reverse=True)
    return {"kev": kev, "cves": cves, "scores": scores or [], "flips": flips, "news": news}


# ---------- rendering ----------

def day(iso):
    d = datetime.fromisoformat(iso)
    return f"{d.day} {d:%b}"


def stamp(d):
    return f"{d.day} {d:%b %Y}, {d:%H:%M} UTC"


def plural(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def score_box(score, ver):
    sev = severity(score)
    if score is None:
        return '<p class="score unscored"><b>?</b><span>Not scored</span></p>'
    return (f'<p class="score {sev}" title="CVSS {esc(ver)}"><b>{score:.1f}</b>'
            f'<span>{sev.capitalize()}</span></p>')


def nvd_link(cid):
    return f'<a href="https://nvd.nist.gov/vuln/detail/{esc(cid)}">{esc(cid)}</a>'


def render_kev(v, scores):
    s = scores.get(v["id"], {})
    tag = '<strong class="ransom">Used in ransomware</strong>' if v["ransomware"] else ""
    return f"""<li class="vuln">
{score_box(s.get("score"), s.get("cvss"))}
<div><h3>{esc(v["title"] or v["vendor"] + " " + v["product"])}</h3>
<p class="meta">{nvd_link(v["id"])} <span>Added {day(v["added"])}</span> {tag}</p>
<p>{esc(v["desc"])}</p>
<details><summary>What CISA says to do</summary><p>{esc(v["action"])}</p>
<p>US federal agencies have until {day(v["due"]) if v["due"] else "an unstated date"}. That deadline is not binding in the UK, but it shows how urgent CISA thinks this is.</p></details></div></li>"""


def render_cve(c, exploited):
    sev = severity(c["score"])
    d = c["desc"]
    d = d if len(d) <= 260 else d[:260].rsplit(" ", 1)[0] + "…"
    tag = '<strong class="ransom">Being exploited</strong>' if c["id"] in exploited else ""
    return (f'<li class="vuln" data-sev="{sev}">{score_box(c["score"], c["cvss"])}'
            f'<div><h3>{nvd_link(c["id"])}</h3><p class="meta"><span>Published {day(c["published"])}</span> {tag}</p>'
            f'<p>{esc(d)}</p></div></li>')


def render(cfg, data, status, now):
    site = cfg["site"]
    name = esc(site["name"])
    kev, cves = data["kev"], data["cves"]
    scores = {c["id"]: c for c in data["scores"]}
    for c in cves or []:
        scores.setdefault(c["id"], c)

    if kev is None:
        headline = "The exploited list can't be loaded right now"
        kev_html = ('<p class="empty">CISA\'s list could not be reached, so this section is blank. '
                    'That does not mean nothing is being exploited. Check '
                    '<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA directly</a>.</p>')
        recent = []
    else:
        cut = (now - timedelta(days=site["kev_days"])).date().isoformat()
        week = (now - timedelta(days=7)).date().isoformat()
        # newest day first; within a day, ransomware then highest score
        ordered = sorted(kev, key=lambda v: (v["added"], v["ransomware"],
                                             scores.get(v["id"], {}).get("score") or 0), reverse=True)
        recent = [v for v in ordered if v["added"] >= cut]
        n = sum(v["added"] >= week for v in kev)
        headline = (f"{plural(n, 'vulnerability', 'vulnerabilities')} confirmed as exploited in the last 7 days"
                    if n else "No new vulnerabilities confirmed as exploited in the last 7 days")
        kev_html = ('<ul class="list">' + "\n".join(render_kev(v, scores) for v in recent) + "</ul>" if recent
                    else f'<p class="empty">CISA has added nothing in the last {site["kev_days"]} days.</p>')

    flips_html = ""
    by_id = {v["id"]: v for v in kev or []}
    flips = [f for f in data["flips"] if f["id"] in by_id]
    if flips:
        flips_html = ('<section class="flips"><h2>Newly linked to ransomware</h2>'
                      '<p>CISA changed these older entries without an announcement.</p><ul>'
                      + "".join(f'<li>{nvd_link(f["id"])} {esc(by_id[f["id"]]["title"])} '
                                f'<span>spotted {day(f["on"])}</span></li>' for f in flips) + "</ul></section>")

    exploited = set(by_id)
    if cves is None:
        cve_html = ('<p class="empty">The NVD could not be reached, so new CVEs are missing. '
                    'Check <a href="https://nvd.nist.gov/vuln/search">the NVD directly</a>.</p>')
        full_html = cve_html
    else:
        rows = sorted(cves, key=lambda c: c["published"], reverse=True)
        rows.sort(key=lambda c: (c["id"] not in exploited, -(c["score"] if c["score"] is not None else -1)))
        count = {s: sum(severity(c["score"]) == s for c in rows)
                 for s in ("critical", "high", "medium", "low", "unscored")}
        opts = "".join(f'<option value="{v}">{t}</option>' for v, t in (
            ("critical high", f'Critical and high ({count["critical"] + count["high"]:,})'),
            ("critical", f'Critical only ({count["critical"]:,})'),
            ("unscored", f'Not scored yet ({count["unscored"]:,})'),
            ("", f"Everything ({len(rows):,})")))
        unscored = f'{count["unscored"]:,} {"has" if count["unscored"] == 1 else "have"} no score yet, which means unknown, not safe.'
        total = f'{plural(len(rows), "CVE")} published in the last {site["cve_days"]} days. {unscored}'
        full_html = f"""<p class="lede">{total}</p>
<form class="filter" hidden><label>Search <input type="search" id="q" placeholder="Product, vendor or CVE"></label>
<label>Rating <select id="sev">{opts}</select></label><output id="shown" aria-live="polite"></output></form>
<ul class="list" id="cves">{"".join(render_cve(c, exploited) for c in rows)}</ul>
<p class="empty" id="none" hidden>No CVEs match. Clear the search or pick a wider rating.</p>"""
        since = (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")
        top = [c for c in rows if c["published"] >= since
               and (c["id"] in exploited or severity(c["score"]) == "critical")]
        shown = top[:site["front_page_cves"]]
        lead = (f'{plural(len(top), "critical or exploited CVE")} published in the last 24 hours'
                + (f", showing the top {len(shown)}" if len(shown) < len(top) else "") + "."
                if top else "No critical or exploited CVEs published in the last 24 hours.")
        cve_html = f"""<p class="lede">{lead}</p>
<ul class="list">{"".join(render_cve(c, exploited) for c in shown)}</ul>
<p class="more"><a href="cves.html">Search all {len(rows):,} CVEs from the last {site["cve_days"]} days</a></p>
<p class="lede">{unscored}</p>"""

    news_html = "".join(
        f'<li data-kind="{i["kind"]}"><a href="{esc(i["link"])}">{esc(i["title"])}</a>'
        f'<span>{esc(i["source"])}, {day(i["when"])}</span></li>' for i in data["news"]
    ) or f'<li class="empty">No source has published in the last {site["news_days"]} days, or none could be reached.</li>'

    down = [s for s in status if not s["ok"]]
    warn = ""
    if down:
        warn = ('<p class="warn" role="status">' + plural(len(down), "source") + " could not be reached: "
                + "; ".join(esc(s["name"]) + (f" (showing {stamp(datetime.fromisoformat(s['at']))} copy)"
                                               if s["at"] else " (no data)") for s in down) + ".</p>")
    src_html = "".join(f'<li>{esc(s["name"])} <span class="{"up" if s["ok"] else "down"}">'
                       f'{"Up to date" if s["ok"] else "Not reached"}</span></li>' for s in status)

    # A content hash in the address makes browsers fetch changed files at once
    ver = {f: hashlib.sha256((ROOT / "static" / f).read_bytes()).hexdigest()[:10] for f in ("style.css", "app.js")}

    def shell(title, nav, h1, main):
        return f"""<!DOCTYPE html>
<html lang="en-GB"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="description" content="Vulnerabilities being exploited now, new CVEs with ratings, and security news from government agencies and major security companies.">
<title>{title}</title><link rel="icon" href="icon.svg"><link rel="stylesheet" href="style.css?v={ver["style.css"]}"><link rel="alternate" type="application/atom+xml" title="Exploited vulnerabilities" href="exploited.xml">
<script src="app.js?v={ver["app.js"]}" defer></script></head><body>
<a class="skip" href="#main">Skip to content</a>
<header><div class="wrap"><p class="brand"><a href="./">{name}</a></p><nav>{nav}<a href="exploited.xml">Alert feed</a></nav>
<h1>{esc(h1)}</h1>
<p class="updated">Last updated <time datetime="{now.isoformat()}">{stamp(now)}</time><span id="stale" hidden>. This page has stopped refreshing, so check the sources directly.</span></p></div></header>
<main id="main" class="wrap">{warn}
{main}</main>
<footer><div class="wrap"><h2>Sources</h2><ul class="sources">{src_html}</ul>
<p>Ratings are CVSS scores: 9 to 10 critical, 7 to 8.9 high, 4 to 6.9 medium, below 4 low. They measure how bad a flaw could be, not how likely you are to be hit.</p>
<p>This product uses the NVD API but is not endorsed or certified by the NVD. Headlines link to their publishers. This site is independent of every organisation listed.</p></div></footer>
</body></html>"""

    front = f"""<div class="cols"><div>
<section id="exploited"><h2>Exploited now</h2><p class="lede">On CISA's confirmed list. Fix these before anything else.</p>{kev_html}</section>
{flips_html}
<section id="new"><h2>New CVEs</h2>{cve_html}</section></div>
<section id="news"><h2>News</h2>
<fieldset class="kinds" hidden><legend>Show</legend><label><input type="radio" name="k" value="" checked>All</label><label><input type="radio" name="k" value="government">Government</label><label><input type="radio" name="k" value="company">Companies</label></fieldset>
<ul class="news">{news_html}</ul></section></div>"""
    page = shell(name, '<a href="#exploited">Exploited now</a><a href="#new">New CVEs</a><a href="#news">News</a>',
                 headline, front)
    full = shell(f"All new CVEs, {name}", '<a href="./">Home</a>', "All new CVEs", f"<section>{full_html}</section>")
    return page, full, recent


def render_atom(cfg, data, recent, now):
    base = cfg["site"]["url"] or "https://example.invalid/"
    by_id = {v["id"]: v for v in data["kev"] or []}
    entries = [(v["id"], "added", v["added"] + "T00:00:00+00:00", f'{v["id"]}: {v["title"]}', v["desc"])
               for v in recent]
    entries += [(f["id"], "ransomware", f["on"], f'{f["id"]} now linked to ransomware: {by_id[f["id"]]["title"]}',
                 by_id[f["id"]]["desc"]) for f in data["flips"] if f["id"] in by_id]
    entries.sort(key=lambda e: e[2], reverse=True)
    body = "".join(
        f'<entry><id>urn:patch-signal:{esc(i)}:{kind}</id><title>{esc(t)}</title><updated>{when}</updated>'
        f'<link href="https://nvd.nist.gov/vuln/detail/{esc(i)}"/><summary>{esc(d)}</summary></entry>'
        for i, kind, when, t, d in entries)
    return (f'<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom">'
            f'<id>{esc(base)}</id><title>{esc(cfg["site"]["name"])}: exploited vulnerabilities</title>'
            f'<author><name>{esc(cfg["site"]["name"])}</name></author>'
            f'<updated>{now.isoformat()}</updated>{body}</feed>')


def build(cfg, cache, out, now, get=http_get):
    store = Store(cache, now)
    data = collect_all(cfg, store, get)
    if not any(s["ok"] for s in store.status):
        raise SystemExit("Every source failed. Not publishing, so the last good site stays up.")
    page, full, recent = render(cfg, data, store.status, now)
    out = Path(out)
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(ROOT / "static", out)
    (out / "index.html").write_text(page, "utf-8")
    (out / "cves.html").write_text(full, "utf-8")
    (out / "exploited.xml").write_text(render_atom(cfg, data, recent, now), "utf-8")
    return store.status


if __name__ == "__main__":
    config = tomllib.loads((ROOT / "sources.toml").read_text("utf-8"))
    build(config, ROOT / "cache", ROOT / "public", datetime.now(UTC).replace(microsecond=0))
