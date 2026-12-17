# Patch This First

A static site that shows vulnerabilities being exploited now, new CVEs with CVSS ratings, and a searchable news archive. Government agencies, security companies, open source projects and established press only. No ransomware leak sites, and no trackers that link to them. Python standard library, no dependencies, no server, no database.

## Put it live

1. Create a **public** GitHub repo and push these files to `main`, including the hidden `.github` folder.
2. In the repo: Settings > Pages > Source: **GitHub Actions**.
3. Actions tab > Refresh and publish > **Run workflow**.

It is scheduled hourly. GitHub skips or delays some runs, so expect gaps.

**Check the first run.** Open the `python build.py` step. Each source prints `ok` or `FAIL`. A failing source never breaks the site, it shows as "Not reached".

## Run it locally

    python -m unittest discover -s tests
    python build.py
    python -m http.server -d public

Needs Python 3.11 or later.

## Change things

- **Sources, countries, site name, time windows:** `sources.toml`. An item is dropped unless its link is on that source's `link_hosts`.
- **Site address:** set `url` in `sources.toml` once you know it. The alert feed uses it as its ID.
- **Look:** `static/style.css`.
- **NVD key (optional):** add a repo secret called `NVD_API_KEY` for a higher rate limit.

## How it behaves

- **Ratings** prefer CVSS 3.1, so scores compare like for like, then 4.0, 3.0, 2.0. NVD's own score beats the vendor's.
- **Unscored CVEs** are counted and shown as unknown, never hidden.
- **Outages** fall back to the last good copy, with its time shown. If every source fails, nothing is published and the old site stays up.
- **Newly linked to ransomware** compares each CISA list with the previous one. It starts working from the second run.
- **CVE search** covers the whole CISA exploited list, every CVE from the last 3 days, and critical ones from the last 30. Exploited ones always come first.
- **Fix links** go to the vendor's own page only. A link counts as official if NVD tagged it as the vendor's advisory, or if the vendor named in the CVE filed it on its own domain. Researcher blogs, exploit code and vulnerability databases are never used. No match means "No official fix page listed yet".
- **Fixes coming soon** reads vendors' own advance notices, listed under `[[notices]]` in `sources.toml`. It shows the due time, then links the security releases once the vendor posts them. Notices go 7 days after the due date.
- **Big updates** groups 20 or more CVEs that link to the same vendor page, and keeps them for 7 days. They are left out of "New CVEs" unless they are being exploited.
- **Connections** (`connections.toml`) show when a CVE's product is tied to a platform (Kubernetes, Windows, Linux, PHP, Chrome or Android), and how. They match the products named in the CVE record, never its wording, go one step only, and each has an official source. They do not say a flaw reaches the platform. The build log lists CVEs that mention the platform but have no connection, which is where to look for gaps.
- **GitHub advisories** cover open source packages. Only critical and high ones that GitHub has reviewed are read, for 30 days. They add package names to CVEs, and list flaws that have no CVE under their GHSA number.
- **News archive:** 12 months, built up from the day the site started. It lives in the build cache and is also published under `/news/`. If the cache is lost, the next build restores it from the live site. If it can't read either, it stops rather than publish an empty archive.
- **Country filter** is where the source is based, set by `country` in `sources.toml`.
- **General news feeds** (`cyber_only = true`) are filtered to stories that mention cyber security.
- **Alerts:** subscribe to `/exploited.xml` in Teams, Slack or any RSS reader.

## Phone alerts

1. Install the ntfy app and subscribe to a topic with a long random name, 20 characters or more.
2. In this repo: Settings > Secrets and variables > Actions > New repository secret. Name `NTFY_TOPIC`, value the topic name.
3. Run the workflow. The first message says alerts are on.

The topic name works like a password: anyone who has it can read your alerts and send fake ones. Never put it in a file here.
Who you follow is under `[[watch]]` in `sources.toml`, which is public. A message that fails to send is tried again on the next run.

## Limits

- GitHub can delay scheduled runs, and it pauses schedules in public repos after 60 days without repo activity. The page warns readers if it is over 12 hours old.
- This is a news page, not a scanner. It does not know what you run, and it does not test fixes.
- News shows headlines, the short summary from each feed, and a link. Never full articles.
- A news search with no results does not mean no attack happened. The page says so.
