# Patch Signal

A static site that shows vulnerabilities being exploited now, new CVEs with CVSS ratings, and security news. Government agencies and a short list of security companies only. Python standard library, no dependencies, no server, no database.

## Put it live

1. Create a **public** GitHub repo and push these files to `main`, including the hidden `.github` folder.
2. In the repo: Settings > Pages > Source: **GitHub Actions**.
3. Actions tab > Refresh and publish > **Run workflow**.

It then refreshes every 2 hours.

**Check the first run.** Open the `python build.py` step. Each source prints `ok` or `FAIL`. The feeds were not reachable where this was written, so this run is the first live test. A failing source never breaks the site, it shows as "Not reached".

## Run it locally

    python -m unittest discover -s tests
    python build.py
    python -m http.server -d public

Needs Python 3.11 or later.

## Change things

- **Sources, site name, time windows:** `sources.toml`. An item is dropped unless its link is on that source's `link_hosts`.
- **Site address:** set `url` in `sources.toml` once you know it. The alert feed uses it as its ID.
- **Look:** `static/style.css`.
- **NVD key (optional):** add a repo secret called `NVD_API_KEY` for a higher rate limit.

## How it behaves

- **Ratings** prefer CVSS 3.1, so scores compare like for like, then 4.0, 3.0, 2.0. NVD's own score beats the vendor's.
- **Unscored CVEs** are counted and shown as unknown, never hidden.
- **Outages** fall back to the last good copy, with its time shown. If every source fails, nothing is published and the old site stays up.
- **Newly linked to ransomware** compares each CISA list with the previous one. It starts working from the second run.
- **Alerts:** subscribe to `/exploited.xml` in Teams, Slack or any RSS reader.

## Limits

- GitHub can delay scheduled runs, and it pauses schedules in public repos after 60 days without repo activity. The page warns readers if it is over 12 hours old.
- This is a news page, not a scanner. It does not know what you run.
- News shows headlines and links only, never article text.
