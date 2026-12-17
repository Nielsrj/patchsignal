# Patch This First

[patchthisfirst.co.uk](https://patchthisfirst.co.uk/) shows the vulnerabilities being exploited right now, new CVEs with their CVSS ratings, and a searchable archive of security news.

It only uses government agencies, security companies, open source projects and established press. It never uses ransomware leak sites, or trackers that link to them. The site refreshes about once an hour.

## What's on the site

- **Exploited now:** vulnerabilities that CISA has confirmed are being exploited, with ransomware-linked ones first.
- **Newly linked to ransomware:** older entries that CISA has changed to "used in ransomware" without announcing it.
- **Fixes coming soon:** security fixes a vendor has announced in advance. Each one shows when it is due, then links the release once it is out. They stay for 7 days after the due date.
- **Big updates:** 20 or more CVEs on one vendor page, such as a Chrome release, shown as one entry for 7 days.
- **New CVEs:** critical or exploited CVEs from the last 24 hours.
- **Search CVEs:** CISA's whole exploited list, every CVE from the last 3 days, critical ones from the last 30 days, and GitHub's critical and high advisories for open source packages from the last 30 days. Exploited ones always come first.
- **Search news:** headlines from the last 12 months, filtered by country or type of source. Searches run in your browser and are never sent anywhere.
- **Alert feed:** subscribe to [`/exploited.xml`](https://patchthisfirst.co.uk/exploited.xml) in Teams, Slack or any RSS reader to hear about newly exploited vulnerabilities.

## How to read it

- **Ratings** are CVSS scores: 9 to 10 critical, 7 to 8.9 high, 4 to 6.9 medium, below 4 low. They measure how bad a flaw could be, not how likely you are to be hit. CVSS 3.1 is preferred so scores compare like for like, then 4.0, 3.0 and 2.0. The NVD's own score is used before the vendor's.
- **Not scored** means unknown, not safe. Unscored CVEs are always counted and shown.
- **Fix links** only go to the vendor's own page. That means a page the NVD tagged as the vendor's advisory, or one the vendor itself filed on its own domain. Researcher blogs, exploit code and vulnerability databases are never used. If there is no match, it says "No official fix page listed yet".
- **Connected to** shows when a CVE's product is tied to Kubernetes, Windows, Linux, PHP, Chrome or Android, and how. Each connection comes from an official source and is matched on the products named in the CVE record. It does not mean the flaw reaches that platform. The connections are listed by hand, so some will be missing.
- **Country** in the news filter means where the source is based, not where the incident happened.
- **Outages:** if a source can't be reached, the site shows the last good copy and says how old it is. The page warns you if it hasn't refreshed for over 12 hours.

## Limits

- This is a news page, not a scanner. It doesn't know what you run, and it doesn't test fixes.
- News shows headlines, the short summary from each feed, and a link to the publisher. Never full articles.
- CISA's due dates are for US federal agencies. They aren't binding in the UK, but they show how urgent CISA thinks a flaw is.
- For anything older or less severe than what's listed here, [search the NVD](https://nvd.nist.gov/vuln/search).

## Credits

This product uses the NVD API but is not endorsed or certified by the NVD. Package advisories come from the [GitHub Advisory Database](https://github.com/advisories), used under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Headlines link to their publishers. This site is independent of every organisation listed.
