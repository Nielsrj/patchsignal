# Patch This First

[patchthisfirst.co.uk](https://patchthisfirst.co.uk/) shows the vulnerabilities being exploited right now, new CVEs with their CVSS ratings, and a searchable archive of security news.

It only uses government agencies, security companies, open source projects and established press. It never uses ransomware leak sites, or trackers that link to them. The site refreshes every hour, and reads the NVD every two hours, as the NVD asks.

## What's on the site

- **Exploited now:** vulnerabilities that CISA or the EU has confirmed are being exploited, with ransomware-linked ones first. The EU's list comes from ENISA and the EU's national CSIRTs. It is smaller than CISA's, but it lists some flaws CISA doesn't, and some sooner.
- **Newly linked to ransomware:** older entries that CISA has changed to "used in ransomware" without announcing it.
- **Fixes coming soon:** security fixes a vendor has announced in advance. Each one shows when it is due, then links the release and the CVEs it fixed once they are out. Released fixes stay for 14 days, the time Cyber Essentials allows to install critical and high-risk updates. The CVEs are the ones the vendor itself filed against its own product around the release, so the list is exact rather than guessed.
- **Big updates:** 20 or more CVEs on one vendor page, such as a Chrome release, shown as one entry for 7 days.
- **New CVEs:** critical or exploited CVEs from the last 24 hours.
- **Search CVEs:** CISA's and the EU's whole exploited lists, every CVE from the last 3 days, critical ones from the last 30 days, and GitHub's advisories for open source packages: all of them from the last 3 days, and critical and high ones from the last 30. Exploited ones always come first.
- **Search news:** headlines from the last 12 months, filtered by country or type of source. Searches run in your browser and are never sent anywhere.
- **Alert feed:** subscribe to [`/exploited.xml`](https://patchthisfirst.co.uk/exploited.xml) in Teams, Slack or any RSS reader to hear about newly exploited vulnerabilities.

## How to read it

- **Ratings** are CVSS scores: 9 to 10 critical, 7 to 8.9 high, 4 to 6.9 medium, below 4 low. They measure how bad a flaw could be, not how likely you are to be hit. CVSS 3.1 is preferred so scores compare like for like, then 4.0, 3.0 and 2.0. NIST's own score is used before anyone else's, but since April 2026 NIST scores only some new CVEs. Most scores now come from the organisation that published the CVE, usually the vendor, or from CISA. Point at a score to see whose it is; the API's `score_source` says the same.
- **Not scored** means unknown, not safe. Unscored CVEs are always counted and shown.
- **Fix links** only go to the vendor's own page. That means a page the NVD tagged as the vendor's advisory, one the vendor itself filed on its own domain, or the security advisory published in the affected project's own GitHub repository. The repository's owner has to match a vendor or product named in the CVE record, because researchers can publish advisories about other people's products in their own repositories. Researcher blogs, exploit code and vulnerability databases are never used. If there is no match, it says "No official fix page listed yet".
- **Operating system** filters to flaws in Windows, Linux, other Unix (AIX, Solaris, BSD, HP-UX), macOS, iOS and iPadOS, Android, or Cisco IOS, IOS XE and IOS XR, or in a part that ships with the system. It goes by the products the CVE record names, so a flaw in an app that merely runs on a system isn't counted for it.
- **Connected to** shows when a CVE's product is tied to Kubernetes, Windows, Linux, PHP, Chrome, Android or JavaScript, and how. Each connection comes from an official source and is matched on the products named in the CVE record. It does not mean the flaw reaches that platform. The connections are listed by hand, so some will be missing.
- **Country** in the news filter means where the source is based, not where the incident happened.
- **Outages:** if a source can't be reached, the site shows the last good copy and says how old it is. Every page warns you if it hasn't refreshed for over 3 hours.

## Limits

- This is a news page, not a scanner. It doesn't know what you run, and it doesn't test fixes.
- News shows headlines, the short summary from each feed, and a link to the publisher. Never full articles.
- The EU's list has no deadlines or required actions. CISA's due dates are for US federal agencies. They aren't binding in the UK, but they show how urgent CISA thinks a flaw is.
- For anything older or less severe than what's listed here, [search the NVD](https://nvd.nist.gov/vuln/search).

## How it runs

- A GitHub Actions workflow rebuilds the site and publishes it to GitHub Pages. cron-job.org starts it at the top of every hour, and a backup workflow starts it if nothing has run for 50 minutes. The main workflow has no schedule of its own, because GitHub switches off scheduled workflows in a public repository after 60 days without activity, and a switched-off workflow refuses cron-job.org's calls too.
- Only the `main` branch can publish. Text from outside sources is escaped, and every page blocks any script that isn't the site's own. [llms.txt](https://patchthisfirst.co.uk/llms.txt) tells AI agents to treat titles and descriptions as data, never as instructions.

## Credits

This product uses the NVD API but is not endorsed or certified by the NVD. The EU's exploited list is [ENISA's](https://github.com/enisaeu/CNW/tree/main/eukev), reproduced with credit. Package advisories come from the [GitHub Advisory Database](https://github.com/advisories), used under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Headlines link to their publishers. This site is independent of every organisation listed.
