# README screenshots

These screenshots show the production frontend build served by Django with the
fictional E Corp dataset on local SQLite databases. The web captures use 1380 × 925 or 1440 × 1000 CSS pixels on desktop and
390 × 844 on phones at 1× scale. Some include the full page.

All accounts, notes, cases, and login events shown are synthetic. Source addresses
use the documentation ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`. Password fields
are empty in the screenshots; no session cookies or credentials are included.
The documentation database is not part of the repository.

| Image | Screen |
| --- | --- |
| `sign-in.png` | Sign-in form in the default dark theme |
| `sign-in-light.png` | Sign-in form in light mode |
| `events.png` | Events overview and explorer, light mode |
| `event-details.png` | Event inspection and raw record |
| `suspicious.png` | Flagged activity |
| `findings.png` | Detection findings queue |
| `finding-evidence.png` | Captured rule evidence |
| `cases.png` | Interactive case inbox and detection evidence |
| `investigation.png` | Inventory case with linked staff evidence |
| `resolution.png` | Resolved case with a recorded decision |
| `accounts.png` | Account administration and access history |
| `account-view.png` | Account activity and related cases by IP |
| `case-mobile.png` | Highlighted event in the case evidence on a phone |
| `portfolio-walkthrough.jpg` | Demo guide |
| `events-dark.png` | Events overview and explorer, dark mode |
| `monitoring-demo.png` | Inventory replay, three connections and a synthetic capture |
| `firewall-review.png` | Saved warehouse policy and request simulation |
| `firewall-draft.png` | Squid draft with the blocked-site sample |

To refresh screenshots, use the [hosted SQLite startup command](../RENDER-SQLITE.md)
in a disposable local environment and choose **Explore demo**. Capture each screen
after its data has loaded, keep the same viewport and leave password fields empty.
