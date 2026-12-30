# Security Dashboard screenshots

[Open the live demo](https://ecorp-dashboard.vercel.app/) · [Follow the E Corp walkthrough](../ECORP.md) · [Back to the README](../../README.md)

These screenshots show the production web build in dark mode running locally with E Corp’s fictional accounts, events and case notes. Select a screenshot to view it at full size.

## Investigate a sign-in

| Finance case #006 | Workspace search |
| --- | --- |
| [![Six sign-ins in the Finance case](cases.png)](cases.png) | [![Search results for Inventory](search.png)](search.png) |
| **Sign-in activity** | **Event explorer filters** |
| [![Activity chart and busiest source IPs](events.png)](events.png) | [![Expanded result filter above the event list](events-dark.png)](events-dark.png) |
| **Source history and event details** | **Account activity** |
| [![Event 629 and the Finance source history](event-details.png)](event-details.png) | [![Ledger service account activity by IP](account-view.png)](account-view.png) |
| **Flagged events** | **Findings queue** |
| [![Timeline of flagged sign-ins](suspicious.png)](suspicious.png) | [![Findings and their evidence counts](findings.png)](findings.png) |
| **Captured evidence** | **Recorded decision** |
| [![Six failures before opening an investigation](finding-evidence.png)](finding-evidence.png) | [![Resolved Samba case and closure reason](resolution.png)](resolution.png) |

## Review the Inventory evidence

| Monitoring | Scanner reports |
| --- | --- |
| [![Synthetic replay, connection timeline and packet header](monitoring-demo.png)](monitoring-demo.png) | [![Inventory findings and a sample scanner import](scanner-reports.png)](scanner-reports.png) |
| **Saved firewall policy** | **New Squid draft** |
| [![Inventory request allowed by the warehouse policy](firewall-review.png)](firewall-review.png) | [![Blocked destination and matching Squid rule](firewall-draft.png)](firewall-draft.png) |

[View the full Inventory case with its linked scanner finding and firewall comparison](investigation.png)

## Enter and manage the workspace

| Sign-in | Interactive demo guide |
| --- | --- |
| [![Explore demo and account sign-in](sign-in.png)](sign-in.png) | [![Guided investigations and reset control](portfolio-walkthrough.jpg)](portfolio-walkthrough.jpg) |
| **Case assignment** | **Accounts and access history** |
| [![Analyst selection in the Finance case](case-management.png)](case-management.png) | [![Role menu with Activate and Deactivate controls](accounts.png)](accounts.png) |

**Mobile views** · [Sign-in](sign-in-mobile.png) · [Finance case evidence](case-mobile.png)

## Refresh the gallery

Use a disposable local instance of the [interactive SQLite demo](../RENDER-SQLITE.md) with the production frontend build. Keep the dashboard in **dark mode** throughout. Choose **Explore demo** and wait for each view to finish loading. Capture at 1380 × 925 CSS pixels or 390 × 844 on mobile at 1× scale. Use full-page captures for long evidence and policy views.

Keep password fields empty. Include only synthetic records and documentation IP addresses. Keep databases, cookies and credentials out of the repository.
