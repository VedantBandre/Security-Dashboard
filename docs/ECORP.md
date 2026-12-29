# Investigating sign-ins at E Corp

[Open Security Dashboard](https://security-dashboard-sqlite-demo-7jo3.onrender.com/) and choose **Explore demo**. You’re looking at a fictional organization during 7–11 December 2026. All times in the public walkthrough are UTC. The 659 sign-ins cover 18 employees, four service accounts and nine services. Everything runs from simulated records, without connections to Microsoft, Samba, GitLab or a company network.

## A two-minute walkthrough

**Start with the Finance case.** The same IP tried six Finance accounts between 13:18 and 13:20 on Friday. The detector groups failures by source and fires when more than five occur in a rolling five-minute window. Open **Evidence** and point to the highlighted sixth attempt. A single failure per account can still trigger this rule.

**Open Source history.** Seven rows appear. The extra row is a successful Microsoft Entra ID sign-in for `elena.rossi` at 13:22. It happened after the alert. The case preserves the six original failures so you can reconstruct the alert even as later events arrive. Return to the case and select Elena’s name to compare her normal sources.

**Open Notes.** The pattern could be a password spray. The events don’t tell us which password was used, whether a second factor was satisfied or who controlled the device. The analyst requested the identity provider’s device and MFA records. The case stays open pending confirmation.

**Compare two closed cases.** In **Cases**, find the VPN case and the Samba ledger case. Both triggered the same rule. The VPN attempts affected six employees who denied initiating them. The Samba failures came from one service account retrying at 30-second intervals after credential rotation. The successful sync and the Finance team’s confirmation support closing that case as benign.

## Shift handover

| Case | What to check | Decision |
| --- | --- | --- |
| Microsoft Entra ID · Finance | Compare the six captured failures with the later success. | Investigating. Confirm the session with the employee and identity team. |
| E Corp Inventory | Inspect eight successes and three failures from the warehouse client. | Investigating. Compare the proxy change with client session logs. |
| GitLab · CI runner | Eleven successful attempts in 50 seconds crossed the rate threshold. | New. Check the pipeline schedule and runner identity before assigning a cause. |
| GlobalProtect VPN | Six different Engineering accounts failed from one source. | True positive. Staff confirmed unauthorized attempts. No successful session appears from this source. |
| Samba · Ledger sync | One account retried after a password rotation. | Benign. The next sync succeeded after the worker reloaded its credential. |
| Samba · Restore drill | Eleven sessions opened on the Finance file server in 40 seconds. | Benign. The storage team matched the activity to an approved recovery drill. |
| Microsoft Teams | Eleven users signed in from one gateway in 40 seconds. | Benign. The conference floor reconnected after planned maintenance. |

## If someone asks about the implementation

- **What did you build?** “I built a React and Django dashboard that turns login events into findings, freezes the evidence behind each alert and records how analysts reached their decisions. I designed a fictional company dataset to demonstrate that workflow.”
- **Why are there more flagged events than findings?** A rule flags activity by source IP. Earlier events from that source can also be marked. A finding stores just the qualifying events from its detection window. A flagged row alone says little about an individual user's intent.
- **Where is the scanner and firewall work?** The Inventory case links a simulated report and a comparison of warehouse proxy versions v17 and v18. The new subnet includes the client IP. That’s relevant context, but it does not establish why the client retried. Only analysts and administrators can open these links. [View the staff screenshot](screenshots/investigation.png).
- **What are the limits?** Only sign-in status, source IP, username, service and time are available here. The incident tickets, interviews and change approvals in the notes are fictional context. A real deployment would need trusted event sources, retention policies and additional identity telemetry.
