# AD Enumeration Attack — Detect → Triage → Respond

End-to-end case study of an Active Directory reconnaissance attack against the lab's
hybrid identity environment, captured from both the **attacker's console** and the
**SOC's detect-and-respond pipeline**. A privileged account performs high-volume LDAP
enumeration on the domain controller; Microsoft Sentinel detects the BloodHound/SharpHound
pattern, raises a Defender incident, auto-opens a Jira ticket, an AI bot triages it as a
true positive, an analyst hunts the activity in Advanced Hunting, and the incident is closed
with the resolution synced back to Defender by playbook.

---

## Scenario at a glance

| | |
|---|---|
| **Domain (on-prem)** | `corp.soclab.local` |
| **Domain controller** | `DC-CORP-01` |
| **Source workstation** | `WIN11-CLIENT-01` (accessed via Azure Bastion) |
| **Account used** | `CORP\corpadmin` (privileged) |
| **Technique** | Domain account & group enumeration via LDAP (`adfind`, `net`, ADSI/`[adsisearcher]`) |
| **Tooling** | Atomic Red Team — `T1087.002` Account Discovery: Domain Account |
| **Detection** | Microsoft Sentinel analytics rule *LDAP Reconnaissance — BloodHound/SharpHound Enumeration* (Event `4662` volume) |
| **Alert** | `LDAP Recon - corpadmin (130 queries)` — Medium, Discovery |
| **Defender incident** | ID `55` → resolved, classified **True alert** |
| **Jira ticket** | `SOC-51` → closed, **True Positive (Authorized Testing)** |
| **Outcome** | Detection validated, incident closed, resolution synced DC ← Jira via `PB-Jira-to-Sentinel-Closure` |

---

## MITRE ATT&CK mapping

| Tactic | Technique | Where it appears |
|---|---|---|
| Discovery | **T1087 / T1087.002** — Account Discovery: Domain Account | Atomic test, `net user /domain`, account dumps |
| Discovery | **T1069 / T1069.002** — Permission Groups Discovery: Domain Groups | `net group`, group/SID enumeration |
| Discovery | LDAP enumeration (`adfind`, `[adsisearcher]`) — BloodHound/SharpHound pattern | High-volume Event `4662` on the DC |

---

## Phase 1 — Adversary emulation (red team)

Enumeration was driven with **Atomic Red Team** test `T1087.002` from an elevated PowerShell
session on `WIN11-CLIENT-01`, running in the context of `CORP\corpadmin`.

- **`01-attack-atomic-test-catalog`** — `Invoke-AtomicTest T1087.002 -ShowDetailsBrief` lists the
  22 atomic variations, from basic `net` account enumeration through `adfind` LAPS-attribute queries.
- **`02-attack-atomic-test-detail-exec`** — Detail view of test #22 (`adfind` `ms-Mcs-AdmPwd`
  LAPS query) and execution of tests #1–#2 against `corp.soclab.local`.
- **`03-attack-account-enumeration`** — `Enumerate all accounts via PowerShell` against
  `\\DC-CORP-01.corp.soclab.local`, returning domain users (`alice`, `corpadmin`, `krbtgt`,
  `svc-sql`, `svc-mdi`, `MSOL_…`, `Guest`) and built-in group classes.
- **`04-attack-group-ldap-enumeration`** — `net group` queries for high-value targets
  (Domain Admins, Enterprise Admins, Schema Admins) plus an ADSI/`[adsisearcher]` LDAP flood
  approximating BloodHound collection volume.
- **`05-attack-passwordpolicy-enumeration`** — Domain password policy (`net accounts /domain`)
  and further account/group dumps.
- **`06-attack-domain-sid-enumeration`** — Full group enumeration with SIDs. *(In the
  sanitized capture, universal built-in SIDs `S-1-5-32-*` remain visible; the lab's unique
  `S-1-5-21-…` domain SIDs are redacted. All group names are preserved.)*

This burst — ~130 directory accesses from a single account in a short window — is exactly the
behavioural signature the detection rule targets.

---

## Phase 2 — Detection (Sentinel → Defender)

- **`07-detect-defender-alert-overview`** / **`08-detect-defender-alert-assets`** —
  Defender surfaces the Sentinel alert **`LDAP Recon - corpadmin (130 queries)`** (Medium,
  category *Discovery*, detection source *Microsoft Sentinel / Scheduled detection*,
  workspace `law-soc-lab`). Impacted assets: device `DC-CORP-01`, users `corpadmin` and `MSOL_…`.

**Analytics rule — *LDAP Reconnaissance — BloodHound/SharpHound Enumeration***

> Detects Active Directory reconnaissance via abnormal LDAP query volume characteristic of
> BloodHound/SharpHound enumeration. Monitors Event `4662` for excessive directory-object
> access from a single account in a short window — indicating an attacker mapping AD attack
> paths. MITRE `T1087.002`, `T1069.002`.

Observed: `corpadmin` — 130 accesses at ~130/min (`ReconDuration_min` 0), flagged as
*Possible LDAP recon — BloodHound pattern*.

---

## Phase 3 — Notification

- **`09-notify-email-new-incident`** — Outlook notification *New SOC Incident* (Incident #50,
  Medium, 130 queries) with a **View in Defender Portal** deep link. Flow:
  Sentinel incident → auto-triaged → Jira ticket created.

---

## Phase 4 — Ticketing

- **`10-ticket-jira-sentinel-alert`** — Jira Service Management ticket **`SOC-51`**
  (*Sentinel Alert — LDAP Recon - corpadmin (130 queries)*) auto-created from the incident,
  carrying the Sentinel ARM ID, Defender incident ID, SLAs (2h first response / 4h done),
  and an `Open Incident` deep link. Status: **Triaged — Awaiting Analyst**.

---

## Phase 5 — AI triage & enrichment

- **`11-triage-jira-ai-truepositive`** — The triage bot posts its verdict to the ticket:
  **`AI Triage: TRUE_POSITIVE (85% confidence)`**.

  - **Reasoning:** 130 LDAP queries at ~130/min is automated enumeration, not legitimate admin
    activity; `corpadmin` is a high-value privileged account; volume/rate match LDAP enumeration
    tooling in the Discovery phase; consistent with MITRE `T1069` / `T1087`.
  - **Threat intelligence:** no external IOCs, CVEs, or MITRE artifacts found in-ticket.
  - **Recommended actions:** verify account owner authorised the activity, review LDAP logs for
    what was queried, check for related IOCs / lateral movement, consider disabling the account
    if unauthorised, and investigate the source host.

  Signed `Triaged by AI Bot at 2026-06-07 02:40 UTC`.

---

## Phase 6 — Investigation (assignment + threat hunting)

- **`12-investigate-assign-start`** — Analyst takes the ticket (assign-to-self), moves it to
  **Under Investigation**, and logs *Investigation Started* after reviewing the bot's triage.

Hunting in Microsoft Defender **Advanced Hunting** (workspace `law-soc-lab`):

- **`13-investigate-hunting-accesscount`** — Aggregating directory-access volume per account on
  the DC. `corpadmin` = 130, `MSOL_…` = 116. The `SubjectUserName` field-mapping is key here
  (see detection notes).

  ```kql
  // Event 4662 directory-object access on the DC, per account
  SecurityEvent
  | where Computer contains "DC-CORP"
  | extend AccountName = SubjectUserName
  | where AccountName !endswith "$"
  | where AccountName !in~ ("SYSTEM","LOCAL SERVICE","NETWORK SERVICE","svc-mdi")
  | summarize AccessCount = count(), FirstAccess = min(TimeGenerated),
              LastAccess = max(TimeGenerated) by AccountName, Computer
  | order by AccessCount desc
  ```

- **`14-investigate-hunting-logon-4624`** — Tracing the interactive logon behind the activity.
  Result: `CORP\corpadmin` on `WIN11-CLIENT-01`, LogonType 2, source `::1` (local console / Bastion).

  ```kql
  SecurityEvent
  | where TimeGenerated > ago(2h)
  | where EventID == 4624
  | where Account has "corpadmin"
  | project TimeGenerated, Account, Computer, IpAddress, LogonType, WorkstationName
  | order by TimeGenerated desc
  ```

- **`15-investigate-hunting-event-timeline`** — Event-ID timeline (15-min bins) shows the `4662`
  spike (130 in one bin) alongside `4624`/`4672`/`4799`, confirming the enumeration window.

  ```kql
  SecurityEvent
  | where TimeGenerated > ago(4h)
  | where Computer contains "DC-CORP" or Computer contains "WIN11"
  | where Account has "corpadmin" or SubjectUserName has "corpadmin"
  | summarize count() by EventID, bin(TimeGenerated, 15m)
  | order by TimeGenerated asc
  ```

---

## Phase 7 — Closure

- **`16-close-jira-resolution-truepositive`** — Ticket closed as **True Positive (Authorized
  Testing)** with the resolution note: *confirmed authorised reconnaissance test validating the
  LDAP recon detection; detection functioned correctly after the `SubjectUserName` field-mapping
  correction.*
- **`17-close-defender-incident-graph`** / **`18-close-defender-attack-story`** —
  Defender incident **ID 55** marked **Resolved**, **True alert**, assigned to
  `PB-Jira-to-Sentinel-Closure`. Incident graph links `DC-CORP-01` ↔ the two enumerated users.
- **`19-close-defender-incident-assets`** — Asset inventory: 1 device (`DC-CORP-01`), 2 users
  (`corpadmin`, `MSOL_…`).
- **`20-close-defender-incident-summary`** — Summary view: Discovery 2/2 alerts resolved,
  classification **True alert**, status **Resolved** — the Jira closure synced back to Defender.

This closes the loop: **DC alert → Sentinel → Defender → Jira → AI triage → analyst hunt →
Jira closure → Defender resolution**, fully bidirectional.

---

## Detection-engineering notes

Two recon runs are represented in the capture, which together show the detection being tuned:

1. **Slow run (100 queries, ~3.4/min)** — ticket `SOC-50` / Defender incident `53`. Below the
   *behavioural* alert threshold; caught instead by **custom Rule 18**. Defender for Identity
   recorded the activity (`IdentityQueryEvents`) but volume didn't cross its baseline.
2. **Fast burst (130 queries, ~130/min)** — ticket `SOC-51` / Defender incident `55`. Trips the
   BloodHound/SharpHound volume rule cleanly.

**Field-mapping fix:** detection initially missed events because the analyst account was carried
in `SubjectUserName` rather than `AccountName`; the hunting query (`13-…-accesscount`) and the
rule were corrected to `extend AccountName = SubjectUserName`, after which detection fired
reliably. This correction is the core detection-engineering lesson of the section.

---

## Screenshot index

| # | File | Phase | Shows |
|---|---|---|---|
| 01 | `01-attack-atomic-test-catalog.png` | Attack | Atomic Red Team T1087.002 test catalog |
| 02 | `02-attack-atomic-test-detail-exec.png` | Attack | Test detail + first executions |
| 03 | `03-attack-account-enumeration.png` | Attack | Domain account enumeration |
| 04 | `04-attack-group-ldap-enumeration.png` | Attack | Group + ADSI/LDAP enumeration |
| 05 | `05-attack-passwordpolicy-enumeration.png` | Attack | Password policy + account dumps |
| 06 | `06-attack-domain-sid-enumeration.png` | Attack | Full group + SID enumeration |
| 07 | `07-detect-defender-alert-overview.png` | Detect | Sentinel alert in Defender (rule details) |
| 08 | `08-detect-defender-alert-assets.png` | Detect | Alert incident details + impacted assets |
| 09 | `09-notify-email-new-incident.png` | Notify | Email notification + Defender deep link |
| 10 | `10-ticket-jira-sentinel-alert.png` | Ticket | Auto-created Jira ticket SOC-51 |
| 11 | `11-triage-jira-ai-truepositive.png` | AI triage | Bot verdict: TRUE_POSITIVE 85% |
| 12 | `12-investigate-assign-start.png` | Investigate | Assign-to-self, investigation started |
| 13 | `13-investigate-hunting-accesscount.png` | Investigate | KQL — access volume per account |
| 14 | `14-investigate-hunting-logon-4624.png` | Investigate | KQL — 4624 logon trace |
| 15 | `15-investigate-hunting-event-timeline.png` | Investigate | KQL — Event-ID timeline (4662 spike) |
| 16 | `16-close-jira-resolution-truepositive.png` | Close | Jira closure — True Positive |
| 17 | `17-close-defender-incident-graph.png` | Close | Defender incident resolved + graph |
| 18 | `18-close-defender-attack-story.png` | Close | Attack story + analytics rule |
| 19 | `19-close-defender-incident-assets.png` | Close | Incident asset inventory |
| 20 | `20-close-defender-incident-summary.png` | Close | Incident summary (True alert) |

---

## Sanitization note

Tenant ID, subscription ID, Sentinel incident GUIDs, the Defender alert ID, the Azure Bastion
DNS GUID, the unique on-prem domain SIDs (`S-1-5-21-…`), and the lab mailbox address were
redacted. Display names, hostnames (`DC-CORP-01`, `WIN11-CLIENT-01`), the domain
(`corp.soclab.local`), resource/workspace names (`rg-soc-lab`, `law-soc-lab`), enumerated
account and group names, MITRE technique IDs, rule names, and incident numbers are retained for
portfolio value. Browser tab strips were cropped from every screenshot.
