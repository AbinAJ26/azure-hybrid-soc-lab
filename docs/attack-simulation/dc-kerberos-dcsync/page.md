# Domain Controller Credential Attacks — Kerberoasting → DCSync

End-to-end walkthrough of two chained Active Directory credential attacks against the lab domain `corp.soclab.local`, executed from a managed Windows client and run all the way through the blue-team cycle: **attack → alert → hunt → respond → correlate → detect**. The attack escalates from harvesting service-ticket hashes (Kerberoasting) to replicating the domain's most sensitive secret — the **krbtgt** account — via DCSync.

> Lab environment. Every action was run by the lab owner against a self-contained AD + Microsoft Defender XDR + Sentinel (`law-soc-lab`) deployment. All credential material in the screenshots is redacted; see [Sanitisation](#sanitisation).

---

## Scenario

| | |
|---|---|
| **Domain** | `corp.soclab.local` (DC: `DC-CORP-01`) |
| **Foothold** | `WIN11-CLIENT-01` as `localadmin` (Azure Bastion session) |
| **Attack tooling** | Invoke-AtomicTest (Atomic Red Team), Rubeus, Mimikatz, DSInternals |
| **Targets** | Service accounts (Kerberoasting) → `krbtgt` (DCSync) |
| **Defensive stack** | Microsoft Defender XDR (AV + alerts + Action Center), Sentinel Advanced Hunting |
| **Outcome** | Both attacks detected; multi-stage incident auto-correlated; atomic artefacts quarantined |

## MITRE ATT&CK coverage

| Tactic | Technique | Where it shows up |
|---|---|---|
| Credential Access | **T1558.003** — Kerberoasting | `01`–`03` execution, `04`–`06` alerts, `07`–`08` hunt |
| Credential Access | **T1003.006** — DCSync (OS Credential Dumping: DCSync) | `16`–`22` execution, `23`–`25` hunt |
| Defense Evasion | T1562.001 — Impair Defenses (AV exclusions) | `17` prereq setup |
| Discovery | T1087.002 — Account Discovery (SPN enumeration) | implicit in `01`/`07` |

---

## Phase 1 — Kerberoasting execution

`Invoke-AtomicTest T1558.003` runs the Kerberoasting test battery from `WIN11-CLIENT-01`: SPN enumeration, service-ticket (TGS) requests, and offline-crackable hash extraction via setspn / Rubeus / PowerShell variants.

![Kerberoasting atomic test execution](01-attack-kerberoast-atomic-exec.png)
![Service-ticket request output](02-attack-kerberoast-tickets-output.png)

Defender Antivirus blocked several of the more recognisable tooling variants in real time — visible as the on-host "threat found" toasts and the blocked test output. This is itself a useful signal: the *attempt* is what generates the telemetry the SOC pivots on, even when execution is partially blocked.

![Defender AV blocking tooling variants](03-attack-kerberoast-av-blocks.png)

## Phase 2 — Detection: Kerberoasting alerts

Defender raised **Potential Kerberoasting activity** (High) on the client. The alert story reconstructs the process tree behind the ticket requests; the assets and correlation panes tie it to the originating host and account and fold it into a larger incident.

![Kerberoasting alert — story / process tree](04-detect-kerberoast-alert-story.png)
![Kerberoasting alert — impacted assets](05-detect-kerberoast-alert-assets.png)
![Kerberoasting alert — details and classification](06-detect-kerberoast-alert-details.png)

## Phase 3 — Hunt: Event 4769

Service-ticket requests surface in the Windows Security log as **Event ID 4769** (*A Kerberos service ticket was requested*). Hunting these in Advanced Hunting shows the requested SPNs — including the DC machine account and the directory-sync account — and the ticket encryption types that indicate roastable tickets.

![4769 hunt — DC SPN](07-hunt-4769-spn-dc.png)
![4769 hunt — sync-account SPN](08-hunt-4769-spn-msol.png)

```kql
// Kerberoasting: service-ticket requests, with weak (RC4) encryption highlighted
SecurityEvent
| where TimeGenerated > ago(30m)
| where EventID == 4769
| extend Roastable = TicketEncryptionType == "0x17"   // RC4-HMAC
| project TimeGenerated, Account, ServiceName, TargetUserName,
          TicketEncryptionType, Roastable, IpAddress
| sort by TimeGenerated desc
```

## Phase 4 — Respond: quarantine

The Defender **Action Center** held pending remediation actions for the atomic tooling artefacts. Selecting and approving the quarantine actions removes the dropped files from the host.

![Action Center — pending actions](09-respond-actioncenter-pending.png)
![Action Center — approve quarantine](10-respond-actioncenter-approve.png)

## Phase 5 — Correlate: multi-stage incident

Defender XDR stitched the related alerts into a single **multi-stage incident (#46)**. The incident graph maps the host, account and process/file entities; the alerts and activities tabs show the full timeline, and an automated investigation runs alongside.

![Incident 46 — attack-story graph](11-incident-multistage-graph.png)
![Incident 46 — alerts](12-incident-multistage-alerts.png)
![Incident 46 — activities timeline](13-incident-multistage-activities.png)
![Automated investigation summary](14-incident-auto-investigation.png)
![Incident queue](15-incident-queue-list.png)

---

## Phase 6 — DCSync execution

Escalating from ticket-roasting to direct secret replication. `Invoke-AtomicTest T1003.006` stages the DCSync prerequisites (Mimikatz / DSInternals), then performs a replication request for the **krbtgt** account using `Get-ADReplAccount` — impersonating a domain controller to pull replicated credential data.

![DCSync atomic — prerequisites](16-attack-dcsync-atomic-prereqs.png)
![DCSync prerequisite setup](17-attack-dcsync-prereq-setup.png)
![DCSync atomic — test detail](18-attack-dcsync-atomic-detail.png)
![DSInternals Get-ADReplAccount run](19-attack-dcsync-dsinternals-run.png)

The replication returns the full krbtgt secret blob. The account metadata (SID, SPN `kadmin/changepw`) confirms the target; the secret material itself — **AES256 / AES128 Kerberos keys, the RC4/NT hash, NT/LM hash history, WDigest hashes, and the NTLM strong hash** — is the payload that enables Golden Ticket forgery. **All of this material is fully redacted in the screenshots.**

![krbtgt replication — account metadata](20-attack-dcsync-replaccount-krbtgt.png)
![krbtgt — Kerberos keys + WDigest (redacted)](21-attack-dcsync-krbtgt-keys-hashes.png)
![krbtgt — NT/RC4 secrets (redacted)](22-attack-dcsync-krbtgt-secrets.png)

## Phase 7 — Detection: Event 4662

DCSync's signature is **Event ID 4662** (*an operation was performed on an object*) where the directory-replication control-access right is exercised against a domain object by a non-DC identity. The tell-tale fields:

- **AccessMask `0x100`** — the *Control Access* right (extended right), not ordinary read/write.
- **AccessList `%%7684`** — resolves to **DS-Replication-Get-Changes-All**, the extended right DCSync abuses.
- **Account** — the replicating identity (here the Azure AD Connect sync account `MSOL_8af13d45b877`, which legitimately holds replication rights — exactly why it is a prized DCSync identity and worth watching closely).

![4662 hunt — first replication signal](23-hunt-4662-replication-first.png)
![4662 hunt — control-access right](24-hunt-4662-replication-controlaccess.png)
![4662 hunt — AccessList %%7684](25-hunt-4662-replication-accesslist.png)

```kql
// DCSync: directory-replication control-access on a DC, by account
SecurityEvent
| where TimeGenerated > ago(30m)
| where EventID == 4662
| where AccessMask == "0x100"                 // Control Access right
| where Properties has "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"  // DS-Replication-Get-Changes-All
       or AccessList has "%%7684"
| project TimeGenerated, Account, Computer, ObjectName, AccessMask, OperationType
| sort by TimeGenerated desc
```

---

## Detection-engineering notes

- **Roastable-ticket signal.** 4769 alone is noisy (normal Kerberos traffic). The high-value filter is `TicketEncryptionType == 0x17` (RC4) on service accounts, plus request volume/spread from a single source — that pattern, not the raw event, is what the Kerberoasting alert keys on.
- **Why 4662 is the DCSync canary.** Ordinary directory reads don't carry the *Control Access* mask (`0x100`) against the replication extended right. A `Get-Changes-All` (`%%7684`) request from any principal that isn't a domain controller is the highest-fidelity DCSync indicator available without specialised tooling.
- **The MSOL nuance.** `MSOL_8af13d45b877` (Azure AD Connect) is *supposed* to replicate, so it is the one identity where DCSync can hide in plain sight. Baseline its source hosts; replication from anywhere other than the sync server is an alarm, not a false positive.
- **Attack chaining.** Kerberoasting and DCSync landed in the *same* multi-stage incident (#46) via XDR correlation — the analyst sees one escalating story (service-account harvesting → domain-secret replication) rather than disconnected alerts.

## Sanitisation

Redacted: Azure tenant ID, Bastion session GUID, Defender alert IDs, the device/`SourceComputerId` GUID, the on-prem domain SID, the lab-internal RFC1918 address, and **all krbtgt cryptographic material** (AES/RC4 keys, NT/LM hashes and history, WDigest hashes, NTLM strong hash). Kept visible as narrative-critical: domain/host/account names (`corp.soclab.local`, `DC-CORP-01`, `WIN11-CLIENT-01`, `krbtgt`, `MSOL_8af13d45b877`), the public Atomic Red Team test GUID, event IDs, AccessMask/AccessList values, and the directory object/Guid references that constitute the detection artefact.
