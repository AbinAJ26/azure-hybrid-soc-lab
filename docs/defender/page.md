# Detection & Response — Microsoft Defender XDR + Microsoft Sentinel

The operational heart of the lab: a unified **Microsoft Defender XDR** portal with **Microsoft Sentinel** as the SIEM/SOAR
layer underneath it. This section is a capability tour of the SOC as it actually runs — from the triage queues an analyst
opens first, through detection engineering, threat hunting, identity and endpoint protection, automated investigation and
response, and the playbook automation that ties it all together.

Everything here sits on top of the identity and infrastructure shown in
[Section 2](../section2-azure-entra-id/page.md): a hybrid Entra ID tenant and a segmented Azure environment
(domain controller, Windows client, FortiGate NGFW, syslog/Linux hosts) all streaming telemetry into one workspace.

**Tech:** Microsoft Defender XDR · Microsoft Sentinel (SIEM/SOAR) · Defender for Endpoint (EDR) · Defender for Identity (ITDR) · Defender for Cloud (CSPM) · Defender for Cloud Apps · KQL Advanced Hunting · Azure Monitor / Logic Apps playbooks · Azure Bastion · FortiGate NGFW

> 🔒 **Note on redaction:** Tenant ID, subscription ID, Entra object IDs, on-prem/cloud SIDs, file hashes, Bastion host ID,
> and the tenant's `onmicrosoft.com` / `outlook.com` account identifiers are masked in black. **Kept on purpose**
> (portfolio value): detection-rule names and their MITRE ATT&CK mappings, device and identity display names,
> the `corp.soclab.local` on-prem domain, simulated attacker IPs, and threat-intel IOC values.

---

## 1. Unified SOC overview

The Defender homepage is the single pane of glass across the whole estate — endpoints, identities, cloud, and Sentinel.

![SOC home](./01-overview-soc-home.png)

SOC optimization, UEBA anomalies, Sentinel automation rules, data connectors (8/8 healthy), and device health all surface on
one landing page, with **4 active devices** monitored.

![Secure Score and risk](./02-overview-secure-score.png)

The same dashboard rolls up posture — a **Secure Score of 55.98%**, insider-risk analytics, malware/compliance status, and the
one device currently flagged at risk (`win11-client-01`).

---

## 2. Incidents — the triage queue

Incidents are correlated bundles of alerts. This is the queue an analyst lives in.

![Incidents queue](./03-incidents-queue.png)

The recent view shows multi-alert incidents already grouped and prioritised — persistence, credential access, and a FortiGate
web attack — each with severity, priority score, MITRE category, and impacted assets.

![Incidents over 30 days](./04-incidents-queue-30day.png)

Across 30 days the queue holds **28 incidents** with **3 attack disruptions** and an **85% multi-alert correlation rate**,
including a ransomware-tagged multi-stage incident on `win11-client-01`.

### A worked incident — attack disruption end to end

Incident 37 is a compromised-device case that Defender auto-disrupted. The three tabs below follow it from action → asset → evidence.

![Incident activities](./05-incident-attack-disruption-activities.png)

The activity log captures the automated response firing: an **Isolate Device** action on `win11-client-01`, triggered by
attack disruption, alongside the alert correlations that merged related incidents together.

![Incident assets](./06-incident-attack-disruption-assets.png)

The asset view confirms the device was isolated by a completed Device Isolation action, with the logged-on users and the
attack-disruption source recorded.

![Incident evidence](./07-incident-attack-disruption-evidence.png)

The evidence tab enumerates **173 evidence items** — files, IPs, and processes — each with a malicious/prevented verdict and
full file metadata, here showing a PowerShell minidump credential-theft tool flagged by VirusTotal.

---

## 3. Alerts

Alerts are the individual detections that roll up into incidents.

![Alerts queue](./08-alerts-queue.png)

The alert queue holds **153 alerts** over a week — DCSync, LDAP recon, elevated secret access, MFA abuse — each mapped to a
category, detection source, product, and impacted asset.

![Alert story](./09-alert-story-process-tree.png)

Drilling into a single alert opens the alert story: a process tree and timeline showing `powershell.exe` dropping a string of
malicious files, with MITRE technique mapping and EDR detection detail on the right.

---

## 4. Detection engineering — analytics & custom rules

The detections themselves. The lab runs a hand-built rule set rather than relying on defaults.

![Analytics rules](./10-analytics-rules.png)

Sentinel **Analytics** holds **25 active rules** — 16 high, 8 medium, 1 low — each scheduled, enabled, and tagged with its
MITRE tactic, technique, and sub-technique.

![Analytics rules detail](./11-analytics-rules-detail.png)

The rules cover the full kill chain: Key Vault access anomalies, Kerberoasting, LSASS dumping, DCSync, password spray,
honeytoken hits, and privileged-action monitoring.

![FortiGate and identity rules](./12-analytics-rules-fortigate.png)

Network and identity detections round it out — C2 beacon patterns, FortiGate port-scan and IPS correlation, MFA tampering,
and high-risk sign-in detection from Entra ID Protection.

![Custom detection rules](./13-custom-detection-rules.png)

The unified **custom detection rules** page consolidates **26 rules** with incident-correlation status, MITRE technique names,
and last-modified / last-run state.

![Custom detection detail](./14-custom-detection-rules-detail.png)

Each rule carries its full MITRE mapping (e.g. T1003 OS Credential Dumping, T1110 Brute Force, T1190 Exploit Public-Facing
Application), making coverage auditable at a glance.

---

## 5. Advanced hunting (KQL)

Proactive, query-driven hunting across the unified schema.

![Hunting sensitive users](./15-advanced-hunting-sensitive-users.png)

A KQL hunt over `IdentityInfo` surfaces sensitive, Global-Admin, and Security-Admin accounts active in the last 14 days —
the kind of standing query a SOC keeps for privileged-account drift.

![Hunting watchlist](./16-advanced-hunting-watchlist.png)

A second query pulls a **Conditional Access benign-status-codes watchlist** via `_GetWatchlist()`, showing how reference data
is joined into hunts to cut false positives.

---

## 6. Threat intelligence

Indicators feed detections and enrichment.

![Threat intel IOCs](./17-threat-intelligence-iocs.png)

Intel management holds **38 IOC indicators** — IPv4 addresses tagged `malicious-activity` at confidence 100, ingested from a
custom **SOC-Lab-SOAR** source that the playbooks write to automatically.

---

## 7. Identity Threat Detection & Response (ITDR)

Defender for Identity protects the hybrid identity layer.

![Identities dashboard](./18-identities-dashboard.png)

Defender is protecting **14 identities** with 100% on-prem and SaaS coverage, an **84.5% identity secure score**, and
posture insights (no risky lateral-movement paths, no dormant AD accounts).

![Identity inventory](./19-identity-inventory.png)

The identity inventory lists all **12 human identities** — hybrid, cloud, and on-prem — with criticality, sensitivity tags,
risk score, and account status, including the `krbtgt` and `MSOL_` service accounts flagged sensitive.

![Password protection](./20-password-protection.png)

Password policy is evaluated against `corp.soclab.local` — sensor-covered, 42-day max age, 24-password history — to catch
weak-credential and spray exposure.

![Identity sensors](./21-identity-sensors.png)

The on-prem sensor on `dc-corp-01` is deployed, running, and up to date, giving Defender for Identity its view into
Active Directory.

---

## 8. Endpoints & exposure

Device inventory, per-device investigation, hardening, and vulnerability posture.

![Device inventory](./22-device-inventory.png)

Six devices are onboarded — DC, Windows client, FortiGate, and Linux hosts — with criticality, risk, exposure, and sensor
health. One critical asset, one high-risk device.

![Device page](./23-device-page-win11.png)

The `win11-client-01` device page shows the isolation/release workflow, last-action detail, logged-on users, and full VM
metadata — the analyst's per-host cockpit.

![Device timeline](./24-device-timeline-win11.png)

The device timeline replays the attack in sequence: custom-enterprise-block detections, quarantine events, and a flagged
high-volume data exfiltration (T1020) from `10.0.10.4`.

![Attack surface reduction](./25-attack-surface-reduction.png)

ASR rules are enforced in block mode — credential theft, Office child processes, obfuscated scripts, ransomware protection —
with per-device configuration visibility.

![Vulnerability management](./26-vulnerability-management.png)

Defender Vulnerability Management tracks an endpoint exposure score (40/100), top remediations, and the most impactful new
CVEs across the estate.

---

## 9. Automated Investigation & Response (AIR)

Where Defender investigates and remediates on its own, with the analyst approving where needed.

![AIR investigation graph](./27-air-investigation-graph.png)

An automated investigation graph fans out from a single PowerSploit alert to **2,097 analysed entities** (920 files, 150
processes, 440 drivers, 283 persistence methods), ending in a pending-approval gate.

![AIR pending actions](./28-air-pending-actions.png)

The investigation's pending actions queue lists **12 file-quarantine** remediations awaiting approval, each tied to a
malicious artifact on `win11-client-01`.

![AIR verdicts](./29-air-investigation-verdicts.png)

The investigation renders per-entity verdicts — suspicious vs. malicious — and remediation status (prevented, remediated,
not found) across all entities it touched.

### Action Center

The Action Center is the central record of every automated and manual response.

![Action Center pending](./30-action-center-pending.png)

The pending tab shows queued file-quarantine actions awaiting analyst approval.

![Action Center history](./31-action-center-history.png)

History captures **167 completed actions** — quarantines, isolations, live-response commands — each approved by the SOC Admin.

![Contain user](./32-action-center-contain-user.png)

A contain-user action flyout shows the account-containment decision, approval ID, and source (attack disruption).

![Quarantine file detail](./33-action-center-quarantine-file.png)

A quarantine-file flyout exposes the full remediation context — category, activity timestamps, automated-investigation
assignment, and device details.

### Automated response configuration

![Automated response config](./34-automated-response-config.png)

The `SOC-Lab-Devices` group is set to **full remediation** with attack-disruption enabled, so high-confidence threats are
contained without waiting on a human.

![Automation level](./35-automated-response-level.png)

The automation-level options (no response → semi → full remediation) show the deliberate choice to let the lab self-heal.

### Live Response

![Live Response session](./36-live-response-session.png)

A Live Response session connects straight to `win11-client-01` for hands-on triage over a remote shell.

![Live Response commands](./37-live-response-commands.png)

The console runs investigative commands — directory listings of the AtomicRedTeam payloads — directly on the host during the incident.

---

## 10. SOAR — automation rules & playbooks

Logic Apps playbooks turn detections into action without analyst toil.

![Automation rules](./38-automation-rules.png)

Three automation rules fire on incident create/update — Slack notification, IOC-block on true-positive closure, and automatic
Jira ticket creation.

![Playbooks](./39-automation-playbooks.png)

Four Logic Apps playbooks back them: `PB-Notify-Slack`, `PB-Response-BlockIOC`, `PB-Jira-to-Sentinel-Closure`, and
`PB-Sentinel-to-Jira-IncidentTicket` — a closed loop between Sentinel and the ticketing/chat stack.

---

## 11. Cloud security

Defender for Cloud Apps, data ingestion, dashboards, and Defender for Cloud posture.

![Cloud Discovery dashboard](./40-cloud-discovery-dashboard.png)

Cloud Discovery profiles shadow-IT traffic — **859 MB across 11 apps**, with risk scoring and per-user/app breakdowns.

![Cloud Discovery users](./41-cloud-discovery-users.png)

Per-user discovery attributes traffic to specific accounts (`alice@corp.soclab.local`, the local admin) for accountability.

![Cloud Discovery devices](./42-cloud-discovery-devices.png)

Device-level discovery ties that traffic back to `win11-client-01`.

![Data connectors](./43-data-connectors.png)

Sentinel ingests from **9 connectors (8 connected)** — Azure Activity, Key Vault, WAF, CEF, Entra ID, and Windows Security
Events — the pipes feeding every detection above.

![Sentinel workbooks](./44-sentinel-workbooks.png)

Six custom workbooks provide the reporting layer, including a SOC operations overview, detection coverage map, identity-threat
dashboard, and the master SOC dashboard.

![SOC operations workbook](./45-workbook-soc-operations.png)

The SOC Master Dashboard's Operations tab visualises incidents by severity and alert volume over time.

![Detection coverage map](./46-workbook-detection-coverage.png)

The Detection Coverage Map plots **18 detection rules across 5 attack-surface categories**, with fire counts and MITRE-tactic
breakdowns (CredentialAccess heaviest at 17).

![AI triage bot dashboard](./47-workbook-ai-triage-bot.png)

An AI Triage Bot dashboard monitors the automated triage component — **260 runs** with execution-volume and performance trends.
(The AI tier is covered in Section 4.)

![AI triage bot performance](./48-workbook-ai-triage-bot-perf.png)

Bot performance and reliability — duration percentiles and a **100% success rate (260/260)** — round out the operational view.

![Defender for Cloud recommendations](./49-defender-for-cloud-recommendations.png)

Defender for Cloud surfaces posture recommendations across the subscription — Key Vault deletion protection, VM backup,
disk encryption — prioritised by risk and affected resource.

![Defender for Cloud inventory](./50-defender-for-cloud-inventory.png)

The cloud inventory tracks **110 resources (45 unhealthy)** with per-resource Defender-for-Cloud coverage and recommendation status.

---

## 12. Out-of-band access — Azure Bastion

![Bastion jump host](./51-bastion-jump-host.png)

Administrative access to the lab VMs goes through **Azure Bastion** rather than public RDP/SSH — no exposed management ports,
all jump-host sessions brokered through the portal.

---

*Detection content, playbooks, and AIR configuration in this section are original lab work. Simulated attacker IPs, IOC values,
and detection-rule names are non-sensitive lab identifiers and are shown intentionally; tenant/subscription/object identifiers
are masked.*
