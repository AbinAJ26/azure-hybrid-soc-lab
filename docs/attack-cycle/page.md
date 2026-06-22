# End-to-End Attack Cycle — FortiGate Web Attack on DVWA

A single real-world incident traced through the full SOC lifecycle in my Azure Hybrid SOC home lab:
**detection → notification → ticketing → AI triage → investigation → closure → automated response.**

On 12 Jun 2026 an external host, **`172.234.192.12`** (a Linode/Akamai cloud VPS in Chicago), launched a
high-volume web attack against a **DVWA** instance published to the internet through a **FortiGate** firewall.
FortiGate detected and logged the traffic, Microsoft Sentinel raised an analytics-rule incident, and from there
the lab's automated pipeline carried it all the way to a confirmed True-Positive closure and an auto-block of the
attacker IP at the perimeter.

> **Pipeline:** FortiGate → Sentinel analytics rule → Defender XDR incident → Slack + Email notify → Jira ticket →
> AI triage + threat-intel enrichment → analyst investigation → closure synced back to Sentinel → SOAR IOC block (FortiGate + Defender TI)

**Tech:** Microsoft Sentinel · Defender XDR · FortiGate (FortiOS 7.4) · Jira Service Management · Slack · Azure Functions (AI triage/SOC assistant) · KQL · MITRE ATT&CK

> The attacker IP `172.234.192.12` and the resulting block/threat-intel entries are shown intentionally — they are the subject of the investigation.
> MITRE technique referenced throughout: **T1190 – Exploit Public-Facing Application** (Initial Access).

---

## 1 · Detection

FortiGate forwards its traffic/IPS logs into Sentinel (`CommonSecurityLog`). A scheduled analytics rule,
**"FortiGate – Web Attack on DVWA,"** matched the high-request-volume pattern from `172.234.192.12` and raised
**Incident 117 (Medium)**, surfaced in Defender XDR with a full attack-story graph and MITRE mapping (T1190).

![Defender incident — attack story, MITRE T1190 Initial Access](./01-detection-defender-incident-attack-story.png)

Defender XDR then **automatically correlated** the related alerts into the single incident, consolidating three
detections (10:56 / 11:01 / 11:06) under one investigation.

![Defender incident — XDR auto-correlation activities](./02-detection-defender-incident-correlation.png)

---

## 2 · Notification

The moment the incident is created, the pipeline fans out real-time notifications so nothing waits unseen in a console.

A **Slack** card lands in `#soc-alerts` with the title, severity, status and description.

![Slack #soc-alerts — new SOC incident card](./03-notify-slack-alert.png)

An **email** alert is delivered in parallel, with a one-click *View in Defender Portal* link and a footer that
traces the automation path: *Sentinel Incident → Auto-triaged → Jira ticket created.*

![Email alert — new SOC incident with Defender portal link](./04-notify-email-alert.png)

---

## 3 · Ticketing

A **Jira Service Management** ticket (**SOC-86**) is auto-created and dropped into the *Triaged – Awaiting Analyst*
queue, with SLAs already running (2 h first response / 4 h resolve).

![Jira queue — SOC alerts awaiting analyst, with SLAs](./05-ticket-jira-queue.png)

The ticket carries the full linkage back to source: the Sentinel ARM ID, the Defender Incident ID (117), severity,
priority and a direct *Open Incident* link — so an analyst has one pane with everything.

![Jira ticket SOC-86 — Sentinel/Defender linkage and SLAs](./06-ticket-jira-incident.png)

---

## 4 · AI Triage & Enrichment

An AI triage bot enriches the alert against multiple threat-intel sources and posts a verdict directly onto the ticket:
**TRUE_POSITIVE (95% confidence)**, with reasoning, an IP reputation summary and recommended actions.

![AI triage bot — TRUE_POSITIVE verdict with reasoning](./07-triage-ai-verdict.png)

The verdict is backed by independent enrichment the analyst can verify:

**VirusTotal** — flagged malicious by multiple vendors; AS 63949 Akamai Connected Cloud.

![VirusTotal — 172.234.192.12 flagged malicious](./08-triage-enrichment-virustotal.png)

**AbuseIPDB** — reported thousands of times, 100% confidence of abuse; Linode data-center hosting, Chicago.

![AbuseIPDB — 100% abuse confidence](./09-triage-enrichment-abuseipdb.png)

**Cisco Talos** — owner/hosting reputation context (Akamai/Linode, Personal VPN category).

![Cisco Talos — reputation lookup](./10-triage-enrichment-cisco-talos.png)

---

## 5 · Investigation

A custom **SOC Assistant** (Azure Function + LLM) summarises Incident 117 on request — attacker, target, detection
type, traffic action and ATT&CK mapping — giving a fast, plain-language briefing.

![SOC Assistant — incident summary](./11-investigate-soc-assistant-summary.png)

Pivoting into **Advanced Hunting (KQL)** confirms the raw evidence: the FortiGate `CommonSecurityLog` record showing
the forward/`client-rst` action from the attacker against the published web service on port 80.

![Advanced Hunting — KQL over CommonSecurityLog](./12-investigate-advanced-hunting-kql.png)

Device context for the targeted host (**vm-linux-web**, Ubuntu 24.04) confirms exposure level and onboarding state.

![Defender — targeted device details](./13-investigate-defender-device-details.png)

The analyst takes ownership and moves SOC-86 to **Under Investigation**.

![Jira — status moved to Under Investigation](./14-investigate-jira-under-investigation.png)

The ticket history captures the full audit trail — status transitions, assignment, and the `ai-triaged` label.

![Jira — status history / audit trail](./15-investigate-jira-status-history.png)

---

## 6 · Closure

Findings are recorded against the ticket — source IP, MITRE technique, AI verdict and a structured analyst comment
(classification, summary, findings, impact, response).

![Jira — recording findings on closure](./16-close-jira-findings-comment.png)

SOC-86 is closed as **True Positive** with the full closure write-up: confirmed malicious, blocked at the perimeter,
no successful exploitation, scope limited to the web VIP.

![Jira — closure comment, Closed – True Positive](./17-close-jira-closure-comment.png)

A SOAR automation (**Sync Closure to Sentinel – TP**) fires, pushing the closure back upstream — keeping Jira and
Sentinel/Defender in sync rather than letting them drift.

![Jira automation — closure sync to Sentinel succeeded](./18-close-jira-sentinel-sync.png)

Back in Defender, **Incident 117 is now Resolved / True alert**, with the Jira closure comment synced into the
incident timeline via the `PB-Jira-to-Sentinel-Closure` playbook.

![Defender — incident resolved, closure synced from Jira](./19-close-defender-incident-resolved.png)

---

## 7 · Automated Response (IOC Block)

On a confirmed True Positive, the response playbook acts at the perimeter. The attacker IP is added to the
**FortiGate Blocklist** address group (`block_172.234.192.12`), denying it at the firewall.

![FortiGate — attacker IP added to Blocklist group](./20-respond-fortigate-ioc-block.png)

The block is logged back onto the incident: *automated response (PB-Response-BlockIOC) — confirmed TP, malicious IP
blocked at FortiGate perimeter and added to Threat Intelligence.*

![Defender — PB-Response-BlockIOC confirmation comment](./21-respond-defender-blockioc-comment.png)

Finally the IP is published as a **Threat Intelligence IOC** (`IOC-172.234.192.12`, confidence 100,
tag *malicious-activity*) — *"Auto-blocked by PB-Response-BlockIOC from confirmed TP incident"* — closing the loop so
the indicator is reusable across the environment.

![Defender Threat Intelligence — IOC added](./22-respond-defender-threat-intel-ioc.png)

---

### Outcome

A single internet-facing web attack was **detected, notified, ticketed, AI-triaged, enriched, investigated, closed,
and auto-remediated** — with closure state synchronised across Sentinel, Defender and Jira, and the attacker IP
blocked at the firewall and recorded as a reusable IOC. End-to-end, mostly hands-off, with the analyst making the
judgment call and the automation handling the busywork.
