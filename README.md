# Azure Hybrid SOC Home Lab

> A full **detect → triage → respond** security pipeline built on Azure, validated against real internet attack traffic, with AI-assisted triage and automated firewall response.

This repository documents an end-to-end Security Operations Center built from scratch in Azure: a segmented cloud network fronted by a **FortiGate NGFW** and an **Application Gateway WAF**, a **hybrid Active Directory / Entra ID** identity tier provisioned via **Infrastructure as Code**, **Microsoft Sentinel** + **Defender XDR** as the detection brain, and an **AI-assisted SOAR pipeline** that triages incidents, raises Jira tickets, and pushes IOC blocks back to the edge. Each section below is a self-contained, screenshot-driven case study.

---

## Overview

The lab runs a realistic attack surface (a deliberately vulnerable web tier plus a synced on-prem AD domain) behind a production-style defensive stack. Live internet attackers and purpose-built red-team scenarios are detected in Sentinel/Defender, correlated into incidents, triaged by an AI assistant, ticketed in Jira, and — where warranted — **auto-blocked at the FortiGate** via a SOAR playbook, with closure synced back across the toolchain.

**Headline outcomes**
- Real external attack traffic detected and **automatically blocked at the edge**, end-to-end.
- Hybrid identity attacks (AD enumeration, Kerberoasting, **DCSync** against `krbtgt`) executed and caught with high-fidelity detections.
- AI triage layer that summarises incidents and drafts analyst-ready notes, with PII/secret masking.
- 18+ custom Sentinel KQL analytics rules mapped to MITRE ATT&CK.
- Entire environment reproducible via **Terraform / Infrastructure as Code**.

## Architecture

![Architecture](docs/diagrams/architecture.png)

A single Azure VNet (`10.0.0.0/16`) segmented into edge, server, client, and Bastion subnets. **All traffic is routed through a FortiGate NGFW**, web traffic passes an **Application Gateway WAF**, and hosts are reachable only via **Azure Bastion**. An on-prem-style AD domain (`corp.soclab.local`) syncs to **Microsoft Entra ID** via Entra Connect. Windows Security events, FortiGate CEF syslog, and identity logs flow through **Azure Monitor Data Collection Rules** into **Microsoft Sentinel**, with **Defender for Endpoint/Identity** providing XDR. Every secret lives in **Azure Key Vault**.

## Tech stack

| Layer | Technology |
|---|---|
| Cloud | Microsoft Azure (VNet, NSGs, Route Tables, Bastion, Key Vault) |
| Edge / NGFW | FortiGate (routing + IOC auto-block) |
| Web protection | Azure Application Gateway WAF (OWASP rule set) |
| Identity | Microsoft Entra ID (P2), Entra Connect (hybrid AD), Conditional Access, ID Protection |
| SIEM | Microsoft Sentinel (18+ KQL analytics rules) |
| XDR | Microsoft Defender for Endpoint & Identity |
| SOAR | Azure Logic Apps, Automation runbooks, Hybrid Runbook Worker |
| Ticketing / Alerting | Jira Service Management, Slack |
| AI | Claude (incident triage + SOC assistant, RAG, PII masking) |
| IaC | Terraform |
| Adversary emulation | Atomic Red Team, Rubeus, Mimikatz, DSInternals |

## The pipeline

```
Attacker → WAF / FortiGate detect → Sentinel analytics rule → Defender/Sentinel incident
        → AI triage & summary → Jira ticket → IOC block (FortiGate + TI) → Slack alert
        → bidirectional closure sync
```

---

## Documentation

Each section is a standalone case study (`page.md` + masked screenshots) that renders inline on GitHub. Drop each folder under `docs/` and the relative image links resolve as-is.

| # | Section | Covers |
|---|---|---|
| 1 | [End-to-End Attack Cycle](docs/attack-cycle/page.md) | One real incident traced detection → notification → ticketing → AI triage → investigation → closure → automated firewall block |
| 2 | [Azure & Entra ID](docs/azure-entra-id/page.md) | VNet, subnets, Bastion, hybrid AD + Entra Connect, Conditional Access, ID Protection, Key Vault |
| 3 | [Microsoft Defender (XDR)](docs/defender/page.md) | Defender for Endpoint/Identity onboarding, alerts, incidents, Action Center, live response |
| 4 | [AI Integration](docs/ai-integration/page.md) | AI triage bot + SOC assistant, agentic loop, RAG, PII/secret masking |
| 5 | [Automated Response — Azure Automation & Logic Apps (SOAR)](docs/automated-response-soar/page.md) | Logic App playbooks, Automation runbooks, Hybrid Runbook Worker; IOC-block and closure-sync automation |
| 6 | [Edge Firewall — FortiGate NGFW](docs/fortigate-ngfw/page.md) | Edge routing, firewall policy, CEF logging into Sentinel, automated IOC blocklist updates |
| 7 | [On-Premises Domain Controller & Infrastructure as Code](docs/onprem-dc-iac/page.md) | AD DS build (`corp.soclab.local`) and the Terraform / IaC that provisions the lab |
| 8 | [Jira Service Management (SOC Ticketing & Closure Automation)](docs/jira-itsm/page.md) | Auto-created incident tickets, analyst workflow, bidirectional status/closure sync |
| 9 | [Web Application Firewall (Azure Application Gateway WAF)](docs/waf-app-gateway/page.md) | App Gateway WAF in front of the web tier — OWASP rule set, blocked-request telemetry |
| 10 | **[Attack Simulation](docs/attack-simulation/)** | Red-team scenarios run against the lab and caught by the pipeline: |
| 10.1 | &nbsp;&nbsp;[OWASP Web Attack Chain](docs/attack-simulation/owasp-web-chain/page.md) | Web-exploitation chain against the vulnerable web tier (the attack source for Section 1) |
| 10.2 | &nbsp;&nbsp;[DC Credential Attacks — Kerberoasting → DCSync](docs/attack-simulation/dc-kerberos-dcsync/page.md) | Service-ticket roasting through `krbtgt` replication; Event 4769 & 4662 detections |
| 10.3 | &nbsp;&nbsp;[AD Enumeration Attack — Detect → Triage → Respond](docs/attack-simulation/ad-enum/page.md) | LDAP/SPN recon (BloodHound/SharpHound) with detection, hunt and response |

## Key findings

- **Edge auto-block works end-to-end:** real attacker IPs detected in Sentinel were pushed to the FortiGate as blocklist IOCs automatically, closing the loop without analyst action.
- **Identity attacks are catchable with native telemetry:** Kerberoasting (Event 4769, RC4 tickets) and DCSync (Event 4662, control-access right `0x100` / `DS-Replication-Get-Changes-All`) produced high-fidelity signals without third-party tooling.
- **XDR correlation reduces noise:** related alerts auto-stitched into single multi-stage incidents, giving one escalating story instead of scattered alerts.
- **AI triage is a force-multiplier, not an oracle:** the assistant accelerates summarisation and note-drafting while sensitive values are masked before they reach the model.

## A note on redaction

Every screenshot in this repo is sanitised. Masked: tenant/subscription IDs, the `onmicrosoft.com` domain, public IP, resource/object GUIDs, Bastion DNS GUID, on-prem SID, and **all credential material** (Kerberos keys, NT/LM hashes, WDigest hashes). Kept visible as narrative-critical: lab domain/host/account names (`corp.soclab.local`, `DC-CORP-01`, etc.), private RFC1918 addresses, MITRE technique IDs, and detection artefacts. No real secrets are exposed.

## Repository layout

```
.
├── README.md
└── docs/
    ├── diagrams/architecture.png
    ├── attack-cycle/             (page.md + NN-*.png)
    ├── azure-entra-id/           (page.md + NN-*.png)
    ├── defender/                 (page.md + NN-*.png)
    ├── ai-integration/           (page.md + NN-*.png)
    ├── automated-response-soar/  (page.md + NN-*.png)
    ├── fortigate-ngfw/           (page.md + NN-*.png)
    ├── onprem-dc-iac/            (page.md + NN-*.png)
    ├── jira-itsm/                (page.md + NN-*.png)
    ├── waf-app-gateway/          (page.md + NN-*.png)
    └── attack-simulation/
        ├── owasp-web-chain/      (page.md + NN-*.png)
        ├── dc-kerberos-dcsync/   (page.md + NN-*.png)
        └── ad-enum/              (page.md + NN-*.png)
```

---

*Built and documented by the lab owner. Adversary emulation performed only against self-owned lab infrastructure.*
