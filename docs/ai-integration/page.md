# AI-Augmented SOC — The SOC Assistant & AI Triage Bot

This section covers the lab's AI layer: a custom **SOC Assistant** (a read-only conversational analyst backed by
Microsoft Sentinel, Defender, and Claude) and an autonomous **AI Triage Bot** that grades incoming Sentinel incidents,
writes its verdict and reasoning into Jira, and hands the analyst a ready-to-action ticket. Both run as Azure Function
Apps, authenticate through Entra ID, and pull their model key from Key Vault — no secrets in code.

It builds directly on the detections in [Section 3](../section3-defender/page.md): the same FortiGate web-attack
incidents that fire the Sentinel analytics rules are the ones the assistant investigates and the bot triages here.

**Tech:** Azure Functions (Python, Flex Consumption) · Anthropic Claude (`claude-sonnet-4-6`) · Microsoft Sentinel (KQL) · Microsoft Defender · Entra ID app registrations + JWT auth · Azure Key Vault (managed identity) · Azure Automation (PowerShell runbook on a Hybrid Worker) · Logic Apps playbooks · Jira Service Management · AbuseIPDB / VirusTotal / Talos threat intel

> 🔒 **Note on redaction:** Tenant/subscription IDs, Entra object/application IDs and identifier URIs, the
> `onmicrosoft.com` / `outlook.com` tenant account, the two public IPs, and the Jira instance subdomain are masked.
> **Kept on purpose:** function-app and resource names, the full function source (which reads secrets from Key Vault
> *by name* rather than embedding them), the model name, IOC values and attacker IPs under analysis, MITRE mappings,
> and the AI's reasoning output.

---

## 1. The SOC Assistant — a conversational analyst

A purpose-built read-only assistant that an analyst can ask about incidents, alerts, sign-ins, device activity, or
IP/hash reputation in plain English.

![SOC Assistant landing](./01-soc-assistant-landing.png)

The interface is intentionally minimal — a single chat box with quick-start prompts ("High severity incidents in last
24h", "Failed sign-ins grouped by user today", "Is 8.8.8.8 malicious?") and a status line showing its three backends:
**Sentinel · Defender · Claude**.

![Capabilities](./02-soc-assistant-capabilities.png)

Asked what it can do, the assistant lays out its scope: investigate incidents and alerts, write and run KQL against the
workspace, perform IP/hash reputation lookups, and suggest triage next steps.

### Reputation lookup — a benign verdict

![Benign IP verdict](./03-ip-reputation-benign.png)

Given an IP, the assistant returns a structured verdict. Here `185.125.188.57` comes back **low risk / likely benign** —
AbuseIPDB 12/100, VirusTotal 0/54 malicious, owned by Canonical (Ubuntu) — with a plain-English explanation that the
traffic is almost certainly Ubuntu package updates.

### Investigating an incident end to end

![Incident breakdown](./04-incident-breakdown-summary.png)

Asked to break down the *"FortiGate Web Attack from 10.0.1.4"* incident, it produces a full summary table — incident
number, severity, status, **MITRE T1190 (Exploit Public-Facing Application)**, activity window, and alert count — pulled
live from Sentinel.

![Traffic findings](./05-incident-traffic-findings.png)

It then digs into the raw FortiGate logs, flagging the repeated high-frequency connections to the Azure platform IP and
the **IMDS endpoint (169.254.169.254)** as a possible managed-identity token-theft attempt, and notes the source is an
internal RFC1918 host — so the actor is inside the network.

![KQL executed](./06-incident-kql-executed.png)

Transparency by design: the assistant shows the exact **KQL it executed** (`SecurityIncident`, `SecurityAlert`,
`CommonSecurityLog`) so the analyst can verify or reuse the queries rather than trust a black box.

### Triaging a live external attack

![Malicious alert summary](./07-alert-summary-malicious.png)

For *"ID 81: FortiGate Web Attack from 144.202.92.17"* it summarises the alert — Medium, T1190, attacker
`144.202.92.17` hitting internal DVWA over HTTP — and immediately enriches the source IP.

![Malicious IP reputation](./08-ip-reputation-malicious.png)

The reputation lookup confirms the threat: **AbuseIPDB 100/100 (272 reports)**, VirusTotal flagging it malicious, hosted
on Vultr — a known abuse-prone VPS provider. It explains what happened and gives prioritised next steps: block the IP,
investigate the target, verify DVWA exposure, correlate logs, escalate.

![KQL executed](./09-alert-kql-executed.png)

Again it surfaces the underlying `SecurityAlert` KQL, keeping the investigation fully auditable.

---

## 2. Autonomous triage → Jira

Beyond the interactive assistant, a scheduled **AI Triage Bot** grades new Sentinel incidents on its own and writes the
result straight into the ticketing system.

![Jira AI triage ticket](./10-jira-ai-triage-true-positive.png)

Ticket **SOC-58** was triaged automatically: a verdict of **TRUE_POSITIVE at 95% confidence**, structured reasoning
(100% AbuseIPDB confidence, 273 reports, multi-vendor VirusTotal hits, FortiGate volume pattern, Vultr hosting),
inline VirusTotal / AbuseIPDB / Talos links, and recommended actions — all stamped *"Triaged by AI Bot"*, moved to
**Triaged – Awaiting Analyst**, tagged `ai-triaged`, and bound to SLA timers. The analyst opens a finished investigation
instead of a blank alert.

---

## 3. AI Triage Bot — operations dashboard

A dedicated Sentinel workbook tab monitors the bot itself, so its reliability is observable.

![Bot dashboard](./11-ai-triage-bot-dashboard.png)

The **AI Triage Bot Dashboard** tracks execution volume — **257 runs** over the period — alongside performance and
verdict trends.

![Bot performance](./12-ai-triage-bot-performance.png)

Performance and reliability: duration percentiles (max/p95 ~94.8K ms, avg ~30.6K ms) and a **100% success rate
(257/257)** with zero errors over the window.

---

## 4. Under the hood — architecture

How it's actually built: three Function Apps, Entra-secured auth, Key Vault for secrets, and an Automation runbook for
the firewall action.

![Function Apps](./13-function-apps.png)

Three Python Function Apps on Flex Consumption back the AI layer: **`func-soc-assistant`** (the chat API),
**`func-soc-triage-bot`** (the autonomous grader), and **`func-soc-fortigate-block`** (the firewall-action proxy).

![Function Apps list](./14-function-apps-list.png)

The same three apps from the resource browser, all running in Australia East.

![Assistant function code](./15-assistant-function-code.png)

The assistant's `function_app.py` shows the design clearly: `DefaultAzureCredential` + Key Vault `SecretClient` to fetch
the Claude key **by name** (`claude-api-key`), the model pinned to `claude-sonnet-4-6`, and **Entra JWT validation**
(`PyJWKClient`) so only authenticated SOC users can call it — secrets never appear in source.

![Triage bot function code](./16-triage-bot-function-code.png)

The triage bot's code follows the same Key Vault pattern, with config for the Jira project key, a triage look-back
window, and the `ai-triaged` label it applies to processed incidents.

![FortiGate-block function code](./17-fortigate-block-function-code.png)

`func-soc-fortigate-block` is a thin proxy: it exposes a `POST /fortigate-block` route that performs the two FortiGate
API calls (create address + add to block group) with TLS verification disabled — the `curl -k` equivalent a Logic App
HTTP action can't do against the lab's self-signed management endpoint.

![FortiGate-block runbook](./18-fortigate-block-runbook.png)

The alternative response path is an Azure Automation **PowerShell runbook** (`Block-FortiGate`) running on an in-VNet
**Hybrid Worker**: 5.1-compatible cert bypass, **429 retry with exponential backoff**, its API token read from an
*encrypted Automation variable*, and triggered by webhook from the Sentinel playbook.

![Public IP addresses](./19-public-ip-addresses.png)

The perimeter the block-action targets: two public IPs — the Bastion host and the FortiGate NGFW (`vm-fortigate-ngfw193`)
— both Standard SKU. (Network build detail expands in Sections 5 and 7.)

![App registrations](./20-app-registrations.png)

Auth is split into two Entra app registrations — **`soc-assistant-api`** (the protected backend) and
**`soc-assistant-ui`** (the front end) — both activated, following the standard API/client separation.

![App registrations list](./21-app-registrations-list.png)

The same two registrations in the all-applications view.

![API permissions](./22-api-permissions.png)

`soc-assistant-ui` is granted exactly what it needs: Microsoft Graph **User.Read** and a delegated
**`access_as_user`** scope on `soc-assistant-api` ("Access SOC Assistant"), plus the standard `openid` / `profile` /
`offline_access` — least-privilege, delegated, no application-level grants.

![Granting delegated access](./23-api-permissions-grant.png)

The permission grant itself: **delegated** `access_as_user`, so the API always acts as the signed-in analyst rather than
as a standing daemon identity.

---

*The SOC Assistant, triage bot, FortiGate-block function/runbook, and Sentinel workbook are original lab work. Secrets
are stored in Key Vault and fetched by managed identity at runtime; IOC values and attacker IPs under analysis are
non-sensitive and shown intentionally, while tenant/subscription/object identifiers are masked.*
