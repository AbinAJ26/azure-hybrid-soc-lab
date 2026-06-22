# Automated Response — Azure Automation & Logic Apps (SOAR)

This is the **response** half of the SOC: how a Microsoft Sentinel incident turns into action without an analyst
touching a console. Four **Logic Apps** playbooks orchestrate the incident lifecycle — open a ticket, notify the team,
block the indicator, and sync the closure back — while the actual firewall block runs as a **PowerShell runbook** on an
**Azure Automation Account**, executed on a **Hybrid Runbook Worker** that can reach the FortiGate edge.

This section is split in two:

- **Part A — Logic Apps playbooks:** the four `PB-*` workflows that orchestrate detect → ticket → notify → block → close.
- **Part B — Automation Account & Hybrid Worker:** the runbook execution layer that performs the FortiGate block and reports back.

**Tech:** Azure Logic Apps (Consumption) · Microsoft Sentinel connector · Azure Automation (PowerShell 5.1 / 7.2 runbooks) · Hybrid Runbook Worker · Azure Key Vault · Microsoft Graph API · Jira REST API · Slack webhook · FortiGate NGFW

> 🔒 **Note on redaction:** Subscription ID, the tenant `onmicrosoft.com` domain, the signed-in account-email header,
> the Logic App **Workflow URL** (carries a SAS `sig` token), the Automation **job-run GUID**, and the hybrid-worker
> **VM resource ID** are masked in black. Attacker IPs, all playbook/runbook names, resource/group names, and the
> workflow designer logic are kept visible.

---

## Part A — Logic Apps playbooks

### The playbook set

![Logic Apps overview](./01-logic-apps-overview.png)

Four Consumption-tier Logic Apps in `rg-soc-lab`, all **Enabled**, each owning one stage of the incident lifecycle:

| Playbook | Role |
|---|---|
| `PB-Sentinel-to-Jira-IncidentTicket` | Opens a Jira ticket when Sentinel raises an incident |
| `PB-Notify-Slack` | Posts the incident to the SOC Slack channel |
| `PB-Response-BlockIOC` | Blocks attacker IPs at the firewall + uploads the IOC to Threat Intelligence |
| `PB-Jira-to-Sentinel-Closure` | Syncs ticket resolution back to the Sentinel/Defender incident |

### 1. Ticketing — `PB-Sentinel-to-Jira-IncidentTicket`

![PB-Sentinel-to-Jira designer](./02-pb-sentinel-to-jira-designer.png)

Triggered by **Microsoft Sentinel incident**, the flow composes the ticket body, pulls the Jira token / email / URL from
**Key Vault** (the `Get Jira *` steps), calls the Jira REST API over **HTTP** to create the issue, and sends a
confirmation email.

![PB-Sentinel-to-Jira overview](./03-pb-sentinel-to-jira-overview.png)

The overview confirms it's a stateful Consumption workflow (1 trigger, 6 actions) with a healthy run history.

### 2. Notification — `PB-Notify-Slack`

![PB-Notify-Slack designer](./04-pb-notify-slack-designer.png)

The simplest playbook: **Sentinel incident → HTTP POST** to the Slack incoming webhook (connection
`Sentinel-Slack-Integration`), so the SOC channel gets a real-time alert for every incident.

![PB-Notify-Slack overview](./05-pb-notify-slack-overview.png)

Sub-second runs (1 trigger, 1 action) — notification latency is negligible.

### 3. Containment — `PB-Response-BlockIOC`

![PB-Response-BlockIOC designer](./06-pb-response-blockioc-designer.png)

The core SOAR action. On a Sentinel incident it evaluates a **Condition**, extracts attacker IPs via
**Entities – Get IPs**, retrieves a secret, then loops (**For each**) over the IPs: an **HTTP** call fires the
Automation runbook to block the IP at FortiGate, **Threat Intelligence – Upload Indicators of Compromise (V2)** records
the IOC in Sentinel, and finally it **adds a comment to the incident** documenting the action.

![PB-Response-BlockIOC overview](./07-pb-response-blockioc-overview.png)

1 trigger, 8 actions — this is the playbook that bridges the cloud SIEM to the firewall.

### 4. Closure sync — `PB-Jira-to-Sentinel-Closure`

This is the largest playbook (1 trigger, **23 actions**), keeping ticket state and incident state in lock-step.

![Closure designer — variables](./08-pb-jira-to-sentinel-closure-designer-1.png)

An **HTTP request** trigger (called by Jira automation) initialises the working variables — `JiraTicketKey`,
`Resolution`, `SentinelClassification`, `SentinelReason`.

![Closure designer — secrets & Jira read](./09-pb-jira-to-sentinel-closure-designer-2.png)

It initialises the description/comment variables and pulls the `jira-email` secret from **Key Vault**…

![Closure designer — Jira REST + parse](./10-pb-jira-to-sentinel-closure-designer-3.png)

…then the `jira-api-token` secret, performs an **HTTP GET** against the Jira REST API to read the ticket, and
**parses the JSON** response into the description variable.

![Closure designer — conditions](./11-pb-jira-to-sentinel-closure-conditions.png)

A nested **Condition** tree maps the Jira resolution onto the correct Sentinel classification/reason via a set of
`Set variable` branches.

![Closure designer — Graph PATCH](./12-pb-jira-to-sentinel-closure-graph-patch.png)

Finally a **Condition** routes to an **HTTP PATCH to Microsoft Graph**, writing the resolved status back onto the
Defender/Sentinel incident — closing the loop.

![Closure overview](./13-pb-jira-to-sentinel-closure-overview.png)

The overview shows the stateful workflow with 23 actions and a consistent successful run history.

---

## Part B — Automation Account & Hybrid Worker

The firewall block doesn't run in the Logic App itself — it runs as a runbook on an Automation Account, on a worker that
sits where it can reach the FortiGate.

![Automation Account overview](./14-automation-account-overview.png)

The `hwg-fortigate` Automation Account in `rg-soc-lab` — the process-automation home for the response runbooks.

![Runbooks](./15-automation-account-runbooks.png)

Four published runbooks. The two that matter for response are **`Block-FortiGate-IP`** (PowerShell 7.2) and
**`Block-FortiGateI-P-51`** (PowerShell 5.1) — these connect to the FortiGate API and add the attacker IP to a blocked
address group.

![Hybrid worker groups](./16-automation-account-hybrid-worker-groups.png)

Runbooks that touch the firewall execute on a **User hybrid worker group**, `ahwg-fortigate`, rather than in the Azure
sandbox — so they run from inside the network with line-of-sight to the FortiGate.

![Jobs](./17-automation-account-jobs.png)

The job history for `Block-FortiGateI-P-51` — mostly **Completed**, all running on `ahwg-fortigate`. (A few **Failed**
attempts are kept visible; they're part of the honest operational record.)

![Block-FortiGate job output](./18-block-fortigate-job-output.png)

A single successful block, end to end. The runbook output shows the attacker IP **`112.74.38.239`** blocked, with
`"ok": true` and `create_address` / `add_to_group` both reporting `success` — i.e. the IP was added as a FortiGate
address object and pushed into the blocked group. **This is the proof the SOAR pipeline reaches all the way to the edge.**

![Hybrid worker group overview](./19-hybrid-worker-group-overview.png)

The `ahwg-fortigate` group detail — one registered hybrid worker, User group type, in `rg-soc-lab`.

![Hybrid worker VM](./20-hybrid-worker-vm.png)

The worker itself: **`vm-windows-soc`**, an **Extension-based (V2)** hybrid worker (`HybridWorkerForWindows`,
provisioning Succeeded) — the machine that actually executes the FortiGate block.

---

### How it ties together

```
Sentinel incident
   ├─ PB-Sentinel-to-Jira-IncidentTicket → Jira ticket
   ├─ PB-Notify-Slack                    → Slack alert
   └─ PB-Response-BlockIOC
          ├─ Threat Intelligence – Upload IOC (Sentinel)
          └─ HTTP → Automation runbook (Block-FortiGate*)
                       → Hybrid Worker (vm-windows-soc / ahwg-fortigate)
                          → FortiGate: block 112.74.38.239  ✅
Jira resolution → PB-Jira-to-Sentinel-Closure → HTTP PATCH Microsoft Graph → incident closed
```

A real attacker IP detected in the cloud SIEM, blocked at the on-network firewall, with the IOC recorded and the
incident closed bidirectionally — fully automated.
