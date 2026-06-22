# Section 8 — Jira Service Management (SOC Ticketing & Closure Automation)

This section covers the ticketing and case-management layer of the SOC. Every
Sentinel/Defender incident is raised as a Jira Service Management work item in
the **SOC Operations** project, triaged (often by the AI bot) against SLAs,
worked through analyst queues, tracked on an operations dashboard, and — on
closure — synced back to Microsoft Sentinel automatically. It demonstrates a
realistic detect → ticket → triage → close → sync loop rather than alerts living
and dying in the SIEM.

The Jira site name has been masked throughout; all project, queue, ticket, and
automation detail is preserved.

---

## Project Health

The project summary gives the at-a-glance health of the SOC: work completed,
updated, and created in the last seven days, request-type breakdown, and a
status overview showing the split across **Triaged – Awaiting Analyst**, **Closed
– True Positive**, and **Closed – False Positive**.

![SOC Operations — project summary](./01-jira-project-summary-overview.png)

Scrolling the summary surfaces the status doughnut (54 total work items), team
workload, priority breakdown (predominantly Medium), and a live recent-activity
feed of analyst and automation changes.

![SOC Operations — status, workload, priority](./02-jira-project-summary-status-workload.png)

---

## Analyst Queues

Work is organised into purpose-built queues — **All open**, **High Priority
(Critical / Open)**, **Awaiting AI Triage**, **Under Investigation**, **Aging
Tickets (>4h)**, and **Recently Closed (7d)** — each with its own SLA timers.

![Queues — All open](./03-jira-queue-all-open.png)

The All-open queue is fed continuously from Sentinel: each row is a `SOC-NN`
Sentinel alert (beacon, FortiGate web attack, TI-IP, LDAP recon, DCSync, MFA
abuse), reported by `cybersoc`, sitting in **Triaged – Awaiting Analyst** with a
time-to-done countdown.

![Queues — All open (live alerts)](./04-jira-queue-all-open-alerts.png)

The Recently Closed queue shows resolved cases tagged **`ai-triaged`** and closed
as **True Positive**, demonstrating the full lifecycle through to closure.

![Queues — Recently Closed (7d)](./05-jira-queue-recently-closed.png)

---

## A Worked Ticket — SOC-82

A single ticket shows the depth carried on each case. **SOC-82** (LDAP Recon
against `MSOL_8af13d45b877`, 32 queries) records the originating Sentinel ARM
incident ID, the Defender incident ID, severity, and **SLAs** (time to first
response within 2h, time to done within 4h).

![SOC-82 — request detail](./06-jira-ticket-soc82-detail.png)

The AI triage bot has already weighed in via an internal comment:
**`AI Triage: FALSE_POSITIVE (85% confidence)`**, with structured reasoning
(the `MSOL_` prefix and ~2 queries/min rate are consistent with legitimate Entra
Connect synchronisation, not reconnaissance), a threat-intelligence section, and
recommended tuning actions — signed by the bot with a UTC timestamp.

![SOC-82 — AI triage comment](./07-jira-ticket-soc82-ai-triage.png)

---

## Operations Dashboard

A dedicated **SOC Operations Dashboard** aggregates the queue data into
analyst-facing widgets. The Critical-Open filter and the All-Open assignee pie
(68 total — 39 unassigned, 29 with `cybersoc`) give load and ownership at a
glance.

![Dashboard — Critical Open + assignee pie](./08-jira-dashboard-critical-open-pie.png)

The Awaiting-AI-Triage filter and the Created-vs-Resolved chart show intake
volume against closure rate over the last 30 days.

![Dashboard — Awaiting AI Triage + Created vs Resolved](./09-jira-dashboard-ai-triage-created-resolved.png)

The Closed-Last-7-Days panel rounds out the operational picture with recently
resolved cases.

![Dashboard — Closed Last 7 Days](./10-jira-dashboard-closed-7d.png)

---

## Closure-Sync Automation (Jira → Sentinel)

The loop is closed by two Jira automation flows that push case outcomes back to
Sentinel. The Automation view lists **`Sync Closure to Sentinel – FP`** and
**`Sync Closure to Sentinel – TP`**, both owned by `cybersoc`, scoped to SOC
Operations, and enabled.

![Automation — flows list](./11-jira-automation-flows-list.png)

Each flow follows the same shape: trigger on **Work item transitioned**, branch
**if status equals Closed – False Positive** (or True Positive), then **send a
web request** — an HTTP POST to the Logic App callback in `australiaeast` that
writes the verdict back to the Sentinel incident.

![Automation — Sync Closure to Sentinel (FP)](./12-jira-automation-sync-closure-fp.png)

![Automation — Sync Closure to Sentinel (TP)](./13-jira-automation-sync-closure-tp.png)

The automation audit log confirms the flows are firing in production, with
**SUCCESS** / **NO ACTIONS PERFORMED** outcomes (the latter when a transition
doesn't match the status branch) and sub-second execution times.

![Automation — audit log](./14-jira-automation-audit-log.png)

---

**What this section demonstrates:** a production-style SOC case-management
practice on Jira Service Management — SLA-bound queues, AI-assisted triage
captured on the ticket, an operations dashboard for situational awareness, and
bidirectional integration that syncs Jira closure verdicts back to Microsoft
Sentinel, so the SIEM and the ticketing system stay in agreement.
