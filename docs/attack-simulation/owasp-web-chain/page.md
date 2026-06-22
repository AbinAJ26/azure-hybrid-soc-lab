# Section 10 — Attack Simulation: OWASP Web Attack Chain

**End-to-end validation of the SOC.** This section runs a series of real OWASP web attacks against an intentionally vulnerable application, then follows the resulting signal the whole way through the pipeline — Azure Application Gateway WAF → Microsoft Sentinel analytics → Defender XDR incident → email notification → Jira ticket → AI triage. It demonstrates that the detections, automation, and response workflows built across the rest of this lab actually fire on live adversary activity.

**Target:** Damn Vulnerable Web Application (DVWA), hosted on the Linux web VM and published through the Azure **Application Gateway WAF** running the **OWASP Core Rule Set 3.2** in **Detection mode**. The WAF logs rule matches to `ApplicationGatewayFirewallLog`; a Sentinel analytics rule (`WAF - OWASP Attack Detected (App Gateway)`) aggregates those matches by source IP and attack type. This Layer-7 application detection complements the FortiGate perimeter IPS (network layer) documented in Section 6.

**MITRE ATT&CK:** `T1190 — Exploit Public-Facing Application` (Tactic: Initial Access).

> Note on redaction: the originating source IPs have been masked throughout. `127.0.0.1` (loopback) is left visible. Attack payloads, OWASP rule IDs, hostnames, and workspace names are intentionally preserved — they are the technical substance of the case study.

---

## 1. The Attack — offensive simulation against DVWA

Several OWASP attack classes were executed against DVWA to generate distinct WAF rule matches.

### SQL Injection — UNION-based credential extraction
A `UNION SELECT user, password FROM users` injection pulls the full username/password-hash table straight out of the application database — the classic confidentiality-impact demonstration. This triggers OWASP CRS **942xxx** (SQLi) rules.

![SQL injection UNION dump](./10-01-attack-sqli-union-dump.png)

### Command Injection — remote command execution
The "Ping a device" field is abused to chain an OS command, dumping `/etc/passwd` from the underlying Linux host and proving arbitrary command execution. This triggers CRS **932xxx** (RCE) rules.

![Command injection /etc/passwd](./10-02-attack-command-injection.png)

### Reflected XSS — script execution in the browser
A reflected `<script>` payload echoes back unsanitised and executes in the victim's browser. This triggers CRS **941xxx** (XSS) rules.

![Reflected XSS alert](./10-03-attack-xss-reflected.png)

Additional CSRF and scanner/reconnaissance activity (CRS **913xxx**) was also generated; all of it surfaces in the detection layer below.

---

## 2. Detection — Sentinel analytics → Defender XDR

### Alert generation
The WAF activity produces a stream of `WAF - OWASP Attack Detected (App Gateway)` alerts in Defender XDR, sitting alongside the AD-attack detections (LDAP Recon, DCSync) from other lab scenarios — a realistic mixed alert queue.

![Defender alerts list](./10-04-defender-alerts-list.png)

### Alert detail and WAF-log evidence
Drilling into an alert shows the analytics-rule logic and the underlying `ApplicationGatewayFirewallLog` evidence: each source IP correlated to its attack types, hit counts, matched OWASP rule IDs, and the exact DVWA URIs targeted. The Evidence panel lists the three participating IPs, each marked **Suspicious**.

![Alert detail with WAF evidence](./10-05-defender-alert-evidence.png)

### Incident correlation
Defender groups the related alerts into a single incident — **Incident #57** — with an attack-story view tying 11 alerts and the three source IPs together into one investigable case, mapped to T1190.

![Incident 57 attack story](./10-06-defender-incident-57.png)

### Proactive threat hunting
The same telemetry is queryable in Advanced Hunting. This KQL query over `AzureDiagnostics` / `ApplicationGatewayFirewallLog` filters to SQL-injection rule IDs (`942xxx`) and surfaces the matched requests — including the injection payloads in `requestUri_s` — demonstrating hunt capability beyond the scheduled rule.

![Advanced hunting KQL — SQL injection](./10-07-defender-hunting-sqli.png)

---

## 3. Response — notify, ticket, triage

### Email notification
The Sentinel incident fires the automation pipeline, which emails a formatted **New SOC Incident** notification (title, incident number, severity, description, and a deep link to the Defender portal), closing the detect-to-notify loop.

![SOC incident email](./10-08-email-soc-incident.png)

### Jira ticket
The same automation auto-creates a Jira Service Management ticket (**SOC-52**) with the Sentinel ARM ID, Defender incident ID, severity, and SLA timers — putting the incident into a trackable analyst queue.

![Jira ticket SOC-52](./10-09-jira-ticket-soc52.png)

### AI triage
An AI triage bot enriches and classifies the ticket automatically: here it returns **FALSE_POSITIVE (75% confidence)**, correctly reasoning that the alerts originate from authorised security testing against an intentionally vulnerable app in a lab (Detection-mode WAF, `rg-soc-lab` / `law-soc-lab`), with MITRE context and recommended actions — exactly the kind of analyst-fatigue reduction a real SOC needs.

![Jira AI triage](./10-10-jira-ai-triage.png)

---

## Outcome

A single set of hands-on-keyboard web attacks was followed end to end: **executed → detected by the WAF → correlated into a Sentinel/Defender incident → huntable in KQL → notified by email → ticketed in Jira → triaged by AI.** This validates the full detection-and-response chain built throughout the lab against genuine OWASP Top 10 activity, with clean MITRE mapping to T1190.

**Skills demonstrated:** web application exploitation (SQLi, RCE, XSS, CSRF), Azure WAF / OWASP CRS, Sentinel analytics rules, Defender XDR incident correlation, KQL threat hunting, SOAR-style notification/ticketing automation, and AI-assisted alert triage.
