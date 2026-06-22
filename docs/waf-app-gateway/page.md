# Section 9 — Web Application Firewall (Azure Application Gateway WAF)

This section covers the web-application protection layer in front of the lab's
deliberately vulnerable target (DVWA). An **Azure Application Gateway WAF
policy** (`waf-policy-dvwa`) running the OWASP Core Rule Set inspects inbound
HTTP traffic, and its detections feed the same SOC pipeline as the rest of the
estate. The policy is intentionally run in **Detection mode** so every rule
match is logged (not dropped), giving rich attack telemetry to triage rather
than silently blocking it.

---

## Policy & Configuration

The WAF policy lives under **Network security → Web Application Firewalls**:
`waf-policy-dvwa`, an Application Gateway WAF policy in `rg-soc-lab` (Australia
East), **Enabled**, in **Detection** mode.

![Web Application Firewalls — policy list](./01-waf-policies-list.png)

The policy Overview confirms the essentials — Detection mode, one association —
and exposes the configuration surfaces: policy settings, managed rules, custom
rules, associations, and log scrubbing.

![waf-policy-dvwa — overview](./02-waf-policy-overview.png)

Managed rules are the **OWASP 3.2** Core Rule Set — 187 rules across the standard
groups (protocol enforcement, method enforcement, scanner detection, SQLi, XSS,
RCE, LFI), all **Enabled** and scored via **Anomaly score** evaluation.

![Managed rules — OWASP CRS 3.2](./03-waf-managed-rules-owasp.png)

The policy is associated with the application gateway **`appgw-waf-dvwa`** in
`rg-soc-lab`, which is what actually fronts the DVWA workload.

![Associations — appgw-waf-dvwa](./04-waf-associations-appgw.png)

The resource visualizer shows the relationship cleanly: the WAF policy bound to
its application gateway.

![Resource visualizer — policy ↔ gateway](./05-waf-resource-visualizer.png)

---

## Detection Insights

WAF Insights turns the diagnostic logs into attack analytics. Over the sample
window, **125** requests were evaluated. Broken down by rule group, the traffic
is dominated by protocol enforcement and application attacks —
`REQUEST-920-PROTOCOL-ENFORCEMENT` (46), `REQUEST-942-APPLICATION-ATTACK-SQLI`
(36), blocking evaluation (16), XSS (12), RCE (7), LFI (4), scanner detection
(4). WAF Actions show **109 Matched / 16 Logged**, and because the policy is in
Detection mode there are no "Blocked" results.

![Insights — rule groups & actions](./06-waf-insights-rule-groups-actions.png)

The Top 50 rules and rules-over-time view names the specific signatures firing:
`920350` Host header is a numeric IP address (42), `942100` SQL Injection via
libinjection, `949110` Inbound Anomaly Score Exceeded, `942130` SQL tautology,
`913100` scanner user-agent, `930120` OS file access, `932160` RCE Unix shell —
a realistic mix of recon and OWASP Top-10 attack classes against DVWA.

![Insights — top rules & rules over time](./07-waf-insights-top-rules-over-time.png)

The requests-by-rule breakdown and time series reinforce the same picture,
showing how the matches cluster during the attack runs.

![Insights — requests by rule](./08-waf-insights-requests-by-rule.png)

Per-request **tracking IDs** correlate each detection back to a single
transaction, and the **top source IPs** panel attributes the traffic to its
origins. The Rule-for-Tracking-ID table ties each tracking ID to its rule,
action, and OWASP CRS version for forensic drill-down.

![Insights — tracking IDs & source IPs](./09-waf-insights-tracking-source-ips.png)

Finally, the WAF metrics charts quantify the volume: total requests, total
managed-rule matches (193), and the blocked vs non-blocked split over time
against `appgw-waf-dvwa`.

![Insights — WAF metrics](./10-waf-insights-metrics.png)

---

**What this section demonstrates:** a layer-7 web-application firewall standing
in front of a vulnerable target, running the OWASP Core Rule Set in Detection
mode, with full attack visibility — rule-group and per-rule breakdowns, source
attribution, per-request tracking, and metrics — that integrates into the SOC's
detection and triage workflow rather than operating as an opaque block list.
