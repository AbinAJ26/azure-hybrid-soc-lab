# Edge Firewall — FortiGate NGFW

The **FortiGate NGFW** (`fortigate-soc-lab`, FortiOS 7.4.11, deployed as a FortiGate-VM in Azure) is the edge of the
lab. Every internal VM reaches the internet through it, every inbound service is published through it, and — critically —
it's the device the SOAR pipeline from Section 5 actually programs: the `Block-FortiGate` runbook logs in as the
`soar-api` REST account and drops attacker IPs straight into the firewall's blocklist. This section walks the box from
platform to policy to the live attacker blocklist.

This section is organised as:

- **Part A — Platform & administrative access** (system, the SOAR API account)
- **Part B — Network** (interfaces, routing, DNS)
- **Part C — Firewall policy** (the rule base, NAT/VIPs)
- **Part D — The attacker blocklist** (address objects + group the SOAR pipeline writes to)
- **Part E — Security profiles / UTM** (AV, web filter, app control, IPS, WAF, SSL)
- **Part F — DoS protection & traffic logging**

**Tech:** Fortinet FortiGate-VM (FortiOS 7.4.11) · NAT mode · REST API admin (least-privilege) · Firewall policy · DoS policy · Virtual IPs (DNAT) · AntiVirus · Web Filter · Application Control · IPS · Web Application Firewall · SSL/SSH inspection

> 🔒 **Note on redaction:** The FortiGate **public/management IP** (`4.147.231.69`), the **serial number**, the
> **FortiCare license IP**, and one specific public **trusted-host `/32`** are masked in black. Attacker IPs in the
> blocklist, all private `10.0.x.x` IPs and subnet ranges, interface/policy/object names, and the `soar-api` username
> are kept visible — that's the portfolio value of this section. (Two judgment calls are noted at the end.)

---

## Part A — Platform & administrative access

![Dashboard status](./01-dashboard-status.png)

The system dashboard: `fortigate-soc-lab` running FortiOS 7.4.11 in **NAT mode** as a 2-vCPU / 8 GiB FortiGate-VM, with
AntiVirus, Web Filter, IPS and Application Control all licensed.

![Dashboard network widgets](./02-dashboard-network-widgets.png)

The same dashboard with the network and administrator widgets — a single HTTPS admin session, low CPU/memory, ~20
concurrent sessions.

### The SOAR API account (the link back to Section 5)

![New admin profile](./03-admin-profile-new.png)

A dedicated admin profile is built for automation rather than reusing `super_admin`.

![soar-api profile permissions](./04-soar-api-profile-permissions.png)

`soar-api-profile` is **least-privilege**: Firewall **Policy** and **Address** are Read/Write, but everything else
(System, Network, Security Profiles, VPN…) is None/Read. The automation can add a blocklist address and reference it —
and nothing more.

![Administrators list](./05-administrators-list.png)

The `soar-api` account is a **REST API Administrator** (API-key auth, not a password) bound to that profile. This is the
exact identity the Section 5 `Block-FortiGate` runbook authenticates as.

![Administrators — trusted hosts](./06-administrators-trusted-hosts.png)

The API account is further locked to **trusted source hosts** — the private hybrid-worker IP plus the Azure egress
ranges it calls from — so a leaked key can't be used from anywhere on the internet.

---

## Part B — Network

![Interfaces](./07-network-interfaces.png)

Two physical interfaces define the edge: **WAN-Internet (port1)** facing the Azure-fronted public side and
**LAN-Internal (port2)** at `10.0.2.4/24` facing the protected subnet, plus the `fortilink` and a NAT tunnel interface.

![LAN interface](./08-interface-lan-port2.png) ![WAN interface](./09-interface-wan-port1.png)

`port2` (LAN) is statically `10.0.2.4/24` with HTTPS/SSH/PING admin access; `port1` (WAN) pulls `10.0.1.4` via DHCP from
the Azure fabric (the public IP is NAT'd to it upstream).

![NAT tunnel interface](./10-interface-nat-tunnel.png)

The `naf.root` tunnel interface used for NAT.

![DNS settings](./11-dns-settings.png)

DNS resolves via `8.8.8.8` / `1.1.1.1` with FortiGuard rating servers for category lookups.

![Static routes](./12-static-routes.png) ![Static route edit](./13-static-route-edit.png)

A static route sends the `10.0.10.0/24` on-prem/AD subnet back through `10.0.2.1` on the LAN interface, stitching the
hybrid network together.

![Routing overview](./14-routing-overview.png)

The consolidated routing table — default route out WAN, connected LAN/WAN subnets, and the static hop to the AD subnet.

---

## Part C — Firewall policy

![Firewall policy table](./15-firewall-policy-table.png)

The rule base, read top-down per interface pair. **Outbound (LAN→WAN):** `Deny-Blocklist` first (drops traffic to known
-bad IPs), then `LAN-to-WAN-Allow` and `Allow-OnPrem-to-Internet` with full UTM. **Inbound (WAN→LAN):**
`WAN-to-WebServer` and `Allow-RDP-Inbound` to the published VIPs, then a catch-all `Deny-All-Inbound`.

![Firewall policy — security profiles](./16-firewall-policy-profiles.png)

Each allow rule carries a stack of security profiles (AV, web filter, app control, IPS, SSL inspection) — the hover shows
the bundle applied to the web-server rule.

### Outbound rules

![LAN-to-WAN-Allow a](./17-policy-lan-to-wan-allow-a.png) ![LAN-to-WAN-Allow b](./18-policy-lan-to-wan-allow-b.png)

`LAN-to-WAN-Allow` (ID 1): internal VMs to the internet with **NAT**, full UTM, and **all-session logging** — this is the
rule generating the forward-traffic logs the SIEM ingests (515 hits).

![Allow-OnPrem-to-Internet a](./19-policy-allow-onprem-internet-a.png) ![Allow-OnPrem-to-Internet b](./20-policy-allow-onprem-internet-b.png)

`Allow-OnPrem-to-Internet` (ID 4): the AD subnet restricted to NTP/HTTPS/DNS only, still under full UTM.

### Inbound rules (published services)

![WAN-to-WebServer a](./21-policy-wan-to-webserver-a.png) ![WAN-to-WebServer b](./22-policy-wan-to-webserver-b.png)

`WAN-to-WebServer` (ID 2): public HTTP to the DVWA target via `VIP-WebServer`, hardened with `block-high-risk`
application control and the `protect-server` IPS sensor. *(The same policy captured in the earlier session:
[23](./23-policy-wan-to-webserver-alt-a.png) / [24](./24-policy-wan-to-webserver-alt-b.png).)*

![Allow-RDP-Inbound a](./25-policy-allow-rdp-inbound-a.png) ![Allow-RDP-Inbound b](./26-policy-allow-rdp-inbound-b.png)

`Allow-RDP-Inbound` (ID 6): RDP to the target host via `VIP-RDP-Target`, under IPS.

### Deny rules

![Deny-Blocklist](./27-policy-deny-blocklist.png)

`Deny-Blocklist` (ID 5): source = the **`Blocklist`** address group → **DENY**. This is the rule the SOAR pipeline's
blocklist feeds.

![Deny-All-Inbound](./28-policy-deny-all-inbound.png)

`Deny-All-Inbound` (ID 3): the explicit catch-all that logs every unsolicited inbound attempt.

### NAT / Virtual IPs

![Virtual IPs](./29-virtual-ips.png) ![VIP-WebServer](./30-vip-webserver.png) ![VIP-RDP-Target](./31-vip-rdp-target.png)

Two DNAT Virtual IPs publish internal services: `VIP-WebServer` maps public:80 → `10.0.2.6:80` (DVWA) and
`VIP-RDP-Target` maps public:3389 → `10.0.2.5:3389`.

---

## Part D — The attacker blocklist

This is where the firewall meets the SOC pipeline.

![Block address objects](./32-addresses-block-objects.png)

A set of `block_<ip>/32` address objects — each one a **real attacker IP** observed against the lab and pushed here by
the `Block-FortiGate` runbook (plus the `IOC-203.0.113.45` indicator and the SSL-VPN range).

![Blocklist address group](./33-address-group-blocklist.png)

Those objects roll up into the **`Blocklist`** address group, which is exactly what the `Deny-Blocklist` policy
references. **Detect in the cloud SIEM → SOAR runbook → address object created → added to this group → dropped at the
edge.** End to end.

---

## Part E — Security profiles (UTM)

![AntiVirus](./34-av-profile.png) ![Web Filter](./35-webfilter-profile.png) ![Application Control](./36-appcontrol-profile.png)

`av-default` (flow-based block + outbreak prevention), `webfilter-default` (category blocking of liable/malicious
content), and `appctrl-default` (blocks Tor/P2P/proxies/botnet).

![IPS protect-server](./37-ips-protect-server.png) ![IPS add signatures](./38-ips-add-signatures.png)

`protect-server` is a targeted IPS sensor for the DVWA host — Critical/High server-side signatures set to **Block** with
packet logging, plus botnet C&C scanning.

![WAF protect-webserver](./39-waf-protect-webserver.png) ![WAF constraints](./40-waf-constraints-http-method.png)

`protect-webserver` is a Web Application Firewall profile for DVWA: SQLi, XSS, traversal and known-exploit signatures set
to Block, with HTTP constraint and method enforcement.

![SSL inspection](./41-ssl-certificate-inspection.png)

`certificate-inspection` handles the SSL/SSH inspection used by the inbound policies.

![Application signatures](./42-application-signatures.png) ![IPS signatures](./43-ips-signatures.png)

The underlying FortiGuard signature databases the profiles draw on — 2,414 application signatures and 5,864 IPS
signatures (CVE-mapped).

---

## Part F — DoS protection & traffic logging

![DoS policy](./44-dos-policy.png)

`DoS-Protection-Inbound` on the WAN interface: L3/L4 anomaly sensors (SYN flood, port scan, UDP flood…) set to **Block**
above tuned thresholds.

![Forward traffic log](./45-forward-traffic-log.png)

Finally, the forward-traffic log — every allowed session logged with source, destination, application and policy ID.
This is the raw feed that flows into the SIEM and closes the loop back to Section 1's detection pipeline.

---

### Judgment calls (flagged for review)

- **Trusted-host IPs kept visible** in [06](./06-administrators-trusted-hosts.png): the private hybrid-worker `/32`
  and the broad Azure egress `/16` ranges are kept (they demonstrate the API is locked to Azure source ranges). The one
  specific public `/32` on the earlier [05](./05-administrators-list.png) was masked. Say the word if you'd rather mask
  the Azure ranges too.
- **Outbound destination IPs kept visible** in the traffic log ([45](./45-forward-traffic-log.png)): these are benign
  Microsoft/Azure service IPs the internal VMs connected to — not attacker IPs and not the lab's own addresses — so I
  left them as normal log content.
