# Cloud Environment & Identity — Azure & Microsoft Entra ID

The foundation the SOC runs on: a hybrid **Microsoft Entra ID** identity layer (with on-premises Active Directory sync,
Conditional Access, and Identity Protection) sitting on top of a segmented **Azure** environment (VMs, a FortiGate-routed
virtual network, Bastion, centralized logging, and a Key Vault for secrets).

This section is split in two:

- **Part A — Identity (Entra ID):** tenant, users, hybrid AD sync, groups/RBAC, app registrations, Conditional Access, Identity Protection.
- **Part B — Infrastructure (Azure):** resource group, compute, networking, Bastion, topology, log collection, secrets management.

**Tech:** Microsoft Entra ID (P2) · Entra Connect (hybrid AD) · Conditional Access · Entra ID Protection · Azure (VMs, VNet, NSGs, Route Tables, Bastion) · Azure Monitor / Data Collection Rules · Azure Key Vault · FortiGate NGFW

> 🔒 **Note on redaction:** Tenant ID, subscription ID, the tenant's `onmicrosoft.com` domain, public IP, object/resource GUIDs, the on-prem SID/immutable ID, and the signed-in account email are masked in black. RFC1918 private IPs (`10.0.x.x`) and Key Vault secret *names* are shown intentionally — they're the architecture being demonstrated, are non-routable / non-sensitive, and (for the vault) no secret *values* are ever displayed.

---

# Part A — Identity (Microsoft Entra ID)

## Tenant

The Entra tenant runs **Entra ID Premium P2** with an **Identity Secure Score of ~82%**, hybrid **Entra Connect enabled**,
and a small, deliberate directory (9 users / 7 groups / 3 app registrations).

![Entra admin center — tenant overview](./01-entra-tenant-overview.png)

The same directory from the Azure portal's Entra blade — license tier, object counts, and a healthy Entra Connect sync.

![Default Directory overview](./02-entra-default-directory-overview.png)

## Users & Hybrid Identity

A realistic directory of human and service accounts — analysts (`SOC Analyst`, `SOC Manager`), admins (`SOC Admin`),
service principals (`SQL Service`, `svc-mdi`), the sync account (`Entra Connect Sync`), and an `Attacker Sim` account used
to generate the attack traffic.

![Users — directory](./03-entra-users-directory.png)

Drilling into a synced user shows the **hybrid identity** wiring end-to-end: on-premises sync enabled, the AD distinguished
name (`CN=Alice Smith,…,DC=corp,DC=soclab,DC=local`), SAM account name, and the on-prem UPN — i.e. an Active Directory
account projected into Entra.

![User detail — hybrid identity](./04-entra-user-hybrid-identity-alice.png)

## Groups & RBAC

Security groups synced **from Windows Server AD** (`ADSyncAdmins`, `DnsAdmins`, etc.) confirm the on-prem → cloud group flow.

![Groups — on-prem synced](./05-entra-groups-onprem-synced.png)

A cloud-native security group (`SOC-Admin`) used for role assignment — assigned membership, security type, cloud source.

![Group detail — SOC-Admin](./06-entra-group-soc-admin.png)

## App Registrations & Hybrid Sync

Three app registrations back the lab's automation: the **Entra Connect provisioning** app and the custom **SOC Assistant**
API/UI apps.

![App registrations](./07-entra-app-registrations.png)

Entra Connect itself — **sync enabled** with **Password Hash Sync**, last sync under an hour — the engine keeping AD and Entra aligned.

![Entra Connect — hybrid sync](./08-entra-connect-hybrid-sync.png)

## Conditional Access (Zero Trust)

Six Conditional Access policies enforce a layered, zero-trust access model — MFA for admins and all users, blocking legacy
auth, and **risk-based** controls tied to Identity Protection signals.

![Conditional Access — policies](./09-entra-conditional-access-policies.png)

**CA01 — Require MFA for admin roles:** MFA enforced as the grant control for privileged access.

![CA01 — Require MFA for admin roles](./10-entra-ca01-require-mfa-admin.png)

**CA03 — Require MFA on sign-in risk:** triggers on **High + Medium** sign-in risk for all users…

![CA03 — MFA on sign-in risk](./11-entra-ca03-mfa-signin-risk.png)

…with **Require MFA** as the enforced grant.

![CA03 — grant controls](./12-entra-ca03-grant-controls.png)

**CA04 — Password change on user risk:** applies to all users with the break-glass account excluded…

![CA04 — password change on user risk](./13-entra-ca04-password-change-user-risk.png)

…conditioned on **High user risk**…

![CA04 — user-risk condition](./14-entra-ca04-user-risk-condition.png)

…enforcing a **password change** as the grant control.

![CA04 — grant controls](./15-entra-ca04-grant-controls.png)

## Identity Protection

Entra ID Protection monitors the directory for risky users and sign-ins — here, a clean baseline with no active detections.

![ID Protection — risky users](./16-entra-id-protection-risky-users.png)

---

# Part B — Infrastructure (Microsoft Azure)

## Resource Group

Everything lives in one resource group (`rg-soc-lab`) in Australia East — workbooks, App Insights, Sentinel API connections,
Bastion, and more across ~76 resources.

![Resource group — overview](./17-azure-resource-group-overview.png)

Scrolling reveals the SOC toolchain: the FortiGate-CEF and Windows/DC **data collection rules**, the **Function Apps**
(`func-soc-assistant`, `func-soc-fortigate-block`, `func-soc-triage-bot`), the FortiGate automation account, the **Key Vault**,
and the **Log Analytics workspace** (`law-soc-lab`).

![Resource group — resources](./18-azure-resource-group-resources.png)

## Compute

Six VMs make up the lab: a domain controller, the FortiGate NGFW, the DVWA web target, a syslog collector, a Windows SOC
box, and a Windows 11 client — all running, all `Standard_D2s_v3`.

![Virtual machines — inventory](./19-azure-virtual-machines-inventory.png)

**DC-CORP-01** — Windows Server 2025 domain controller on the on-prem subnet (`10.0.10.10`).

![VM — domain controller](./20-azure-vm-domain-controller.png)

**vm-linux-web** — Ubuntu 24.04 hosting DVWA, the published attack target (`10.0.2.6`, internal subnet).

![VM — Linux web (DVWA)](./21-azure-vm-linux-web.png)

**vm-syslog-server** — Ubuntu 24.04 syslog collector (`10.0.2.7`).

![VM — syslog server](./22-azure-vm-syslog-server.png)

**WIN11-CLIENT-01** — Windows 11 client endpoint on the on-prem subnet (`10.0.10.4`).

![VM — Windows 11 client](./23-azure-vm-win11-client.png)

## Networking

The lab VNet (`vnet-soc-lab`, `10.0.0.0/16`) is segmented into subnets with Azure-provided DNS.

![Virtual network — overview](./24-azure-virtual-network-overview.png)

The NIC layout shows the addressing across the estate — note the FortiGate's two interfaces (`10.0.2.4` LAN / `10.0.1.4` WAN),
the bridge that all routing pivots around.

![Network interfaces](./25-azure-network-interfaces.png)

Network Security Groups enforce per-segment firewalling (`nsg-dc-onprem`, `nsg-fortigate`, `nsg-internal`, WAF NSGs).

![Network security groups](./26-azure-network-security-groups.png)

The internal route table forces **all egress (`0.0.0.0/0`) through the FortiGate** virtual appliance (`10.0.2.4`) — traffic is
inspected, not free-flowing.

![Route table — internal](./27-azure-route-table-internal.png)

The on-prem route table does the same for the DC/client subnet, sending its default route to the FortiGate.

![Route table — on-prem via FortiGate](./28-azure-route-table-onprem-fortigate.png)

**Azure Bastion** provides browser-based, just-in-time VM access with no public RDP/SSH exposure.

![Bastion](./29-azure-bastion.png)

## Topology

The firewall subnet — the FortiGate NGFW with its NSG and public IP front and center.

![VNet topology — firewall subnet](./30-azure-vnet-topology-firewall-subnet.png)

The internal subnet — the WAF pair, SOC box, syslog, web target, and FortiGate LAN interface, all wired through their NICs.

![VNet topology — internal subnet](./31-azure-vnet-topology-internal-subnet.png)

The Bastion and on-prem subnets, each guarded by its own NSG.

![VNet topology — bastion / on-prem](./32-azure-vnet-topology-bastion-onprem.png)

## Log Collection (Azure Monitor)

Data Collection Rules pipe the right logs to Azure Monitor / Sentinel — Windows security events from the DC and Windows hosts,
and **FortiGate CEF over Linux syslog**.

![Monitor — data collection rules](./33-azure-monitor-data-collection-rules.png)

The coverage view shows which VMs are wired to which DCRs — useful for spotting blind spots in log collection.

![Monitor — DCR coverage](./34-azure-monitor-dcr-coverage.png)

## Secrets Management

Every credential the pipeline needs — FortiGate admin/API, Jira token, VirusTotal/AbuseIPDB/Anthropic API keys, VM passwords —
lives in **Azure Key Vault** (`kv-soc-lab-cy26`), not hardcoded. Secret *names* shown; values are never exposed.

![Key Vault — secrets](./35-azure-key-vault-secrets.png)

---

### Summary

A hybrid identity foundation (AD synced to Entra, zero-trust Conditional Access, Identity Protection) layered over a
segmented Azure environment where **all traffic is routed through a FortiGate NGFW**, VMs are reached only via Bastion,
logs are centralized through Data Collection Rules, and every secret is held in Key Vault — the secure, monitored base the
detection-and-response pipeline is built on.
