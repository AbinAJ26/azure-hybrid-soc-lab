# Section 7 — On-Premises Domain Controller & Infrastructure as Code

This section covers the on-premises identity foundation of the hybrid lab — the
Active Directory domain controller `DC-CORP-01` and its domain-joined Windows 11
client — and the Terraform workflow used to manage the supporting Azure
infrastructure as code. Together they demonstrate the "hybrid" half of the SOC
lab: a real AD forest that synchronises to Entra ID, accessed entirely through
Azure Bastion with no public RDP/SSH exposure, and reproducible infrastructure
defined in version-controllable HCL rather than click-ops.

All host access in this section is via **Azure Bastion** (browser-based,
just-in-time), so every screenshot is taken inside the Bastion session.

---

## Part A — On-Premises Domain Controller (`DC-CORP-01`)

The domain controller anchors the `corp.soclab.local` forest. Server Manager is
the starting point — a freshly surfaced dashboard before drilling into the
server's role and identity configuration.

![Server Manager — dashboard](./01-dc-server-manager-dashboard.png)

The Local Server view confirms the build: **`DC-CORP-01`** joined to
**`corp.soclab.local`**, running **Windows Server 2025 Datacenter Azure
Edition**, with **Microsoft Defender Firewall (Domain: On)** and **Defender
Antivirus real-time protection** enabled, Remote Desktop and Remote SSH access
on, and IPv4 assigned by DHCP.

![Local Server — DC-CORP-01 properties](./02-dc-local-server-properties.png)

The host-level System settings page, signed in as `corpadmin@corp.soclab.local`,
shows the DC running as an Azure virtual machine.

![DC — system settings](./03-dc-system-settings.png)

Active Directory Users and Computers exposes the directory itself. The Users
container holds the lab's identity estate: **Alice Smith** (the synced standard
user), the `corpadmin` administrator, the built-in privileged groups (Domain
Admins, Enterprise Admins, etc.), the directory-sync account
**`MSOL_8af13d45b877`** — the target of the DCSync detections elsewhere in the
portfolio — and service accounts including `svc-mdi`, `SQL Service`, and the
`ADSync*` delegation groups.

![AD DS — Users (Alice Smith)](./04-adds-users-alice-smith.png)

The Computers container confirms the client **`WIN11-CLIENT-01`** is joined to
the domain.

![AD DS — Computers (WIN11-CLIENT-01)](./05-adds-computers-win11-client.png)

Microsoft Entra Connect provides the hybrid bridge — the engine that
synchronises the on-prem `corp.soclab.local` directory up to Entra ID (Password
Hash Sync), tying this section back to the identity coverage in Section 2.

![Entra Connect — sync tasks](./06-entra-connect-sync-tasks.png)

---

## Part B — Domain-Joined Client (`WIN11-CLIENT-01`)

The Windows 11 client is reached the same way every host is — through Azure
Bastion, with credentials supplied at connect time and no exposed public
RDP/SSH.

![WIN11-CLIENT-01 — Bastion connect](./07-win11-client-bastion-connect.png)

Signing in as the domain user **Alice Smith** completes the Bastion session.

![WIN11-CLIENT-01 — Bastion login (Alice Smith)](./08-win11-client-bastion-login-alice.png)

Inside the session, the client's Settings home confirms a domain-joined endpoint
signed in as **`alice@corp.soclab.local`**, on Ethernet and up to date.

![WIN11-CLIENT-01 — settings home](./09-win11-client-settings-home.png)

A short PowerShell check verifies the endpoint's defensive posture: the
**`Sense`** service (the Microsoft Defender for Endpoint sensor) is **Running /
Automatic**, the host reports **`OnboardingState: 1`** (onboarded to the tenant),
and `Get-MpComputerStatus` confirms Defender AV mode, real-time protection, and
tamper protection — the client telemetry source feeding Defender XDR in
Section 3.

![WIN11-CLIENT-01 — MDE sensor checks](./10-win11-client-mde-sensor-powershell.png)

---

## Part C — Infrastructure as Code (Terraform)

The supporting Azure infrastructure is also expressed as code. Working from
Azure Cloud Shell, the configuration is split across `providers.tf`,
`variables.tf`, and `main.tf`: the `azurerm` provider pinned to `~> 3.100`,
variables for the resource group (`rg-soc-lab`), location (`Australia East`),
and VNet (`vnet-soc-lab`), and `data` sources that reference the existing estate
rather than recreating it.

![Terraform — providers / variables / main](./11-terraform-providers-variables-main.png)

`main.tf` continues into the Bastion resources — a Static `Standard` public IP
(`pip-bastion-soc-lab`) and the `azurerm_bastion_host` (`bastion-soc-lab`) wired
to the `AzureBastionSubnet` — defined declaratively against the data-sourced
network.

![Terraform — main.tf Bastion resources](./12-terraform-main-bastion-resources.png)

`terraform init` initialises the working directory, reusing the
`hashicorp/azurerm` provider (v3.117.1) and reporting a successful
initialisation.

![Terraform — init](./13-terraform-init.png)

`terraform apply` is the proof point. Terraform refreshes state against the live
Azure resources and reports **"No changes. Your infrastructure matches the
configuration,"** finishing with **`Apply complete! Resources: 0 added, 0
changed, 0 destroyed.`** The portal-built infrastructure is faithfully
represented in code, and the configuration is idempotent — re-applying makes no
unintended changes.

![Terraform — apply (no changes)](./14-terraform-apply-no-changes.png)

---

**What this section demonstrates:** a genuine hybrid identity foundation (an
on-prem AD forest synced to Entra ID), secure operational access via Bastion
with no public management ports, verified endpoint onboarding to Defender for
Endpoint, and the ability to define and reconcile cloud infrastructure as code
with Terraform rather than relying on click-ops alone.
