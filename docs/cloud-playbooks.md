# Multi-Cloud Implementation Playbooks

Practical implementation steps, telemetry prerequisites, and platform-specific gotchas for **Microsoft (Azure / AD / Defender)**, **AWS**, **Google Cloud (GCP)**, and **Alibaba Cloud** as of December 2026.

---

## 1. Microsoft (Active Directory, Entra ID, Azure, Defender & Sentinel)

### Current Platform Reality (Dec 2026)
* **Microsoft Defender for Identity (MDI) — Supported:** Native **`Honeytoken` entity tag** for on-premises/hybrid AD users and devices.
* **Microsoft Defender for Endpoint (MDE) Deception — RETIRED:** Microsoft retired the built-in endpoint Deception preview feature on **October 31, 2025** (Message Center `MC1137611`). Do not plan around legacy MDE Deception rules; use Defender XDR Automatic Attack Disruption paired with MDI, Sentinel Key Vault honeytokens, or third-party canary lures.
* **Microsoft Sentinel + Azure Key Vault — Community-Supported:** Official Microsoft Learn guidance points to the community-supported *Microsoft Sentinel Deception (Honey Tokens)* solution for planting decoy secrets/keys in Azure Key Vault.

### Implementation Steps
1. **Active Directory Honeytokens (MDI):**
   * Create 3–5 realistic, dormant AD user accounts (e.g., `svc-erp-backup`, `adm-sql-migrate`) with complex random passwords, **no privileged group memberships**, and realistic descriptions/attributes.
   * In the Microsoft Defender portal, navigate to **Settings → Identities → Honeytoken** and tag the accounts.
   * Enable **Defender XDR Automatic Attack Disruption** so correlated identity/endpoint compromises isolate hosts automatically.
   * *Optional Kerberoasting trap:* Add a fake SPN to one zero-privilege decoy account and alert in Sentinel on Windows Security Event ID `4769` referencing that SPN (MDI's tag alone may not cover every Kerberos/SYSVOL edge case).
2. **Entra ID & Azure Key Vault Honeytokens (Sentinel):**
   * Create dormant Entra ID user/service principal decoys with zero RBAC assignments; alert in Sentinel on any `SigninLogs` or `AADServicePrincipalSignInLogs` hit.
   * Create decoy secrets in **Azure Key Vault** (e.g., `prod-openai-api-key`, `erp-db-master-password`), enable **Key Vault Diagnostic Settings (`AuditEvent`)** to Log Analytics, and deploy a scheduled Sentinel analytics rule (see [`templates/sentinel-honeytoken-kql.kql`](../templates/sentinel-honeytoken-kql.kql)).
3. **Windows / Linux Azure VMs:**
   * Plant per-VM decoy credentials (cloud keys, `.env`, or references to MDI honeytoken accounts) and configure a Sentinel Logic App / Playbook to trigger **Defender for Endpoint Machine Isolation** or **NSG Quarantine** when matched.

---

## 2. Amazon Web Services (AWS)

### Current Platform Reality (Dec 2026)
* AWS does **not** offer a first-party managed honeytoken service (Amazon's **MadPot** is an internal threat-intelligence network).
* AWS frames deception under **MITRE Engage** alongside GuardDuty, Security Hub, and Detective—either via DIY zero-privilege IAM/Secrets Manager/S3 decoys or AWS Marketplace partners (e.g., Thinkst/Managed Canary, Acalvio, GitGuardian).

### Implementation Steps
1. **Provision a Dedicated Canary AWS Account:**
   * Create an empty member account in AWS Organizations dedicated exclusively to honeytokens. Apply a Service Control Policy (SCP) or IAM policy enforcing explicit **`Deny *`** on all canary IAM users.
2. **Mint Per-VM IAM AccessKeys:**
   * Using Terraform/automation, create one IAM user per target VM/workload (e.g., `canary-web-prod-04`) with an explicit `Deny *` inline policy (see [`templates/aws-iam-honeytoken-eventbridge.json`](../templates/aws-iam-honeytoken-eventbridge.json)) and generate an AccessKey pair.
   * Record `AccessKeyId → instance_id` in the central Token Registry and deploy the key to the VM (e.g., `~/.aws/credentials` or `/opt/app/.env`).
3. **Enable Multi-Region Detection & Auto-Containment:**
   * Ensure a **multi-region AWS CloudTrail** trail is active in the canary account (capturing Management Events across all regions; note that `sts:GetCallerIdentity` and IAM calls are logged even when denied).
   * Deploy **Amazon EventBridge** rules across active regions (or route via CloudTrail Lake / centralized Security Lake / SIEM) matching the canary account/AccessKey prefix.
   * Wire EventBridge to an **AWS Lambda** responder that looks up the originating VM in the Token Registry, isolates the EC2 instance (quarantine Security Group), revokes the VM's real IAM role sessions, and pages the SOC.
4. **Optional Decoy Secrets & S3 Objects:**
   * Plant decoy secrets in **AWS Secrets Manager** (`GetSecretValue` is a management event) or decoy files in S3.
   * **Gotcha:** S3 `GetObject` reads are **Data Events** and are **off by default** in CloudTrail—you must explicitly enable S3 Data Events on decoy buckets or alerts will never fire.

---

## 3. Google Cloud Platform (GCP)

### Current Platform Reality (Dec 2026)
* GCP does **not** offer a native honeytoken product. Google emphasizes eliminating long-lived keys (Workload Identity Federation, Org Policies blocking Service Account key creation) plus **Security Command Center (Event Threat Detection)** and **Google SecOps (Chronicle) + Mandiant** detection rules.
* DIY cloud honeytokens work cleanly on GCP using **Cloud Audit Logs → Log Router Sink → Pub/Sub → Cloud Functions / Google SecOps**.

### Implementation Steps
1. **Create a Dedicated Canary GCP Project:**
   * Place the project in a separate folder where an exception to your Org Policy allows creating **zero-permission Service Account JSON keys** (while keeping SA key creation blocked across production folders).
2. **Enable Data Access Audit Logs *(Critical Gotcha)*:**
   * **Admin Activity** logs are always on, but **Data Access audit logs** (`ADMIN_READ`, `DATA_READ`) are **off by default** for nearly every GCP service except BigQuery.
   * Explicitly enable `ADMIN_READ` and `DATA_READ` audit logs on the canary project (and on Secret Manager / Cloud Storage in any project hosting decoy secrets/buckets). Without this, reading a decoy Secret Manager secret (`AccessSecretVersion`) or GCS object will produce **zero logs**.
3. **Deploy Per-VM Service Account Keys & Decoy Secrets:**
   * Create one zero-role Service Account and JSON key per VM, map `private_key_id / SA email → VM instance` in the Token Registry, and plant it in `~/.config/gcloud/` or app configs.
   * Optionally plant decoy secrets in **Secret Manager** (e.g., `prod-llm-gateway-key`).
4. **Configure Real-Time Alerting & Containment:**
   * Create a **Cloud Logging Log Router Sink** using the filter in [`templates/gcp-audit-log-filter.txt`](../templates/gcp-audit-log-filter.txt) targeting a **Pub/Sub** topic (and/or Google SecOps).
   * Trigger a **Cloud Function / Eventarc** handler that enriches the alert from the Token Registry, applies a deny-all firewall tag to the compromised Compute Engine VM, and escalates to the SOC.

---

## 4. Alibaba Cloud

### Current Platform Reality (Dec 2026)
* **Alibaba Cloud Security Center (SAS) — Cloud Honeypot (云蜜罐):** Unlike AWS, GCP, and Microsoft, Alibaba Cloud provides a **native, managed Cloud Honeypot service** (subscription add-on) supporting both **agentless VPC Black Hole Probes** and **Host Probes** across Alibaba Cloud ECS, on-premises IDCs, and third-party clouds.
* **Honeytokens (Credentials):** No dedicated native honeytoken service; use DIY zero-privilege RAM AccessKeys + ActionTrail.

### Implementation Steps
1. **Enable Security Center Cloud Honeypot (VPC & Host Probes):**
   * In Security Center, go to **Risk Governance → Cloud Honeypot** and provision the subscription add-on.
   * Deploy **1 VPC Black Hole Probe per production VPC** (agentless, zero host overhead) so any internal scan hitting unreachable VPC IPs is transparently diverted into your isolated honeypot cluster.
   * Deploy **2–3 Host Probes per CIDR block** on key ECS/IDC hosts (choosing unused ports carefully to avoid production port conflicts).
   * Configure built-in high-interaction decoys (Web, Database, System Service, Special Defect) or custom container honeypots mimicking internal apps, and wire alerts into Security Center's **Agentic SOC** for automated containment.
   * Exclude authorized internal vulnerability scanners from VPC black-hole alerts.
2. **Deploy DIY RAM AccessKey Honeytokens on ECS VMs:**
   * Create zero-privilege RAM users (explicit `Deny *` policy) with unique AccessKeys per ECS host; plant in `~/.aliyun/config.json` or `.env`.
   * Configure **ActionTrail** delivery to **Simple Log Service (SLS)** and **EventBridge**, alerting on any API call referencing canary AccessKey IDs and invoking **Function Compute** to isolate the compromised ECS instance via Security Group swap.
3. **Leverage Built-In AccessKey Leak Detection:**
   * Confirm Security Center's **AccessKey Leak Detection** (included across editions) is notifying the SOC so any public GitHub leak of a canary (or real) key triggers immediate response.
