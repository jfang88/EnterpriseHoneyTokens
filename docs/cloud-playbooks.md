# Multi-Cloud, Multi-IdP & Hybrid Implementation Playbooks

Practical implementation steps, telemetry prerequisites, and platform-specific gotchas for **Microsoft**, **AWS**, **Google Cloud (GCP)**, **Alibaba Cloud**, **Multi-IdP (Keycloak & ForgeRock)**, and **Hybrid / Private Cloud / On-Premises DMZ** environments (December 2026).

---

## 1. Microsoft (Active Directory, Entra ID, Azure, Defender & Sentinel)

### Platform Status (Dec 2026)
* **Microsoft Defender for Identity (MDI) — Supported:** Native **`Honeytoken` entity tag** for on-premises/hybrid AD users and devices.
* **Microsoft Defender for Endpoint (MDE) Deception — RETIRED:** Microsoft retired endpoint Deception from public preview on **October 31, 2025** (`MC1137611`). Do not plan around legacy MDE Deception alerts; use Defender XDR Automatic Attack Disruption paired with MDI, Sentinel Key Vault honeytokens, and DIY VM tokens.
* **Microsoft Sentinel + Azure Key Vault — Community-Supported:** Community-supported *Microsoft Sentinel Deception (Honey Tokens)* solution for planting decoy secrets/keys in Azure Key Vault.

### Implementation Steps
1. **Active Directory Honeytokens (MDI):**
   * Create 3–5 dormant AD accounts (`svc-erp-backup`, `adm-sql-migrate`) with complex random passwords and **zero privileged group memberships**.
   * Tag them in Microsoft Defender portal (**Settings → Identities → Honeytoken**) and enable **Defender XDR Automatic Attack Disruption** (keeping Domain Controllers on the critical-rail allowlist for VIP isolation while revoking sessions/isolating originating workstations).
   * *Kerberoasting trap:* Register a realistic SPN on a zero-privilege decoy account and alert in Sentinel on Windows Security Event ID `4769` referencing that SPN.
2. **Entra ID & Azure Key Vault Honeytokens (Sentinel):**
   * Create dormant Entra ID user and service principal decoys with zero RBAC assignments; alert on `SigninLogs` / `AADServicePrincipalSignInLogs` (Query 2 & Query 6 in [`templates/sentinel-honeytoken-kql.kql`](../templates/sentinel-honeytoken-kql.kql)).
   * Plant decoy secrets in **Azure Key Vault**, enable **Diagnostic Settings (`AuditEvent`) → Log Analytics**, and deploy Query 1 in [`templates/sentinel-honeytoken-kql.kql`](../templates/sentinel-honeytoken-kql.kql).
   * *Post-incident hygiene:* On any OAuth/Enterprise App compromise, **disable** the app and revoke tokens rather than deleting it, preserving audit lineage.

---

## 2. Amazon Web Services (AWS)

### Platform Status (Dec 2026)
* No native managed honeytoken service (Amazon **MadPot** is internal; Marketplace partners include Thinkst/Managed Canary, Acalvio, GitGuardian). AWS recommends zero-privilege DIY decoys aligned with **MITRE Engage**.

### Implementation Steps
1. **Dedicated Canary AWS Account:** Create an empty member account in AWS Organizations with an SCP enforcing explicit **`Deny *`** on all canary IAM users.
2. **Per-VM IAM AccessKeys:** Mint one `canary-<host>` IAM user per VM via Terraform/SSM with the inline policy in [`templates/aws-iam-honeytoken-eventbridge.json`](../templates/aws-iam-honeytoken-eventbridge.json); plant in `~/.aws/credentials` or `.env` and register `AccessKeyId → instance_id`.
3. **Multi-Region Detection & Containment:** Ensure multi-region **CloudTrail** is active (`sts:GetCallerIdentity` and IAM calls log even when denied). Route EventBridge alerts to an AWS Lambda responder that checks the Critical-Rail Allowlist, isolates the source EC2 Security Group, revokes its real IAM role sessions, and snapshots EBS volumes.
4. **Gotcha — S3 Data Events:** S3 `GetObject` reads are **Data Events** (off by default in CloudTrail) and must be explicitly enabled on decoy S3 buckets.

---

## 3. Google Cloud Platform (GCP)

### Platform Status (Dec 2026)
* No native honeytoken product. Google prioritizes Workload Identity Federation, Org Policies blocking Service Account key creation, **Security Command Center**, and **Google SecOps (Chronicle) + Mandiant**.

### Implementation Steps
1. **Canary Folder & Project:** Create a dedicated canary GCP project in an isolated folder exempted from your Org Policy blocking SA key creation (keeping production folders locked).
2. **Enable Data Access Audit Logs *(Critical Gotcha)*:** Admin Activity logs are always on, but **Data Access audit logs** (`ADMIN_READ`, `DATA_READ`) are **OFF by default** for nearly every service except BigQuery. Explicitly enable them on the canary project and on Secret Manager / Cloud Storage before relying on secret or bucket decoys.
3. **Per-VM SA Keys & Log Router Sink:** Mint zero-role SA JSON keys per VM (`~/.config/gcloud/`), decoy Secret Manager secrets, and route via the filter in [`templates/gcp-audit-log-filter.txt`](../templates/gcp-audit-log-filter.txt) → **Pub/Sub → Cloud Function / Google SecOps** to apply a deny-all firewall tag to the compromised GCE instance.

---

## 4. Alibaba Cloud

### Platform Status (Dec 2026)
* **Security Center (SAS) — Cloud Honeypot (云蜜罐):** Native, managed honeypot service (Subscription add-on, not PAYG) supporting agentless **VPC Black Hole Probes** and **Host Probes** across Alibaba ECS, on-prem IDCs, and third-party clouds.
* **Honeytokens:** No native credential honeytoken service; use DIY zero-privilege RAM AccessKeys + ActionTrail (plus built-in **AccessKey Leak Detection** for public GitHub leaks).

### Implementation Steps
1. **Security Center Cloud Honeypot:** Deploy **1 VPC Black Hole Probe per VPC** (agentless, intercepts internal scans hitting unreachable IPs) and **2–3 Host Probes per CIDR block** (assigning unused ports carefully). Enable high-interaction or custom container decoys and wire into **Agentic SOC** (with read-only AI triage and deterministic SOAR playbooks). Allowlist authorized vulnerability scanners.
2. **DIY RAM AccessKeys:** Create zero-privilege RAM users (`Deny *`) per ECS VM (`~/.aliyun/config.json` / `.env`), stream **ActionTrail → SLS / EventBridge**, and invoke **Function Compute** to quarantine compromised ECS Security Groups.

---

## 5. Multi-IdP Identity Planes (Keycloak & ForgeRock CIAM)

Enterprises running self-hosted **Keycloak** instances and external **ForgeRock CIAM** alongside Entra ID cannot rely solely on AD/Entra traps—ARTEX campaigns actively target OAuth/OIDC client abuse, `/admin` consoles, ROPC flows, and JWT manipulation.

### Implementation Steps
1. **Decoy OAuth2 / OIDC Clients:**
   * Create 1–2 decoy confidential OIDC clients per environment (e.g., `svc-partner-sync-canary`, `legacy-billing-bridge`) in Keycloak and ForgeRock with **zero allowed scopes, disabled token issuance or empty role mappers**, and complex dummy `client_secret` values.
   * Plant these credentials inside non-production config archives, internal developer wikis, or DMZ `.env` files. Any `/token` or `/authorize` request using that `client_id` is a deterministic compromise alert.
2. **Dormant Decoy Realm & CIAM Users:**
   * Create enticing dormant realm accounts (disabled for interactive use or zero-role) and alert immediately on login attempts, password-reset enumeration, or admin API queries referencing those usernames.
3. **Telemetry & Reversible Containment:**
   * Stream all Keycloak realm/admin events and ForgeRock audit logs to Central SIEM/Sentinel (see Query 6 in [`templates/sentinel-honeytoken-kql.kql`](../templates/sentinel-honeytoken-kql.kql)).
   * **Hardening Prerequisite:** Before relying on canaries, block external access to Keycloak/ForgeRock admin paths, disable verbose SAML debug logs (which leak assertions/tokens), reject `alg:none` JWTs, and disable open Dynamic Client Registration (DCR).
   * **Response:** On trigger, **disable** (never delete) the decoy/abused OAuth client and revoke active user/client sessions while preserving IdP audit trails.

---

## 6. Hybrid, Private Cloud & On-Premises DMZ Playbook

*(Covers Linux/IIS DMZ VMs, Private Clouds such as Huawei/VMware, Oracle/DB2/SQL databases, CDN + on-prem WAF stacks, and scattered BMCs)*

### A. Egress-Locked DMZ Telemetry (Avoiding the Webhook Trap)
* **Gotcha:** Hardened server zones block outbound HTTP webhooks (`webhook.site`, `interact.sh`), direct DNS/DoH/DoT, rogue SMTP, and unpinned SSH. External SaaS canarytokens will **fail silently** from these hosts.
* **Pattern:** Configure all Layer 1 (Web), Layer 2 (DB BOLA), Layer 5 (DMZ VM), and Layer 6 (BMC) canaries to log to **internal SIEM/syslog collectors and internal DNS Security resolvers**. Reserve external cloud control-plane logs (AWS/GCP/Azure/Alibaba/IdP) for credentials that attackers test from outside your perimeter.

### B. CDN + On-Premises WAF Decoy Routes (No Proxy IP Shun)
* **Pattern:** Publish 2–3 hidden breadcrumb routes in JS bundles or deprecated `/api/v1/` stubs behind your Cloud WAAP/CDN (e.g., Akamai Site Shield / Cloudflare) and on-premises WAF (e.g., F5 BIG-IP AWAF).
* **Critical Rule:** Ensure the CDN passes `True-Client-IP` / `X-Forwarded-For` to the WAF/SIEM, stream via edge/HSL logs (Query 4 in [`templates/sentinel-honeytoken-kql.kql`](../templates/sentinel-honeytoken-kql.kql)), and return **stateless HTTP 403 or a slow tarpit**. **Never** enable L3 IP Shun or TCP RST on the downstream WAF for decoy routes behind a CDN—doing so will blackhole the CDN's own Site Shield proxy IPs and cause a self-inflicted outage.

### C. Windows / IIS Decoys After `machineKey` Rotation
* **Prerequisite (`NemesIIS` Lesson):** First inspect exposed IIS/Power BI servers for compromise, **rotate real ASP.NET `machineKey`s**, enforce immutable deployments, and migrate live `web.config`/`.env` secrets to **gMSA or a secrets vault**.
* **Canary Placement:** Only *after* real secrets are vaulted/rotated, plant decoy connection strings and decoy `machineKey`/API key blocks in unused legacy config paths or backup directories so post-exploitation secret harvesters trip an alert (while real production configs stay clean).

### D. Production Database BOLA / IDOR Canary Rows (Oracle, DB2, SQL)
* **Pattern:** Insert synthetic decoy records (e.g., reserved `account_id = 99999001` or canary `UUID`) into high-value customer/transaction tables in Oracle, DB2, PostgreSQL, or SQL Server.
* **Detection:** Alert at the application API gateway / middleware and DB audit log layer whenever any authenticated user queries or attempts to modify a canary ID (Query 5 in [`templates/sentinel-honeytoken-kql.kql`](../templates/sentinel-honeytoken-kql.kql)). This catches zero-CVE BOLA scraping and automated database dumps without affecting production queries.

### E. Out-of-Band BMC & Management Plane Decoy Listeners
* **Pattern:** After consolidating real BMCs (`iLO`, `iDRAC`, `Redfish`), hypervisor managers, and firewall/WAF management interfaces behind a **FIDO2 PAM Bastion Funnel** (with IPMI port 623 disabled), deploy decoy BMC/Redfish/admin listeners on workload and DMZ VLANs.
* **Detection:** Any TCP handshake or HTTP probe to a decoy BMC listener from an internal VM immediately exposes compromised host east-west reconnaissance and triggers Tier-A isolation (unless the source IP is an allowlisted CMDB/vulnerability scanner).
