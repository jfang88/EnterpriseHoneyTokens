# Cross-Team Enterprise Execution Views

Role-based execution views translating the 7-layer enterprise honeytoken architecture into concrete deliverables, guardrails, and handoffs across five operational teams.

---

## 1. NetSec & Edge Team View
*(CDN / Cloud WAAP, On-Premises WAF, Perimeter Firewalls, DNS & Mail Relays)*

| Dimension | Execution Standard |
| :--- | :--- |
| **Owned Canary Layers** | **Layer 1** (Edge/WAF breadcrumb routes & tarpits) + **Egress-Aware Callback Routing** for DMZ canaries. |
| **Primary Deliverables** | • Deploy edge tarpits and stateless HTTP 403 decoy paths behind CDN/WAAP.<br>• Preserve and forward `True-Client-IP` / `X-Forwarded-For` from CDN edge to downstream WAF and Central SIEM via High-Speed Logging (HSL).<br>• Route internal DMZ canary DNS/HTTP callbacks exclusively via approved internal DNS Security resolvers and internal SIEM collectors (while keeping strict egress blocks on `webhook.site`, `interact.sh`, `ngrok`, direct DNS 53/DoH/DoT, rogue SMTP, and unpinned SSH). |
| **Critical Guardrail** | **Zero L3 IP Shun / TCP RST behind CDN:** Behind-CDN WAF policies must return stateless HTTP 403 only—never L3 shun CDN origin-shield proxy IPs. |
| **Cross-Team Dependencies** | **AppSec** (supplies JS/API breadcrumb routes) • **SecOps** (ingests edge + HSL + firewall egress-deny logs into SIEM). |

---

## 2. Identity & Access Management (IAM) Team View
*(Active Directory, Entra ID, Keycloak Instances, ForgeRock CIAM, Secrets Vaults)*

| Dimension | Execution Standard |
| :--- | :--- |
| **Owned Canary Layers** | **Layer 3** (AD MDI tags, Entra, Keycloak & ForgeRock decoy accounts/OAuth clients) + **Post-Rotation IIS/App Secret Hygiene**. |
| **Primary Deliverables** | • Create 3–5 dormant, zero-privilege AD accounts tagged `Honeytoken` in Microsoft Defender for Identity (+ SPN `4769` monitoring).<br>• Plant decoy confidential OAuth2/OIDC clients (`client_id`/`client_secret`, zero scopes) and dormant realm/CIAM users in **Keycloak** and **ForgeRock**, plus dormant Entra service principals.<br>• **Prerequisite before IIS decoys:** Revoke unowned vendor/pipeline credentials, rotate real exposed ASP.NET `machineKey`s, and migrate live `web.config`/`.env` secrets to **gMSA or a secrets vault**.<br>• Ensure verbose SAML debug logging is disabled and open Dynamic Client Registration (DCR) / `alg:none` JWTs are blocked. |
| **Critical Guardrail** | **Disable—Do Not Delete:** On any decoy or compromised OAuth/Enterprise App alert, disable sign-in and revoke tokens rather than deleting the app so forensic audit history remains intact. |
| **Cross-Team Dependencies** | **SecOps** (alerts on `SigninLogs`, `AADServicePrincipalSignInLogs`, Event `4769`, Keycloak/ForgeRock audit logs) • **Cloud/Platform** (gMSA & vault rollout on DMZ/IIS hosts). |

---

## 3. SecOps & SOC Team View
*(Central SIEM, Microsoft Sentinel, SOAR Playbooks, Token Registry, Agentic SOC)*

| Dimension | Execution Standard |
| :--- | :--- |
| **Owned Canary Layers** | **Central Registry, Correlation, Safeguarded `< 5m–15m` Containment & Synthetic Health Checks** across all 7 layers. |
| **Primary Deliverables** | • Stand up and enforce the central Token Registry ([`templates/token-inventory-schema.json`](../templates/token-inventory-schema.json)) with `callback_plane` and `containment_safeguard_class`.<br>• Deploy unified SIEM rules ([`templates/sentinel-honeytoken-kql.kql`](../templates/sentinel-honeytoken-kql.kql)) covering Key Vault, Entra/Keycloak/ForgeRock, MDI, Edge WAF decoy routes, DB BOLA rows, and internal BMC/egress alerts.<br>• Automate Tier-A reversible SOAR containment (`< 5m` target / `< 15m` SLA) with disk/memory snapshot preservation and full-eviction IR playbooks.<br>• Run monthly automated synthetic canary trigger tests across every cloud and internal collector. |
| **Critical Guardrails** | 1. **Critical-Rail Allowlists:** Never blind-isolate payment/settlement VIPs (e.g., SWIFT), Domain Controllers, core IdPs, core DB clusters, or CDN proxies—revoke suspect sessions/tokens and page P1 instead.<br>2. **Read-Only AI Triage:** Keep Agentic SOC models strictly read-only to prevent indirect prompt injection via attacker-controlled honeytoken strings.<br>3. **Approved-Test Register:** Suppress unscheduled outage pages for registered purple-team exercises. |
| **Cross-Team Dependencies** | **All 4 Partner Teams** (telemetry onboarding, allowlist maintenance, and registered testing). |

---

## 4. Cloud & On-Premises Platform Team View
*(AWS, Azure, GCP, Alibaba Cloud, Private Cloud, DMZ Linux/Windows/IIS VMs, BMCs)*

| Dimension | Execution Standard |
| :--- | :--- |
| **Owned Canary Layers** | **Layer 4** (Cloud IAM/SA/RAM canary accounts), **Layer 5** (Per-VM secret lures), and **Layer 6** (Decoy BMC/Redfish listeners & VPC probes). |
| **Primary Deliverables** | • Provision isolated, zero-privilege canary accounts/projects across AWS (`Deny *` SCP), GCP (SA-key folder + **Data Access Audit Logs enabled**), Azure, Alibaba Cloud, and Private Cloud.<br>• Enable **Alibaba Cloud Security Center Cloud Honeypot** (1 VPC Black Hole Probe per VPC + Host Probes) where Alibaba Cloud is used.<br>• Automate unique per-VM token minting (`~/.aws`, `~/.config/gcloud`, `~/.aliyun`, `.env`, post-rotation `web.config`) via Terraform/Ansible/SSM and mark tokens `retired` on teardown.<br>• After wrapping real BMCs (`iLO`/`iDRAC`/`Redfish`) and management UIs behind a FIDO2 PAM Bastion Funnel, deploy decoy BMC listeners on workload/DMZ VLANs. |
| **Critical Guardrail** | Keep `auto_containment_mode` reversible (quarantine SG/NSG swap or EDR isolation) and exclude authorized CMDB/vulnerability scanner IPs on VPC/BMC probes. |
| **Cross-Team Dependencies** | **NetSec** (DMZ internal SIEM collector routing & PAM bastion ring) • **SecOps** (Token Registry sync & SOAR containment endpoints). |

---

## 5. AppSec & AI Governance Team View
*(Web Apps, Legacy APIs, Production Databases, AI/LLM Gateways, MCP Servers)*

| Dimension | Execution Standard |
| :--- | :--- |
| **Owned Canary Layers** | **Layer 1** (JS/API breadcrumbs), **Layer 2** (Production DB BOLA canary rows), and **Layer 7** (Decoy LLM API keys, `.mcp.json` lures & pre-inference refusal hooks). |
| **Primary Deliverables** | • Seed monitored decoy routes in application JS bundles and deprecated `/api/v1` stubs (while stripping public `.js.map` / Swagger specs and enforcing BOLA checks on real endpoints).<br>• Insert synthetic, zero-business-impact BOLA/IDOR canary rows in production Oracle, DB2, PostgreSQL, and SQL Server tables and emit audit events on any read/query.<br>• Plant decoy LLM provider keys across `LiteLLM`, `Dify`, `One API`, and `.env` files, plus `.mcp.json` canary configs in developer/CI templates.<br>• Evaluate and pilot pre-inference refusal-string hooks (Anthropic Apache-2.0 Rust pattern) on internal LLM/MCP gateways, architecturally barring untrusted-input AI agents from initiating payments or config changes without human validation.<br>• Maintain the out-of-band **Approved-Test Register** for all internal/purple-team simulations. |
| **Critical Guardrail** | Never expose internal AI refusal-string tokens to untrusted external inputs (prevents external DoS injection) and never run unvetted public AOF forks (`tomicdd/artex`) inside corporate networks. |
| **Cross-Team Dependencies** | **NetSec** (edge WAF 403/tarpit enforcement on Layer-1 routes) • **SecOps** (DB BOLA & LLM gateway alerts + Approved-Test Register). |
