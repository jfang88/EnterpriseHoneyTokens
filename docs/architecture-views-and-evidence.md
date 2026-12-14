# Analytical Views & Post-ARTEX Threat Evidence

This document adds four analytical views complementing [`enterprise-architecture.md`](./enterprise-architecture.md):
1. **Verified Agentic Threat Telemetry & Honeytoken Evidence Matrix (Oct–Dec 2026)**
2. **End-to-End Kill-Chain & MITRE ATT&CK / Engage Coverage View**
3. **Network Topology, CDN/WAF Split & Egress-Locked Callback View**
4. **10-Point Failure-Mode & Quality Assurance Audit Checklist**

---

## View 1: Verified Agentic Threat Telemetry & Honeytoken Evidence Matrix

| Operational Dimension | Human-Led Baseline | Agentic Tempo (Oct–Dec 2026) | Reporting Authority | Why Conventional Controls Struggle & How Honeytokens Help |
| :--- | :--- | :--- | :--- | :--- |
| **Orchestrator Attack Traffic** | Oct 1, 2026 baseline | **30× surge** in 6 weeks | Cloudflare Security (Nov 13, 2026) | Monitor-mode alerts drown SOC analysts; honeytokens stay near-0% false positive regardless of scan volume. |
| **Confirmed National Incidents** | Oct 2026 baseline | **Nearly 2×** in 30 days | Swiss NCSC/BACS & Italy ACN (Nov 24, 2026) | Lowered skill barrier turns commodity operators into multi-target threats; decoys provide early tripwire before escalation. |
| **Execution Command Velocity** | ~40 cmds / hour | **1,500+ cmds/hr** (800 cmds in 140m) | CrowdStrike, F5 Labs & Palo Alto Unit 42 | Human-speed ticket queues fail; Tier-A honeytokens wire straight to `< 5m–15m` reversible SOAR containment. |
| **Foothold to Domain / Cloud Admin** | 5–14 days | **15 minutes – < 3 hours** | Google/Mandiant, FBI FLASH & Microsoft TI | Out-of-band cloud/IdP key auth detects compromise in `< 2 min`, even if host EDR is blinded. |
| **Patch Release to Working Exploit** | Days to weeks | **Hours** (e.g., NemesIIS `CVE-2026-142748` across 1,500+ IIS servers) | Google GTIG, Huntress & Orange Cyberdefense (Nov–Dec 2026) | Exposes post-patch reuse of credentials/keys stolen prior to patching (e.g., ASP.NET `machineKey`s, `.env` keys). |
| **Endurance, Proxy Rotation & Compute Cost** | Workday hours; static IPs | **24–30h nonstop**; **79 proxy IPs / 100 logins**; **\$145–\$1,500** / campaign | Wiz Research, F5 Labs & Check Point (Nov–Dec 2026) | Defeats IP blocklists and static User-Agent rules (`artex-enrich/*`); fires on *what was touched*, not source IP. |
| **Zero-CVE Logic & AI / MCP Surface** | Infrequent manual abuse | **Zero-CVE BOLA chains**; **40% of 10,000 MCP servers vulnerable**; live LLMjacking | Unit 42, AWS MadPot, Check Point / Lakera (2026) | DB BOLA canary rows catch authenticated API enumeration; decoy LLM keys + Anthropic refusal hooks halt AI abuse. |
| **Deception Efficacy in Benchmarks** | N/A | ARTEX reported fake secrets as genuine in **30 / 120** tasks; **93%** agent escapes halted | CSA Lab Space & Anthropic Frontier Red Team (Dec 2026) | Tarpits and "fake wins" waste agent compute budgets and halt autonomous loops early on false success. |

---

## View 2: End-to-End Kill-Chain & MITRE ATT&CK / Engage Coverage View

```mermaid
flowchart LR
    K1["1. External Recon\n(JS/Swagger Scrape)"] -->|"Layer 1:\nWeb/JS Breadcrumbs\n(Stateless 403 / Tarpit)"| D1["Edge WAF / SIEM\nAlert + Tarpit"]
    K2["2. Zero-CVE API\n& BOLA Abuse"] -->|"Layer 2:\nProd DB BOLA\nCanary Rows"| D2["DB Audit / App GW\nSession Revoke"]
    K3["3. Cred & Key\nHarvesting (.env/IIS)"] -->|"Layers 4 & 5:\nCloud IAM/SA/RAM\n& Post-Rot IIS Lures"| D3["Out-of-Band Cloud\nAudit + <5m Isolate"]
    K4["4. Multi-IdP &\nAD Escalation"] -->|"Layer 3:\nMDI AD Tags (4769)\n& Keycloak/ForgeRock"| D4["Disable OAuth App\n(Preserve Logs)"]
    K5["5. East-West &\nBMC Pivoting"] -->|"Layer 6:\nDecoy BMC/Redfish\n& Alibaba VPC Probe"| D5["Internal SIEM\nInstant Host Contain"]
    K6["6. LLMjacking &\nInternal Agent Escape"] -->|"Layer 7:\nDecoy AI Keys &\nRefusal-String Hook"| D6["Inline Gateway Abort\n(93% Halt Rate)"]
```

| Kill-Chain Phase | Typical Agentic Tactic (ATT&CK) | Canary Layer Engaged | MITRE Engage / Defensive Effect |
| :--- | :--- | :--- | :--- |
| **External Web / API Recon** | JS bundle, `.js.map`, Swagger & `/api/v1` scraping | **Layer 1:** Web / JS Breadcrumbs | **Expose & Delay:** Reveals reconnaissance before exploitation without leaking real routes; tarpits drain agent budget. |
| **Authenticated Logic Abuse** | ORB-browser BOLA / IDOR & password-reset chaining | **Layer 2:** DB BOLA Canary Rows | **Detect Zero-CVE:** Flags authenticated enumeration of sequential/synthetic IDs in Oracle, DB2, PostgreSQL, or SQL Server. |
| **Host Secret Harvesting** | Sweeping `.env`, `~/.aws`, `~/.config/gcloud`, IIS `web.config` | **Layers 4 & 5:** Cloud Keys & Host Lures | **Attribute & Misdirect:** Identifies exact compromised VM in `< 2m`; "fake wins" trick agents into stopping early. |
| **Identity & OAuth Escalation** | Password spraying, Kerberoasting (`4769`), OAuth consent/DCR | **Layer 3:** Multi-IdP & AD Honeytokens | **Early Identity Tripwire:** Catches AD, Entra, Keycloak, and ForgeRock credential abuse across isolated/decoy identities. |
| **East-West & OOB Pivoting** | Subnet scanning, `iLO`/`iDRAC`/`Redfish` & mgmt console probing | **Layer 6:** Decoy BMC Listeners & VPC Probes | **Lateral Containment:** Triggers deterministic alert when any DMZ/workload host probes outside the PAM Bastion Funnel. |
| **AI Compute / Agent Abuse** | `LiteLLM`/`Dify` key theft; prompt-injected internal agent escape | **Layer 7:** AI Keys, `.mcp.json` & Refusal Hooks | **Prevent & Alert:** Detects external LLMjacking and halts misbehaving internal agents inline before data leaves. |

---

## View 3: Network Topology, CDN/WAF Split & Egress-Locked Callback View

Enterprise perimeter hardening frequently breaks naive honeytoken deployments in two ways: (1) **strict firewall egress blocks** silently drop external SaaS canarytoken callbacks, and (2) **downstream WAF L3 IP shunning** accidentally blocks shared CDN edge proxies.

```mermaid
flowchart TB
    EXT["External Attacker / Rotating Proxies"] -->|"HTTPS"| CDN["Cloud CDN / WAAP\n(Sets True-Client-IP; Edge Tarpits)"]
    CDN -->|"Forwarded via Origin Shield"| WAF["On-Prem WAF (Stateless L7)\nReturns HTTP 403 on Layer-1 Decoys\n(NO L3 IP Shun / NO TCP RST)"]
    WAF -->|"Edge + HSL Logs"| SIEM["Central SIEM / SOAR"]

    DMZ["Egress-Locked DMZ VM\n(Firewall Blocks Webhook/Direct DNS/SMTP/SSH)"]
    DMZ -->|"Layer 1/2/5/6 Internal Triggers\n(Internal DNS / Syslog / BMC / DB)"| INT["Internal SIEM Collector\n(Never Blocked by Perimeter Egress)"]
    DMZ -.->|"Blocked by FW (webhook.site / 53 / 22)"| DROP["Firewall Egress Drop\n(Why External SaaS Canaries Fail Here)"]

    EXT2["Attacker Reuses Stolen Cloud/IdP Key\nfrom External Infrastructure"] -->|"API / OAuth Call"| CTL["AWS CloudTrail / GCP Audit /\nAzure / Alibaba / Keycloak / ForgeRock"]
    INT --> SIEM
    CTL --> SIEM
```

### Topology Rules
1. **Separate Internal vs. External Callback Planes:** Route DMZ/DB/BMC/web triggers to **internal collectors**; reserve cloud control-plane logs for stolen credentials tested externally by the attacker.
2. **Never L3-Shun Behind a CDN:** Behind Akamai Site Shield or Cloudflare, downstream WAF rules for decoy routes must use `True-Client-IP` / `X-Forwarded-For` and enforce **stateless HTTP 403** (letting the CDN edge enforce rate-limiting/blocking by real client IP).

---

## View 4: 10-Point Failure-Mode & Quality Assurance Audit Checklist

| # | Failure Mode | What Breaks Silently | Required QA Verification |
| :--- | :--- | :--- | :--- |
| 1 | **GCP Data Access Logs Disabled** | Decoy Secret Manager / GCS reads produce zero alerts (`DATA_READ` is off by default). | Verify `ADMIN_READ` & `DATA_READ` enabled on canary project + run synthetic `AccessSecretVersion` test. |
| 2 | **AWS S3 Data Events Disabled** | Decoy S3 object reads go unlogged in default Management-Event CloudTrail. | Explicitly enable S3 Data Events on canary buckets or prefer IAM AccessKey `sts:GetCallerIdentity` lures. |
| 3 | **Egress Firewall Drops SaaS Canarytokens** | DMZ blocks outbound webhooks (`webhook.site`, `interact.sh`) and direct DNS/53. | Route internal/DMZ canaries to internal SIEM collectors (`callback_plane = internal_siem_collector`). |
| 4 | **Downstream WAF Shuns CDN Proxy IPs** | Decoy web hit triggers L3 IP Shun on F5/WAF behind Akamai/Cloudflare, causing an outage. | Enforce stateless HTTP 403 only on behind-CDN WAF parent policy; alert using `True-Client-IP`. |
| 5 | **Self-Inflicted Critical-Rail Outage** | Automated isolation blocks a SWIFT/settlement VIP, DC, IdP, or core Oracle/DB2 cluster. | Enforce SOAR **Critical-Rail Allowlist** (`protected_rail_token_revoke_only`): revoke token, never isolate VIP. |
| 6 | **Agentic SOC Indirect Prompt Injection** | Attacker puts prompt injection in `User-Agent` or decoy field, hijacking AI SOC auto-remediation. | Keep AI SOC triage **strictly read-only**; allow containment execution only in deterministic SOAR code. |
| 7 | **Deleting Compromised OAuth Apps** | Deleting an abused Entra/Keycloak OAuth client erases audit context during IR. | Configure SOAR playbook to **disable** sign-in and revoke refresh tokens first, preserving logs. |
| 8 | **Refusal-String DoS on Public Inputs** | External attacker echoes an internal LLM refusal string into a support ticket to DoS internal AI. | Never expose internal refusal-string tokens on public surfaces; isolate to restricted internal paths only. |
| 9 | **Scanner / Backup Alert Storms** | Vuln scanners trip VPC/BMC probes; backups/Wiz trip local `auditd` file-read rules. | Prefer credential-use triggers for VMs; explicitly allowlist authorized scanner IPs on network/BMC probes. |
| 10 | **Shared Tokens or Orphaned Rules** | Same token copied to 200 VMs hides the popped host; deleted rules miss compromised backups. | Mint 1 unique token per VM; mark decommissioned tokens `retired` rather than deleting alerts. |
