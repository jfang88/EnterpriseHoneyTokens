# Enterprise Honeytoken & Defensive Deception Architecture

This document defines the reference architecture, **7-layer first-party canary and honeytoken taxonomy**, dual-path telemetry design for egress-locked networks, attribution model, and safeguarded automated containment workflow for an enterprise defending against both human intruders and machine-speed agentic frameworks (**ARTEX**, `ScopeWeaver`, `AntiFox`, `CyberStrikeAI`, `CAIRN`, `PentAGI`).

---

## 1. End-to-End Architecture

A honeytoken program succeeds or fails on **out-of-band telemetry** and **safeguarded automated response**. Alerts must never depend solely on an agent running on the compromised host, nor break when strict server-zone firewall policies block outbound internet webhooks.

```mermaid
flowchart LR
    subgraph Lures["7-Layer Lure Surface (Unique Per Host / Route / DB)"]
        WEB["1. Web / JS Breadcrumbs\n& Hidden API Routes"]
        DB["2. Production DB\nBOLA / IDOR Rows"]
        IDP["3. AD / Entra / Keycloak\n& ForgeRock OAuth Decoys"]
        CLD["4. Cloud IAM / SA / RAM\n& Secret Store Keys"]
        VM["5. DMZ Linux / IIS VMs\n(.env, web.config, Fake Wins)"]
        BMC["6. Decoy BMC / Redfish\n& Mgmt Port Listeners"]
        AI["7. AI Gateways / MCP\n& Pre-Inference Hooks"]
    end

    subgraph Telemetry["Dual-Path Out-of-Band Telemetry"]
        EDGE["Edge / WAF Logs\n(True-Client-IP, Stateless 403)"]
        INT["Internal SIEM Collector\n(Egress-Locked DMZ / DB / BMC)"]
        CTL["Cloud Control Planes\n(CloudTrail, GCP Audit, MDI, ActionTrail)"]
        GW["Internal LLM / MCP Hook\n(Refusal-String Kill Switch)"]
    end

    subgraph Control["Registry, Governance & SIEM/SOAR"]
        REG[("Token-to-Asset Registry\ntoken_id → host / callback_plane")]
        ALLOW[("Critical-Rail Allowlist &\nApproved-Test Register")]
        SIEM["SIEM / SOAR + Read-Only AI Triage\n(IPI-Hardened; No AI Write Exec)"]
    end

    subgraph Response["Reversible <5m–15m Containment"]
        ISO["Reversible VM Isolation\n(SG/NSG Swap / EDR Contain)"]
        REV["Token Revoke / Disable App\n(Disable—Don't Delete OAuth)"]
        KILL["Inline AI Agent Abort\n(Gateway Refusal Hook)"]
        SOC["P1 SOC Escalation &\nForensic Snapshot"]
    end

    WEB --> EDGE
    DB & BMC --> INT
    VM --> INT & CTL
    IDP --> INT & CTL
    CLD --> CTL
    AI --> CTL & GW

    EDGE & INT & CTL --> SIEM
    GW --> KILL & SIEM
    REG <--> SIEM
    ALLOW <--> SIEM

    SIEM --> ISO & REV & SOC
```

---

## 2. Seven-Layer First-Party Canary & Honeytoken Taxonomy

Post-ARTEX telemetry shows autonomous agents execute **1,500+ commands/hour** across rotating proxies (**79 IPs/100 logins**), chain zero-CVE BOLA APIs, exploit newly patched flaws within hours (e.g., **NemesIIS `CVE-2026-142748`**), and harvest AI gateway keys (`LiteLLM`, `Dify`, `One API`). A complete enterprise defense layers seven first-party canary surfaces:

### Layer 1 — Web, JavaScript Bundle & Hidden API Route Breadcrumbs
* **What:** Monitored canary paths referenced inside JS bundles, hidden HTML comments, deprecated `/api/v1/` stubs, or `robots.txt` entries (e.g., `/internal/debug-metrics`, `/api/v1/admin/export-snapshot`).
* **Why:** ARTEX's built-in web reconnaissance automatically scrapes JS bundles, source maps (`.js.map`), and API docs to extract hidden routes before launching SQLi/XXE/IDOR attacks.
* **CDN + On-Prem WAF Rule:** Behind a CDN/WAAP (e.g., Akamai Site Shield or Cloudflare feeding an on-premises F5 AWAF), always extract the real client IP (`True-Client-IP` / `X-Forwarded-For`) at the edge and return a **stateless HTTP 403 or slow tarpit**. **Never** trigger downstream WAF L3 IP Shun or TCP RST on decoy routes, or you risk blackholing shared CDN proxy IPs.

### Layer 2 — Production Database BOLA / IDOR Canary Rows
* **What:** Synthetic, mathematically unreachable or clearly flagged non-production records (e.g., adjacent sequential `account_id`, synthetic `UUID`, or dummy customer profile) placed inside production Oracle, DB2, PostgreSQL, or SQL Server tables and guarded by read/query alerts in DB audit logs or application telemetry.
* **Why:** Unit 42 and GTIG observed authenticated ORB-browser agents chaining Broken Object-Level Authorization (BOLA) and IDOR flaws with zero software CVEs. No legitimate customer or service ever queries a canary row ID; any `SELECT` or API response containing it proves unauthorized enumeration or full table dumping.

### Layer 3 — Multi-IdP & Active Directory Honeytokens
* **What:**
  * **Active Directory:** Dormant, enticingly named AD accounts (`svc-erp-backup`, `adm-sql-migrate`) tagged with **`Honeytoken`** in Microsoft Defender for Identity (MDI), plus optional fake SPNs monitored for Kerberos Event ID `4769`.
  * **Entra ID, Keycloak & ForgeRock CIAM:** Dormant cloud/realm admin accounts and **decoy OAuth2/OIDC clients** (`client_id` / `client_secret`) with zero scopes/roles, planted in CI/CD or app configs.
* **Why:** Catches automated password spraying, Device Code Flow abuse, and OAuth token/client harvesting across heterogeneous enterprise identity planes.

### Layer 4 — Cloud Control-Plane IAM & Secret Store Honeytokens
* **What:** Real-format, zero-privilege cloud credentials hosted in dedicated, empty **canary accounts/projects**:
  * AWS IAM AccessKeys (`AKIA...`) with an explicit `Deny *` policy + decoy Secrets Manager entries.
  * GCP Service Account JSON keys with zero IAM role bindings + decoy Secret Manager secrets.
  * Azure Key Vault canary secrets monitored via `AuditEvent` diagnostics in Microsoft Sentinel.
  * Alibaba Cloud RAM AccessKeys with explicit `Deny *` monitored via ActionTrail.
* **Why:** Attackers immediately run validation calls (`sts:GetCallerIdentity`, `gcloud auth`, `aliyun sts GetCallerIdentity`) within seconds of stealing a key. Even `AccessDenied` is logged out-of-band.

### Layer 5 — Host / DMZ VM, IIS & Application Secret Lures ("Fake Wins" & Tarpits)
* **What:** Unique-per-VM credential traps planted in high-value post-exploitation paths:
  * **Linux:** `~/.aws/credentials`, `~/.config/gcloud/application_default_credentials.json`, `~/.aliyun/config.json`, `/opt/<app>/.env`, `~/.ssh/config`.
  * **Windows / IIS:** Decoy connection strings and decoy ASP.NET `machineKey` blocks in unused/staging `web.config` paths, Windows Credential Manager entries referencing an MDI honeytoken, and `C:\Scripts\` admin lures. *(Always rotate real exposed `machineKey`s and move live secrets to gMSA/vaults before planting decoys.)*
* **Fake Wins & Tarpits:** Microsoft's Nov 2026 ARTEX testing confirmed that **tarpits** drain attacker compute budgets and **"fake wins"** (plausible synthetic secrets/data) caused ARTEX to report fake secrets as genuine in **30 of 120** benchmark tasks, diverting traffic from real assets.

### Layer 6 — Out-of-Band Management & Decoy BMC Listeners
* **What:** Lightweight decoy listeners mimicking server BMCs (`iLO`, `iDRAC`, `Redfish`, IPMI) or management consoles (`:8445`, bastion SSH/HTTPS) placed on workload/DMZ VLANs outside the hardened PAM Jump Host ring.
* **Why:** Because legitimate server management traverses only an approved PAM/FIDO2 Bastion Funnel, any lateral connection to a decoy BMC/management listener from a workload subnet immediately signals east-west discovery or foothold pivoting.

### Layer 7 — AI / LLM Gateways, MCP Configs & Pre-Inference Kill Switches
* **External Attacker Lures (LLMjacking & MCP):**
  * Amazon MadPot (Nov 2026) documented ARTEX agents hunting `LiteLLM`, `Dify`, `One API`, and `.env` files for LLM keys, while Check Point / Lakera (2026) found security weaknesses in **40% of 10,000 MCP servers**.
  * Plant decoy LLM API keys (OpenAI/Anthropic/Bedrock format) and `.mcp.json` / `.cursor/` canary configs (such as Thinkst Canarytokens' MCP Configuration token) on developer workstations, jump boxes, and AI gateways.
* **Internal AI Agent Kill Switches (Anthropic Pattern, Dec 2026):**
  * Pair planted decoy strings in restricted files/clusters with **pre-inference gateway hooks** (e.g., Anthropic's open-source Apache-2.0 Rust server). The instant an internal agent reads a decoy string into its context, the gateway replies `deny` and halts the turn before exfiltration (93% simulated escape halt rate, 0% FP).
  * *Operational caution:* Never expose refusal strings to untrusted external inputs where adversaries could echo them into prompts to cause denial-of-service.

---

## 3. Dual-Path Telemetry for Egress-Locked Networks

A common failure mode in hardened enterprises occurs when security teams deploy public SaaS canarytokens (e.g., DNS/HTTP webhook tokens) inside **DMZ or server zones whose perimeter firewall blocks all outbound webhooks (`webhook.site`, `interact.sh`, `ngrok`), direct workload DNS/DoH/DoT, SMTP, and unpinned SSH**. When an attacker triggers an external phone-home lure from an egress-locked VM, the firewall silently drops the packet—blinding the SOC.

Solve this with **Dual-Path Telemetry**:

1. **Path A — Internal Collectors (For Egress-Locked DMZ, DB, Web & BMC Canaries):**
   * Point web breadcrumbs, decoy BMC listeners, SSH lures, and internal DNS canary subdomains exclusively to **internal SIEM/syslog collectors, internal DNS Security resolvers, or self-hosted Canarytokens instances** inside the enterprise boundary.
   * Outbound firewall denies on unapproved external destinations then act as a *bonus* alert rather than a blind spot.
2. **Path B — External Cloud Control-Plane Logs (For Exfiltrated Cloud & IdP Keys):**
   * Cloud IAM/SA/RAM keys, decoy OAuth2 clients, and AD/Entra accounts trigger when tested by the attacker from **their own external infrastructure** against AWS, GCP, Azure, Alibaba, Keycloak, or ForgeRock APIs.
   * Those control-plane logs arrive at your SIEM independent of any DMZ egress rule.

---

## 4. Attribution, Lifecycle & False-Positive Control

Deploying identical honeytokens across hundreds of servers turns an actionable alert into a forensic guessing game.

1. **Automated Per-Asset Minting:** Provision honeytokens via Terraform / Ansible / AWS SSM / cloud-init during VM provisioning or CI/CD deployment.
2. **Central Token Registry:** Store a lightweight metadata record ([`templates/token-inventory-schema.json`](../templates/token-inventory-schema.json)) mapping `token_id → target_hostname / instance_id → placement_path → callback_plane → containment_safeguard_class → owner_team`. Never store raw secret values in the registry.
3. **Retirement Hygiene:** Mark tokens `retired` (rather than deleting SIEM rules) when a VM is decommissioned. A trigger on a *retired* token exposes a compromised snapshot, backup, or golden image.

| Trigger Mechanism | False-Positive Risk | Enterprise Guidance |
| :--- | :--- | :--- |
| **Credential auth / API use** (CloudTrail, ActionTrail, GCP Audit, IdP logs) | **Near Zero** | **Primary standard** for VMs & IdPs. Backups and scanners read files but do not authenticate. |
| **DB BOLA canary row / Web JS breadcrumb** (DB audit / Edge WAF logs) | **Near Zero** | Ideal for catching zero-CVE BOLA & recon; allowlist synthetic QA/monitoring tests via Approved-Test Register. |
| **Decoy BMC / VPC Black-Hole Probe** (Internal firewall / SAS) | **Low** | Allowlist authorized CMDB/vulnerability scanners; alert on all other east-west hits. |
| **Local file-read (`auditd` / Sysmon / FIM)** | **Medium–High** | Use sparingly; requires tight allowlists for EDR, AV, backup agents, and secret scanners. |

---

## 5. Safeguarded, Reversible Containment & Read-Only AI Triage

When autonomous agents escalate in **15 minutes to 3 hours**, passive SOC ticket queues provide near-zero protection. Automated containment must be **fast (< 5 min Tier-A; < 15 min SLA)**, **reversible**, and **protected against self-inflicted DoS and prompt injection**:

### Containment Tiers
* **Tier A — Verified High-Confidence Tokens (`auto_isolate`):**
  * *Triggers:* Per-VM `Deny *` cloud key auth, MDI `Honeytoken` logon, decoy OAuth client auth, decoy BMC hit, or internal LLM refusal-string hook match.
  * *Automated Actions (< 60s–5m):* Enrich from Token Registry → check **Critical-Rail Allowlist** & **Approved-Test Register** → attach reversible quarantine SG/NSG or trigger EDR isolation → revoke real workload/IdP sessions → snapshot disk/memory → page P1 SOC.
* **Tier B — Edge, DB & Shared-Lure Triggers (`notify_and_approve` / Fast Triage):**
  * *Triggers:* Web JS breadcrumb hit, DB BOLA canary row query (after rate/rule validation), VPC probe hit, or public-repo secret leak.
  * *Automated Actions:* Auto-enrich with trailing 15 minutes of edge/IdP/process telemetry + caller IP history; block/tarpit external client at CDN edge; present analyst with one-click session revocation or host isolation.

### Mandatory Safety & AI-SOC Guardrails
1. **Critical-Rail Allowlists (Circuit Breakers):** Never allow automated host/VIP isolation against **payment/settlement rails (e.g., SWIFT)**, Domain Controllers, primary IdPs (Entra/Keycloak/ForgeRock), core Oracle/DB2 cluster VIPs, or CDN Site Shield egress IPs. For hits involving protected infrastructure, SOAR automatically **revokes the specific compromised user/session/OAuth token** and escalates P1 without severing the host VIP.
2. **Disable—Do Not Delete—Compromised Identities & OAuth Apps:** When containing a decoy or hijacked OAuth/enterprise application, **disable** sign-in and revoke refresh tokens first rather than deleting the object—preserving tenant audit logs and forensic lineage.
3. **Read-Only AI Triage (Indirect Prompt Injection Defense):** Attackers can embed prompt-injection payloads inside `User-Agent` headers, OAuth app names, or decoy inputs logged by honeytokens. Any Agentic SOC model summarizing honeytoken alerts must remain **strictly read-only** with zero ability to trigger containment, firewall, or IdP mutations; execute containment solely via deterministic SOAR playbooks.
4. **Approved-Test Register:** Maintain an out-of-band register of scheduled purple-team exercises and canary health checks so governed self-tests are validated cleanly without triggering emergency outages.

---

## 6. Governance & Legal Boundaries

Following late-2026 counter-exploitation research (**ArtexPot**) and advisories from the **Cloud Security Alliance (CSA)** and **SANS**, enterprise policy must enforce a strict boundary:

* **Allowed (Passive Deception):** Honeytokens, zero-privilege decoy accounts/OAuth clients, isolated honeypots, tarpits, "fake wins," decoy DB/web/BMC traps, and internal LLM refusal hooks operating **exclusively within enterprise-owned infrastructure**.
* **Prohibited (Active Counter-Exploitation / "Hack-Back"):** Planting weaponized payloads designed to execute code on attacker hosts. Adversaries routinely route through compromised third-party relays or legitimate organizations, creating severe legal (CFAA/local law) and collateral liability.
