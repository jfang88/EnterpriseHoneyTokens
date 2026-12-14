# Enterprise Honeytoken & Defensive Deception Strategy

> **Status:** Post-ARTEX Baseline (December 2026)  
> **Scope:** Multi-Cloud, Multi-IdP & Hybrid Enterprise (Microsoft AD/Entra, Keycloak, ForgeRock, AWS, Google Cloud, Alibaba Cloud, Private Cloud / On-Premises DMZ & Enterprise AI Workloads)

---

## Executive Summary

### The Problem: Machine-Speed Intrusions Break Human-Tempo Defenses
The weaponization of open-source autonomous penetration-testing frameworks—led by **ARTEX**, its forks (`ScopeWeaver`, `AntiFox`), and sibling frameworks (`CyberStrikeAI`, `CAIRN`, `PentAGI`)—drove a **30× surge in orchestrator attack traffic** within six weeks (Cloudflare, Nov 2026) and **nearly doubled national incident rates** within 30 days (Swiss NCSC / Italy ACN, Nov 2026). Threat telemetry from Google/Mandiant, Microsoft, Palo Alto Unit 42, F5 Labs, CrowdStrike, and the FBI (`FLASH-20261113-001`) highlights five structural shifts:

1. **40× Execution Velocity:** Agents execute **1,500+ commands/hour** (e.g., 800 commands in 140 minutes) vs. ~40/hour for skilled human operators, compressing initial probe to Domain/Cloud Admin into **15 minutes to 3 hours**.
2. **Hours-Long Patch-Diff Windows:** Autonomous agents diff newly released patches and fire working exploits the same day (Google GTIG, Nov 2026)—demonstrated by **NemesIIS (`CVE-2026-142748`)** mass exploitation across 1,500+ IIS servers within hours of Patch Tuesday to harvest ASP.NET `machineKey`s.
3. **24–30h Persistence & Heavy Proxy Rotation:** Agents run nonstop at low compute cost (**\$145–\$1,500** per campaign, Check Point), rotating up to **79 proxy IPs per 100 logins** (Wiz / F5 Labs).
4. **Zero-CVE Logic Chaining:** Authenticated ORB-browser agents chain password-reset flows and broken object-level authorization (BOLA) APIs without exploiting a software CVE (Unit 42).
5. **AI-Native Attack Surfaces:** Attackers hijack AI gateways (`LiteLLM`, `Ollama`, `Dify`, `One API`) for self-funding LLMjacking (AWS MadPot) and target developer **MCP servers**, where Check Point / Lakera (2026) found a **40% vulnerability rate** across 10,000 servers.

### Why Honeytokens Are Uniquely Effective Against Agentic Attackers
**Honeytokens**—zero-privilege decoy credentials, accounts, API routes, DB rows, listeners, and secrets planted where no legitimate workload touches them—invert the asymmetry against autonomous attackers:

1. **Defeats IP/Proxy Rotation & Fork Rebranding:** Static ARTEX User-Agent signatures (`artex-enrich/*`) and IP blocklists fail when operators rotate 79 proxies per 100 logins or switch forks. A honeytoken fires on **what was touched**, not which tool or IP touched it.
2. **Catches Zero-CVE Logic Enumeration & Post-Patch Persistence:** Decoy DB BOLA rows, JS breadcrumbs, and decoy `web.config` / `machineKey` / OAuth secrets catch authenticated business-logic probing and post-patch reuse of previously stolen keys.
3. **EDR-Independent, Near-Zero False Positives:** Credential-use triggers fire *out-of-band* in cloud control planes or IdP/SIEM logs even if host EDR is bypassed—and legitimate backups, AV, and scanners do not authenticate with discovered secrets.
4. **Compensating Tripwire & Budget Drain:** Provides high-signal detection across peripheral clouds, legacy `/api/v1` endpoints, and hybrid DMZ tiers while preventive hardening finishes, while tarpits and "fake wins" consume agent token budgets and halt autonomous loops early.

### Six Non-Negotiable Enterprise Design Principles

| Principle | Enterprise Standard |
| :--- | :--- |
| **1. Strict Zero Privilege** | Every decoy IAM user, Service Account, RAM key, OAuth client, or AD account carries an explicit `Deny *` policy (or zero permissions) and lives in an isolated canary account/project where possible. Zero blast radius. |
| **2. Unique Per Host / Surface** | Never reuse one honeytoken across a VM fleet. Mint unique tokens per host/route/DB via IaC and map `token_id → asset → owner → callback_plane` in a central registry for instant attribution. |
| **3. Egress-Aware, Credential-Use Telemetry** | Prefer *authentication/API-use* triggers over local disk file reads to eliminate backup/scanner noise—and use **Dual-Path Telemetry** (internal SIEM collectors for egress-locked DMZs + cloud control planes for stolen keys) so strict firewall egress blocks never silence your canaries. |
| **4. Machine-Speed Reversible Containment** | Passive tickets lose to 15-minute intrusions. Wire Tier-A honeytoken hits to reversible `< 5m` (SLA `< 15m`) SOAR containment (quarantine SG/NSG, EDR isolation, session revocation, **disable—never delete—OAuth apps** to preserve forensic logs). |
| **5. Critical-Rail Safeguards & Read-Only AI Triage** | Protect payment/settlement rails (e.g., SWIFT), Domain Controllers, core IdPs, and CDN edge proxies via SOAR allowlists (revoke suspect tokens rather than blind-isolating shared VIPs), maintain an **Approved-Test Register**, and keep AI SOC triage **strictly read-only** to prevent indirect prompt injection. |
| **6. Passive Deception Only** | Operate strictly on owned infrastructure (honeytokens, decoys, tarpits, fake wins, internal LLM refusal hooks). Prohibit "hack-back" counter-exploitation payloads due to legal and third-party collateral risk. |

---

## Multi-Cloud, Multi-IdP & Hybrid Capability Snapshot (December 2026)

| Surface / Platform | Native Managed Honeypot | Native Honeytoken Capability | Recommended Enterprise Pattern |
| :--- | :--- | :--- | :--- |
| **Microsoft (Azure / AD / Defender)** | No *(MDE Deception retired Oct 31, 2025 — `MC1137611`)* | **Partial:** Defender for Identity (`Honeytoken` AD entity tags); community Sentinel + Azure Key Vault solution | Use **MDI Honeytoken tags** (+ Event `4769` SPN traps) for AD, **Entra ID / Key Vault + Sentinel** for cloud traps, and **Defender XDR Automatic Attack Disruption** for containment. |
| **Multi-IdP (Keycloak & ForgeRock CIAM)** | No | No | Plant decoy OAuth2/OIDC clients (`client_id`/`client_secret`) and dormant realm/CIAM users; stream Keycloak/ForgeRock audit logs to SIEM; **disable** (do not delete) compromised apps on trigger. |
| **AWS** | No *(Amazon MadPot is internal; Marketplace partners available)* | No | Deploy **zero-privilege (`Deny *`) IAM AccessKeys** in an isolated canary AWS account + decoy Secrets Manager entries; alert and auto-quarantine via **CloudTrail → EventBridge → Lambda/SOAR**. |
| **Google Cloud (GCP)** | No | No | Deploy zero-permission **Service Account keys** in a dedicated canary project + decoy Secret Manager secrets; route via **Cloud Audit Logs → Log Router Sink → Pub/Sub / Google SecOps**. *(Must explicitly enable **Data Access** audit logs.)* |
| **Alibaba Cloud** | **Yes:** Security Center **Cloud Honeypot** (VPC Black Hole Probes + Host Probes + container decoys) | No *(Built-in GitHub AK Leak Detection)* | Enable **Security Center Cloud Honeypot** (VPC black-hole + host probes) for lateral movement, paired with DIY zero-privilege **RAM AccessKeys** monitored via **ActionTrail → SLS/EventBridge → Function Compute**. |
| **Private Cloud & On-Prem DMZ (Linux/IIS, DBs, BMCs, Edge)** | Via OpenCanary / partner sensors | No *(DIY first-party canaries)* | Deploy 7-layer first-party canaries: stateless CDN/WAF decoy routes (**no L3 IP shun on CDN proxy IPs**), Oracle/DB2/SQL BOLA canary rows, post-rotation IIS `web.config` decoys, and decoy BMC/Redfish listeners routed to an **internal SIEM collector**. |
| **Enterprise AI / LLM & MCP Gateways** | N/A | **Emerging:** Refusal-string / pre-inference hook kill switches *(Anthropic, Dec 2026)* | Plant **decoy LLM provider keys** (`LiteLLM`/`Dify`/`One API`) + `.mcp.json` lures, and deploy **pre-inference refusal-string hooks** at internal LLM/MCP gateways to abort errant internal agents inline. |

---

## Repository Contents

| Document / Path | Audience | Purpose |
| :--- | :--- | :--- |
| [`README.md`](./README.md) | Executives, CISO, Leadership | Executive summary, late-2026 empirical evidence, 6 core principles, and multi-cloud/hybrid matrix. |
| [`deliverables/Enterprise_Honeytoken_Strategy.pptx`](./deliverables/Enterprise_Honeytoken_Strategy.pptx) | Executives, Board, Architects | Editable 15-slide widescreen PowerPoint deck covering tempo evidence, 7-layer taxonomy, topology/egress rules, open-source/free/commercial options, 5-team views, and 90-day roadmap. |
| [`deliverables/Enterprise_Honeytoken_Architecture_and_Options.pdf`](./deliverables/Enterprise_Honeytoken_Architecture_and_Options.pdf) | Executives, CISO, SecOps | Comprehensive PDF brief covering reference architecture, 7-layer model, multi-cloud/IdP/DMZ patterns, open-source/free/commercial comparison, safeguards, and 5-team execution views. |
| [`docs/enterprise-architecture.md`](./docs/enterprise-architecture.md) | Security Architects, SOC Leads | End-to-end architecture, **7-Layer First-Party Canary Taxonomy**, Dual-Path Telemetry for egress-locked DMZs, attribution model, and reversible containment with critical-rail safeguards. |
| [`docs/cloud-playbooks.md`](./docs/cloud-playbooks.md) | Cloud, IAM & Platform Engineers | Step-by-step implementation patterns and gotchas for Microsoft/Azure, AWS, GCP, Alibaba Cloud, **Multi-IdP (Keycloak/ForgeRock)**, and **Hybrid/On-Prem DMZ (IIS, DB BOLA, BMCs, CDN/WAF)**. |
| [`docs/architecture-views-and-evidence.md`](./docs/architecture-views-and-evidence.md) | Architects, Threat Intel, QA | Four deep-dive analytical views: (1) Verified Oct–Dec 2026 Telemetry Evidence Matrix, (2) Kill-Chain Coverage Map, (3) Egress-Locked & CDN/WAF Topology View, and (4) 10-Point Failure-Mode QA Checklist. |
| [`docs/team-execution-views.md`](./docs/team-execution-views.md) | NetSec, IAM, SecOps, Cloud, AppSec | Role-based execution views for the 5 enterprise teams detailing owned layers, deliverables, guardrails, and cross-team dependencies. |
| [`docs/rollout-roadmap.md`](./docs/rollout-roadmap.md) | Program Managers, SecOps | Phased 0–14d / 30 / 60 / 90-day rollout plan, governance, Approved-Test-Register drills, and KPIs. |
| [`templates/`](./templates/) | Detection & DevSecOps Engineers | Starter templates: AWS IAM `Deny *` + EventBridge rule, GCP Cloud Logging sink filter, Microsoft Sentinel 6-query KQL pack, and expanded Token Registry JSON schema. |

---

## Recommended Immediate Actions (Days 0–30)
1. **Approve Passive-Only Deception & Containment Safeguards (Days 0–14):** Ratify a passive-only policy, pre-authorize reversible `< 15m` (target `< 5m` Tier-A) SOAR containment with **critical-rail allowlists** (settlement rails, DCs, core IdPs, CDN proxies), mandate **read-only AI triage**, and stand up an **Approved-Test Register**.
2. **Audit Logging & Egress Paths First (Days 0–14):** Confirm multi-region CloudTrail (AWS), ActionTrail (Alibaba), **Data Access audit logs** (GCP), Key Vault/Entra/Keycloak/ForgeRock SIEM ingestion, and **internal SIEM collectors** for egress-locked DMZ workloads.
3. **Deploy Quick-Win Identity & Network Traps (Days 0–14):** Tag dormant AD accounts in **Microsoft Defender for Identity**, plant decoy OAuth clients in **Keycloak/ForgeRock**, rotate real exposed ASP.NET `machineKey`s before planting post-rotation decoys, and pilot **Alibaba Cloud Honeypot** VPC probes.
4. **Roll Out the 7-Layer Canary Pilot (Days 15–30):** Deploy unique per-host/surface traps across 10–25 internet-facing VMs, AI/LLM gateways, edge CDN/WAF routes (stateless 403/tarpit, no CDN proxy shun), production DB BOLA rows, and decoy BMC listeners, then validate end-to-end under the Approved-Test Register.
