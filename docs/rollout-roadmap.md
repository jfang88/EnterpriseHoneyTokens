# Enterprise Rollout Roadmap (Days 0–14 Urgent Track + 30 / 60 / 90 Days)

A phased, risk-driven rollout plan engineered for **post-ARTEX intrusion tempos (15 minutes – 3 hours)**: pairing immediate reversible containment safeguards and telemetry readiness (Days 0–14) with full 7-layer canary deployment and IaC fleet automation.

---

## Phase 0 / Urgent P0 Track (Days 0–14): Safeguards, Telemetry & Quick-Win Traps

**Objective:** Put the legal, containment, and logging guardrails in place so canary hits trigger safe, sub-15-minute containment rather than blind tickets or self-inflicted outages.

| Workstream | Deliverables | Owner |
| :--- | :--- | :--- |
| **Policy & Containment Pre-Auth** | Ratify **Passive Deception Only** policy. Pre-authorize reversible `< 15m` (target `< 5m` Tier-A) SOAR containment with **Critical-Rail Allowlists** (settlement rails like SWIFT, DCs, core IdPs, core DB VIPs, CDN edge IPs) and **Read-Only AI Triage**. | CISO / Legal / SecOps |
| **Approved-Test Register** | Stand up an out-of-band register for authorized purple-team exercises and synthetic canary checks so governed tests never trigger unscheduled outages. | AppSec / SecOps |
| **Telemetry & Egress Verification** | Verify CloudTrail, ActionTrail, **GCP Data Access Audit Logs**, Key Vault/Entra/Keycloak/ForgeRock SIEM ingestion, Edge CDN/WAF header logs (`True-Client-IP`), and **internal SIEM collectors** for egress-locked DMZs. | SecOps / NetSec / Cloud |
| **Identity & IIS Prerequisites** | Tag 3–5 dormant AD accounts in **Defender for Identity** (+ SPN `4769` rule); plant decoy OAuth clients in **Keycloak/ForgeRock**; rotate real exposed ASP.NET `machineKey`s and vault live secrets before planting IIS decoys. | IAM / Platform |

**Days 0–14 Exit Gate:** Trigger one synthetic test canary per control plane under the Approved-Test Register; verify SIEM attribution in **< 2 minutes** and confirm Critical-Rail Allowlist logic prevents VIP blackholing.

---

## Phase 1 (Days 15–30): Full 7-Layer First-Party Canary Pilot

**Objective:** Deploy all 7 canary layers across high-exposure internet-facing, identity, database, management, and AI pilot surfaces.

1. **Isolated Canary Cloud Infrastructure:** Provision empty canary accounts/projects in AWS (`Deny *` SCP), GCP (SA-key-allowed folder), Azure, Alibaba Cloud (including VPC Black Hole Probe pilot), and Private Cloud.
2. **Deploy First-Party Canaries (7-Layer Pilot):**
   * **Layer 1 (Web/JS):** Seed 2–3 hidden breadcrumb routes behind CDN/WAF returning stateless HTTP 403 / tarpits (confirm **0% L3 IP Shun** on downstream WAF).
   * **Layer 2 (DB BOLA):** Insert synthetic BOLA canary rows in 1–2 high-value Oracle/DB2/SQL tables with DB/API audit alerts.
   * **Layers 3–5 (IdP/Cloud/DMZ):** Deploy unique per-VM cloud keys, decoy `web.config` / `.env` lures, and decoy OAuth clients on 10–25 internet-facing Linux/IIS VMs.
   * **Layer 6 (BMC/Mgmt):** Stand up decoy BMC/Redfish listeners on DMZ/server VLANs outside the PAM bastion ring.
   * **Layer 7 (AI/LLM):** Plant decoy LLM keys and `.mcp.json` lures on AI gateway / developer jump hosts.
3. **Token Registry MVP:** Populate central registry ([`templates/token-inventory-schema.json`](../templates/token-inventory-schema.json)) with `token_id`, `callback_plane`, and `containment_safeguard_class`.

---

## Phase 2 (Days 31–60): Automated Per-VM & Hybrid Scale via IaC

**Objective:** Scale unique-per-host honeytokens across production VMs, hybrid clouds, and AI gateways with zero manual toil and zero false positives.

1. **Prioritized Fleet Waves:**
   * **Wave 1:** All internet-facing web/app servers (Linux, IIS/ASP.NET, API gateways), legacy `/api/v1` endpoints, and **AI/LLM gateways** (`LiteLLM`, `Dify`, `Ollama`, MCP servers).
   * **Wave 2:** Jump boxes, CI/CD runners, PAM bastions, private cloud VMs, and database/middleware tiers.
   * **Wave 3:** Developer workstations and internal staging environments.
2. **Automate Minting, Attribution & Retirement:**
   * Integrate token provisioning into Terraform / Ansible / AWS SSM / cloud-init; automatically write registry metadata on deploy and mark tokens `retired` on teardown (keeping rules active to catch compromised snapshots/AMIs).
3. **Noise-Proofing (14-Day Soak):**
   * Confirm backup jobs, vulnerability/CMDB scanners, EDR/AV, and cloud secret scanners (Wiz, Inspector, TruffleHog) generate **0 false positives** across 14 consecutive days before flipping Wave 1–2 assets to `auto_isolate`.

**Phase 2 Exit Gate:** >= 80% of internet-facing VMs and 100% of AI gateway hosts carry unique, registered honeytokens with a 0% false-positive rate over 14 days.

---

## Phase 3 (Days 61–90): Machine-Speed Auto-Containment & Purple-Team Validation

**Objective:** Achieve verified `< 5m` Tier-A / `< 15m` SLA automated containment and extend kill-switch protection to internal AI agents.

1. **Graduate Validated Tier-A Tokens to `auto_isolate`:**
   * Connect Microsoft Defender XDR Automatic Attack Disruption + Sentinel, AWS EventBridge/Lambda, GCP Pub/Sub/Cloud Functions, Alibaba ActionTrail/Function Compute, and on-prem SOAR/EDR playbooks to execute reversible quarantine + token revocation + disk snapshots.
2. **Pilot Internal AI Agent Kill-Switch Hooks:**
   * Deploy pre-inference refusal-string hooks (e.g., Anthropic Apache-2.0 Rust pattern) on internal LLM/MCP gateways to halt errant internal coding/ops agents inline.
3. **ARTEX-Tempo Purple-Team Exercise:**
   * Log an exercise in the Approved-Test Register; run an automated credential-sweep and BOLA/BMC probe simulation against a staging VM and measure **MTTD (< 2m)** and **MTTC (< 5m Tier-A / < 15m SLA)**.
4. **Ongoing Hygiene:** Run monthly automated synthetic canary tests across every `callback_plane` and quarterly audits for orphaned/retired tokens.

---

## Program KPIs

| Metric | Target | Why It Matters |
| :--- | :--- | :--- |
| **False-Positive Rate** | `< 1%` (`0%` on Tier-A auth tokens) | Preserves SOC & engineering trust so automated containment stays enabled. |
| **Mean Time to Detect (MTTD)** | `< 2 minutes` from token use to SIEM alert | Essential when autonomous agents escalate in 15 minutes to 3 hours. |
| **Mean Time to Contain (MTTC)** | `< 5 minutes` Tier-A (`< 15m` program SLA) | Stops lateral movement before DCSync, BOLA exfil, or LLMjacking. |
| **Unique Attribution Rate** | `100%` of alerts map to exact host/route/DB | Eliminates forensic guesswork during an active incident. |
| **High-Risk & AI Gateway Coverage** | `>= 90%` of in-scope VMs & AI gateways | Covers primary ARTEX entry, IIS, IdP, and MCP/LLM targets. |
| **Synthetic Health Check Pass Rate** | `100%` monthly across all callback planes | Catches silent audit-log or egress-collector regressions early. |
