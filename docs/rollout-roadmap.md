# Enterprise Rollout Roadmap (30 / 60 / 90 Days)

A pragmatic, low-friction rollout plan for deploying honeytokens and passive deception across a multi-cloud enterprise without causing alert fatigue or operational disruption.

---

## Phase 1: Foundation & Quick Wins (Days 1–30)

**Objective:** Establish governance, isolated canary infrastructure, audit log prerequisites, and first native identity/network tripwires.

| Workstream | Deliverables | Owner |
| :--- | :--- | :--- |
| **Governance & Policy** | Formalize a **Passive Deception Only** policy (explicitly prohibiting active "hack-back" payloads). Approve canary account/project standards and SOC P1 response SLAs. | CISO / Legal / SecOps |
| **Canary Cloud Isolation** | Provision dedicated, empty canary accounts/projects in AWS (`Deny *` SCP), GCP (SA-key-allowed folder), Azure (dedicated decoy Key Vault/Entra apps), and Alibaba Cloud. | Cloud Platform |
| **Telemetry Verification** | Confirm multi-region **AWS CloudTrail**, **GCP Data Access Audit Logs**, **Azure Key Vault/Entra Diagnostic Logs**, and **Alibaba ActionTrail → SLS** are active and flowing to the SIEM. | SecOps / Cloud Eng |
| **Native Quick Wins** | • Create and tag 3–5 dormant AD accounts with **Defender for Identity `Honeytoken`** tags.<br>• Enable **Alibaba Cloud Security Center Cloud Honeypot** (VPC Black Hole Probe) in pilot VPCs (if using Alibaba Cloud). | Identity / Cloud Sec |
| **Token Registry MVP** | Stand up the central Token Registry (Git-backed DB, CMDB table, or DynamoDB/CosmosDB) using [`templates/token-inventory-schema.json`](../templates/token-inventory-schema.json). | SecEng |

**Phase 1 Exit Gate:** Deliberately trigger one test honeytoken in each cloud and confirm an enriched SIEM alert arrives in **< 2 minutes** with zero unintended blast radius.

---

## Phase 2: Automated Per-VM & AI-Gateway Deployment (Days 31–60)

**Objective:** Scale unique-per-host honeytokens to internet-facing servers, crown-jewel VMs, and AI infrastructure via IaC.

1. **Prioritize High-Risk Targets (Post-ARTEX Priority Order):**
   * **Wave 1:** Internet-facing web/app servers (Linux, IIS/ASP.NET, API gateways) and **AI/LLM gateways** (LiteLLM, Dify, internal inference proxies, RAG apps).
   * **Wave 2:** Jump boxes, CI/CD runners, bastion hosts, and database/middleware tiers.
   * **Wave 3:** Developer workstations and internal staging environments.
2. **Automate Token Minting & Placement:**
   * Integrate token provisioning into Terraform / Ansible / AWS SSM / cloud-init so every host receives **unique** cloud IAM/SA/RAM keys plus decoy **LLM API keys** in `.env` / `~/.aws/credentials` / `~/.config/gcloud/` / `web.config`.
   * Automatically register `token_id → instance_id → owner` at deploy time and mark tokens `retired` on host teardown.
3. **Noise-Proofing:**
   * Validate that backup jobs, vulnerability scanners, EDR/AV, and cloud secret scanners (Wiz, Inspector, TruffleHog) produce **0 false positives** over a 14-day soak period.
   * Remember: credential-*use* alerts rarely false-positive; if using VPC probes or file-read traps, explicitly allowlist scanner IPs/processes.

**Phase 2 Exit Gate:** >= 80% of internet-facing VMs and 100% of AI gateway hosts carry unique, registered honeytokens with a 0% false-positive rate over 14 consecutive days.

---

## Phase 3: Machine-Speed Auto-Containment & Red-Team Validation (Days 61–90)

**Objective:** Close the speed gap against 15-minute autonomous agent attacks (ARTEX-class threats) by moving from alerting to automated containment.

1. **Wire Automated Containment Playbooks (Tier A Tokens):**
   * **Microsoft:** Enable Defender XDR **Automatic Attack Disruption** + Sentinel Logic App for automatic host isolation on MDI/Key Vault honeytoken hits.
   * **AWS / GCP / Alibaba:** Connect EventBridge / Pub/Sub / SLS alerts to Lambda / Cloud Functions / Function Compute to automatically attach a **quarantine Security Group / firewall tag**, revoke the VM's real workload sessions, and snapshot disks.
   * Start in `notify_and_approve` mode for 2 weeks, then promote validated production tiers to `auto_isolate`.
2. **Evaluate Internal AI Agent Kill-Switch Honeytokens:**
   * If running autonomous internal coding/ops AI agents, pilot **refusal-string honeytokens** with pre-inference hooks at your internal LLM/MCP gateway (following Anthropic's Dec 2026 pattern) to halt out-of-bounds reads inline.
3. **Purple-Team / ARTEX Simulation Exercise:**
   * Run a controlled breach simulation on a staging VM where a tester/agent sweeps files, harvests credentials, and tests them.
   * Measure **Mean Time to Detect (MTTD)** and **Mean Time to Contain (MTTC)**—target **MTTD < 2 minutes** and **MTTC < 5 minutes**.
4. **Quarterly Operational Hygiene:**
   * Audit token inventory vs. live VM inventory (flag orphaned or triggered retired tokens).
   * Rotate decoy naming conventions and verify audit-log pipelines quarterly (silent logging regressions are the #1 cause of dead honeytokens).

---

## Program KPIs

| Metric | Target | Why It Matters |
| :--- | :--- | :--- |
| **False-Positive Rate** | `< 1%` (aim for `0%` on credential-use tokens) | Preserves SOC trust so auto-containment stays enabled. |
| **Mean Time to Detect (MTTD)** | `< 2 minutes` from token use to SIEM alert | Essential when autonomous agents pivot in 15–60 minutes. |
| **Mean Time to Contain (MTTC)** | `< 5 minutes` (automated for Tier A) | Stops lateral movement before privilege escalation or exfiltration. |
| **Unique Attribution Rate** | `100%` of alerts map to a single host/asset | Eliminates forensic guesswork during an active incident. |
| **Crown-Jewel & AI Gateway Coverage** | `>= 90%` of in-scope VMs/gateways | Ensures broad tripwire coverage across primary ARTEX targets. |
| **Pipeline Health Check Pass Rate** | `100%` monthly synthetic canary test | Guarantees CloudTrail / GCP Data Access / ActionTrail sinks haven't silently broken. |
