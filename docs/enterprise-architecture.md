# Enterprise Honeytoken & Defensive Deception Architecture

This document defines the reference architecture, token taxonomy, placement strategy, attribution model, and automated containment workflow for an enterprise honeytoken program designed to withstand both human adversaries and machine-speed agentic frameworks (such as **ARTEX** and its derivatives).

---

## 1. End-to-End Architecture

A honeytoken program succeeds or fails on **out-of-band telemetry** and **automated response**. Alerts must never depend solely on an agent running on the compromised host.

```mermaid
flowchart LR
    subgraph Targets["Enterprise Footprint (Unique Tokens Per Host)"]
        VM["Linux / Windows VMs\n(~/.aws, ~/.config/gcloud,\n.env, web.config, SSH)"]
        AI["AI Gateways & Apps\n(LiteLLM, Dify, MCP,\nLLM API Keys)"]
        AD["Active Directory / Entra ID\n(Dormant Decoy Accounts)"]
        VPC["Cloud VPCs\n(Black-Hole / Decoy Probes)"]
    end

    subgraph Telemetry["Out-of-Band Detection Planes"]
        AWS["AWS CloudTrail\n(Canary Account)"]
        GCP["GCP Cloud Audit Logs\n(Data Access + Admin)"]
        MS["Defender for Identity /\nEntra / Key Vault Logs"]
        ALI["Alibaba ActionTrail /\nSecurity Center Honeypot"]
        GW["Internal LLM / MCP Gateway\n(Pre-Inference Refusal Hook)"]
    end

    subgraph Control["Correlation & Registry"]
        REG[("Token-to-Asset Registry\ntoken_id → host / owner")]
        SIEM["SIEM / SOAR\n(Sentinel / SecOps / Splunk)"]
    end

    subgraph Response["Machine-Speed Containment"]
        ISO["Auto-Isolate VM\n(SG/NSG Quarantine / EDR Isolate)"]
        REV["Revoke Real Sessions\n& Rotate Host Secrets"]
        KILL["Inline Agent Abort\n(Internal AI Agents)"]
        SOC["P1 SOC Escalation\nwith Full Host Context"]
    end

    VM --> AWS & GCP & MS & ALI
    AI --> AWS & GCP & GW
    AD --> MS
    VPC --> ALI

    AWS & GCP & MS & ALI --> SIEM
    REG <--> SIEM
    GW --> KILL
    GW --> SIEM

    SIEM --> ISO & REV & SOC
```

---

## 2. Five-Tier Token & Deception Taxonomy

Post-ARTEX incident analyses show autonomous agents systematically sweep web servers, environment variables, secret stores, AD directories, and AI gateways. A layered enterprise deployment spans five tiers:

### Tier 1 — Cloud IAM & API Credential Honeytokens *(Highest Priority)*
* **What:** Real-format, zero-privilege cloud credentials hosted in dedicated, empty **canary accounts/projects**:
  * AWS IAM AccessKeys (`AKIA...`) with an explicit `Deny *` policy.
  * GCP Service Account JSON keys with zero IAM role bindings.
  * Azure Service Principal / Entra ID decoy accounts or Azure Key Vault canary secrets.
  * Alibaba Cloud RAM AccessKeys with zero attached policies / explicit `Deny *`.
* **Why:** Attackers and automated scripts routinely run validation calls (`sts:GetCallerIdentity`, `gcloud auth`, `az account show`, `aliyun sts GetCallerIdentity`) within seconds of exfiltrating a key. Even an `AccessDenied` event is logged out-of-band in the cloud control plane.

### Tier 2 — AI / LLM Compute & Gateway Honeytokens *(Post-ARTEX Priority)*
* **External Attacker Lures (LLMjacking Defense):**
  * Amazon Threat Intelligence (MadPot, Nov 2026) and Microsoft (Nov 2026) documented ARTEX agents actively hunting **LiteLLM, Dify, One API**, `.env` files, and developer hosts for LLM provider API keys to fund attacker inference.
  * Plant monitored decoy AI API keys (OpenAI/Anthropic/Bedrock/Azure AI Foundry format) in internet-facing app configs, AI gateway servers, and developer jump boxes.
  * Where feasible, point decoy gateway configs at an internal **monitored proxy/canary endpoint** so any API call captures attacker source IP, prompt payload, and model target.
* **Internal Enterprise AI Agent Containment (Kill-Switch Honeytokens):**
  * Following Anthropic Frontier Red Team research (*"Containing AI agents with honeytokens"*, Dec 2026), organizations deploying autonomous internal AI agents can pair planted decoy secrets in restricted files, Kubernetes clusters, or vaults with **per-organization refusal strings and pre-inference gateway hooks**.
  * If a prompt-injected or misbehaving internal agent reads a honeytoken and ingests it into context, the LLM/MCP gateway aborts the session inline before exfiltration occurs.
  * *Operational caution:* Never expose refusal strings to untrusted external inputs where an attacker could inject them into legitimate prompts to trigger denial-of-service.

### Tier 3 — Enterprise Identity & Active Directory Honeytokens
* **What:** Dormant, enticingly named AD / Entra ID accounts (e.g., `svc-backup-prod`, `sql-migration-admin`) tagged with the **`Honeytoken` entity tag** in Microsoft Defender for Identity (MDI), plus matching Entra ID sign-in alert rules.
* **Design rules:**
  * Assign **zero** privileged group memberships (never actually add a honeytoken to Domain Admins).
  * Optionally register a realistic SPN on a zero-privilege decoy account (paired with SIEM Event ID `4769` monitoring) to catch automated Kerberoasting.
  * Exclude authorized vulnerability scanners and IAM sync services from touching the account, or monitor specifically for authentication/TGS requests rather than broad directory reads.

### Tier 4 — Host / VM & Application Lures ("Fake Wins" & Tarpits)
* **Where to plant on VMs:**
  * Linux: `~/.aws/credentials`, `~/.config/gcloud/application_default_credentials.json`, `~/.aliyun/config.json`, `/opt/<app>/.env`, `~/.ssh/config` (pointing to a decoy host/canary DNS).
  * Windows / IIS: `web.config` decoy database/API credentials, Windows Credential Manager entries referencing an AD honeytoken, decoy admin scripts in `C:\Scripts\` or user profiles.
* **Fake Wins & Tarpits (Post-ARTEX Insight):**
  * Microsoft's Nov 2026 testing against ARTEX demonstrated that combining decoys with **tarpits** (slow/throttled decoy responses that consume agent token/time budgets) and **"fake wins"** (plausible-looking decoy secrets or synthetic data that satisfy an agent's completion check) can divert autonomous traffic away from real production assets.

### Tier 5 — Network & VPC Honeypots
* **Alibaba Cloud:** Enable native **Security Center Cloud Honeypot** (agentless **VPC Black Hole Probes** catching internal subnet scans + **Host Probes** on ECS/IDC hosts).
* **AWS / Azure / GCP / On-Prem:** Because AWS, GCP, and Microsoft (post-MDE Deception retirement) do not offer native managed VPC honeypots, deploy isolated decoy appliances or partner deception sensors (e.g., Thinkst Canary, Acalvio, Tracebit, OpenCanary) in high-value VPCs/subnets to detect east-west reconnaissance.

---

## 3. Attribution & Lifecycle Management

Deploying identical honeytokens across hundreds of servers turns an actionable alert into an incident-response guessing game.

1. **Automated Per-Host Minting:** Provision honeytokens via Terraform / Ansible / AWS SSM / cloud-init during VM provisioning or golden-image hydration.
2. **Central Token Registry:** Store a lightweight metadata record (see [`templates/token-inventory-schema.json`](../templates/token-inventory-schema.json)) mapping every `token_id` to:
   * `cloud_provider` & `canary_account_id`
   * `target_hostname` / `instance_id` / `vpc_id`
   * `placement_path` (e.g., `/home/ubuntu/.aws/credentials`)
   * `asset_criticality` & `auto_containment_mode` (`alert_only` vs. `auto_isolate`)
   * `owner_team` & `deployed_at` / `last_tested_at`
3. **Decommissioning Hygiene:** Automatically revoke and delete a VM's honeytoken when the VM is terminated, or mark it `retired`—if a *retired* token ever fires later, it indicates an old snapshot, backup, or AMI was compromised.

---

## 4. Avoiding False Positives

| Trigger Mechanism | False-Positive Risk | Recommendation |
| :--- | :--- | :--- |
| **Credential authentication / API use** (CloudTrail, ActionTrail, Entra sign-in, Audit Logs) | **Near Zero** | **Primary standard** for enterprise VMs. Scanners and backups read files, but they do not authenticate with discovered credentials. |
| **Network connection to unreachable VPC IP / unused port** | **Low** (scanner noise if unexcluded) | Exclude authorized vulnerability/CMDB scanner IPs; treat all other hits as P1/P2. |
| **Local file-read (`auditd` / Sysmon / FIM)** | **Medium–High** | Use sparingly; requires tight allowlists for EDR, AV, backup agents, and secret scanners (Wiz, Inspector, TruffleHog). |
| **Document / URL / DNS Canarytokens** | **Low–Medium** | Great for phishing/exfiltration tracking (e.g., SharePoint/S3 decoy docs), but account for email link-scanners and security proxies pre-fetching URLs. |

---

## 5. Machine-Speed Containment Design

When ARTEX can escalate in 15–60 minutes, alerting alone is insufficient. Classify honeytoken alerts into two response tiers:

* **Tier A — Verified High-Confidence Tokens (Auto-Containment Enabled):**
  * Trigger: Any API call from a per-VM `Deny *` IAM/SA/RAM key, or a Defender for Identity `Honeytoken` authentication.
  * Automated actions within **< 60 seconds**:
    1. Enrich alert from the Token Registry (`token_id → instance_id`).
    2. **Quarantine the source VM** (attach deny-all egress/ingress quarantine Security Group / NSG, or invoke Defender for Endpoint / CrowdStrike host containment).
    3. **Revoke active cloud sessions** associated with the VM's *real* workload identity / IMDS role and rotate host-accessible secrets.
    4. Trigger **snapshot / forensic memory capture** before teardown and page the on-call SOC engineer as P1.
* **Tier B — Broader Network / File / Shared-Repo Lures (Fast Triage):**
  * Trigger: VPC probe hit from an unexcluded host, decoy S3/GCS bucket read, or public-repo secret leak.
  * Automated actions: Create P1/P2 incident, pull recent 15 minutes of host process/network telemetry, and prompt analyst for one-click isolation.

---

## 6. Governance & Legal Boundaries

Following late-2026 counter-exploitation research (e.g., **ArtexPot**) and advisories from the **Cloud Security Alliance (CSA)** and **SANS**, enterprise policy must enforce a strict boundary:

* **Allowed (Passive Deception):** Honeytokens, zero-privilege decoy accounts, isolated honeypots, tarpits, "fake wins," and internal LLM gateway refusal hooks operating **exclusively within enterprise-owned infrastructure**.
* **Prohibited (Active Counter-Exploitation / "Hack-Back"):** Planting weaponized payloads designed to execute code on attacker infrastructure. Attackers routinely route through compromised third-party relays or legitimate organizations, creating severe legal, regulatory, and collateral liability.
