# SentinelAI — Technical Architecture & Presentation Guide

## 1. Plain-English System Walkthrough (For Live Demos & Viva)

When an alert arrives in SentinelAI, it flows through a deterministic **LangGraph StateGraph** shared across **5 specialized read-only AI agents**:

1. **Orchestrator Agent (Lead Detective)** — Reads the alert, generates a step-by-step investigation plan, and delegates targeted tasks to the Log Analyst, Context Agent, and Threat Intelligence Agent.
2. **Log Analyst Agent (Forensics Specialist)** — Executes read-only Python tools (`correlate_events_and_build_timeline`, `search_authentication_logs`, `search_network_logs`, `search_endpoint_logs`) across normalized Authentication, Network, and Endpoint logs. Builds a chronologically sorted event timeline stamped with exact `event_id`s (`AUTH-*`, `NET-*`, `END-*`).
3. **Context Agent (HR & IT Asset Specialist)** — Queries simulated corporate context (`get_user_context`, `get_asset_context`, `get_related_past_alerts`) to inspect user role, asset criticality (`low`–`critical`), open asset CVEs, approved maintenance change tickets (`CHG-*`), business travel notices (`TRV-*`), and historical alerts (`HIST-*`).
4. **Threat Intelligence Agent (Cyber Threat Researcher)** — Checks observed IPs and domains against the local IOC threat feed & corporate allowlist (`lookup_ioc_reputation`) and queries the persistent **ChromaDB RAG** vector database (`query_mitre_attack_rag`, `query_cve_rag`) containing authentic MITRE ATT&CK techniques and NVD CVE records.
5. **Critic Agent (Devil's Advocate & Quality Auditor)** — Runs a deterministic citation check (`verify_citations`) against the retrieved evidence pool to catch hallucinated IDs, checks for missing evidence gaps, explicitly tests benign explanations (to prevent false positives on authorized IT maintenance, corporate split-tunnel VPN travel, or scheduled vulnerability scanners), and can trigger up to `MAX_CRITIC_LOOPS` targeted re-investigation loops before returning to the Orchestrator for final report synthesis.

---

## 2. Deterministic Scoring & Safety Policies

### A. Citation Verification (Zero-Hallucination Guardrail)
Every tool stores retrieved records in `InvestigationState["observed_evidence"]` with canonical IDs (`AUTH-*`, `NET-*`, `END-*`, `USR-*`, `AST-*`, `HIST-*`, `IOC-*`, `T*`, `CVE-*`). When specialists or the Orchestrator cite evidence IDs, `verify_citations()` checks every ID against the retrieved pool and flags any ungrounded ID as a hallucinated citation.

### B. Hybrid Confidence Score (0–100%)
Instead of trusting raw LLM self-confidence alone, SentinelAI computes a weighted hybrid score:
- **35%** LLM self-assessed confidence
- **25%** Multi-source evidence breadth (Logs + User/Asset Context + Threat Intel/RAG)
- **20%** Citation grounding rate (penalized if any hallucinated IDs occur)
- **20%** Critic Agent independent verification score (in Full Multi-Agent mode)

### C. Objective Evidence & Report Quality Score (0–100)
- **35 pts:** Grounded citation validity (minus penalties for hallucinated citations)
- **25 pts:** Correlated multi-source event timeline coverage
- **20 pts:** Diversity of observed evidence types (Auth, Network, Endpoint, Context, IOC, MITRE, CVE)
- **20 pts:** Structured report completeness (Executive Summary + Recommended Actions)
*(During Evaluation Lab runs, ground-truth expected indicator recall is also blended in to measure missed indicators.)*

### D. Human-in-the-Loop (HITL) Escalation Policy
Human approval is automatically required whenever ANY of the following holds:
- Severity is **High** or **Critical**
- Confidence score is below `HITL_CONFIDENCE_THRESHOLD` (default **70%**)
- Verdict is **Suspicious** (uncertain outcome)
- Critic Agent flags **major unresolved evidence gaps**
- Automated verifier detects **any hallucinated citation**

---

## 3. Comparative Evaluation Design (Objective 8)

SentinelAI includes **15 ground-truth labeled scenarios** (3 per category across Brute Force, Suspicious Login, Phishing, Suspicious PowerShell, and Benign Look-Alikes) embedded inside background noise logs. Ground truth labels are stored in SQLite for evaluation only and are **strictly stripped** by `alert_to_agent_payload()` before any agent sees an alert.

The Evaluation Lab benchmarks 4 real configurations:
1. **Single-Prompt LLM** (`single_prompt`) — Alert text only; no tools, no RAG, no Critic.
2. **Single Agent (Tools + RAG)** (`single_agent`) — One generalist LLM with tools & ChromaDB RAG, no role specialization or Critic.
3. **Multi-Agent without Critic** (`multi_agent_no_critic`) — 4 agents (Orchestrator + 3 specialists), Critic disabled (ablation study).
4. **Full 5-Agent SentinelAI** (`multi_agent`) — Complete architecture with Critic verification & conditional re-investigation loop.

---

## 4. API Endpoints Reference (`http://127.0.0.1:8000`)

| Endpoint | Method | Purpose |
| :--- | :--- | :--- |
| `/api/system/health` | `GET` | System status, read-only guarantee, active LLM & ChromaDB stats |
| `/api/system/overview` | `GET` | Real-time SOC KPIs & verdict/severity distributions |
| `/api/system/llm` | `GET/PUT` | Inspect or update LLM provider, model, API key, HITL thresholds |
| `/api/system/llm/test` | `POST` | Live connectivity ping to active LLM provider |
| `/api/system/kb/search` | `GET` | Interactive ChromaDB vector search across MITRE ATT&CK & CVEs |
| `/api/alerts` | `GET/POST` | List/filter alert queue or submit custom security alerts |
| `/api/alerts/{id}/related-logs` | `GET` | Preview deterministic correlated logs for an alert |
| `/api/investigations/start` | `POST` | Launch live investigation (`multi_agent`, `multi_agent_no_critic`, `single_agent`, `single_prompt`) |
| `/api/investigations/{id}/stream` | `GET (SSE)` | Real-time Server-Sent Events stream of agent steps & tool outputs |
| `/api/investigations/{id}/export/markdown` | `GET` | Export structured incident report in Markdown |
| `/api/approvals` | `GET` | List pending or all Human-in-the-Loop approval cases |
| `/api/approvals/{id}/review` | `POST` | Submit analyst approval, verdict/severity override, or rejection |
| `/api/evaluation/scenarios` | `GET` | List the 15 labeled benchmark scenarios |
| `/api/evaluation/runs` | `GET/POST` | Launch or inspect comparative architecture benchmark runs |
| `/api/evaluation/runs/{id}/report/markdown` | `GET` | Download the comparative Evaluation Report for a run |
