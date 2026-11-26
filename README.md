# SentinelAI — Autonomous Multi-Agent System for Security Alert Triage & Incident Investigation

> **FAST NUCES Karachi — Computer Science (AI / Agentic AI)**  
> **Safety Notice:** Strictly read-only defensive research & educational prototype using synthetic and publicly modeled security data. Never executes real attacks or live containment actions.

---

## Architecture Overview

SentinelAI divides first-line SOC alert triage across **5 specialized LangGraph AI agents** collaborating over a typed shared investigation state (`InvestigationState`), backed by deterministic Python read-only tools, a persistent **ChromaDB RAG** knowledge base (**MITRE ATT&CK** + **NVD CVEs**), **SQLite** persistence, **FastAPI** with live **SSE** streaming, and a **React + TypeScript + Tailwind** SOC Dashboard.

| Agent | Responsibility | Read-Only Tools Used |
| :--- | :--- | :--- |
| **1. Orchestrator Agent** | Creates investigation plan, delegates to specialists, triggers Critic re-investigation loops, synthesizes final report & HITL policy | Shared State & Evidence Verifier |
| **2. Log Analyst Agent** | Searches, filters, and correlates Authentication, Network, and Endpoint logs into a chronological timeline | `correlate_events_and_build_timeline`, `search_*_logs` |
| **3. Context Agent** | Examines user profiles, asset criticality, approved change tickets/travel notices, and historical alerts | `get_user_context`, `get_asset_context`, `get_related_past_alerts` |
| **4. Threat Intelligence Agent** | Checks IP/domain reputation and maps suspicious behaviors to MITRE ATT&CK techniques & CVEs via RAG | `lookup_ioc_reputation`, `query_mitre_attack_rag`, `query_cve_rag` |
| **5. Critic Agent** | Audits citation traceability against retrieved IDs, identifies gaps, weighs benign hypotheses, and requests targeted re-investigation | Deterministic Citation Verifier + LLM Audit |

---

## Quick Start

### 1. Configure LLM Provider (`backend/.env` or Settings Page)
SentinelAI supports **Groq Cloud** (`console.groq.com`, free open-source Llama/Qwen models), **xAI Grok** (`console.x.ai`), **Google Gemini** (`aistudio.google.com`), **Ollama** (local offline), and any OpenAI-compatible API.

Copy `backend/.env.example` to `backend/.env` (the launch scripts do this for you) and add your API key — or paste it directly in the **LLM & RAG KB** tab inside the web dashboard.

### 2. Start Backend (FastAPI + SQLite + ChromaDB)
```powershell
cd backend
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
API docs available at `http://127.0.0.1:8000/docs`.

### 3. Start Frontend (React SOC Dashboard)
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

Or start both at once: `./start_sentinelai.ps1` (Windows) or `./start_sentinelai.sh` (Linux/macOS).

### 4. Run Automated Tests
```powershell
cd backend
pytest tests/ -v
```
12 tests, no API key needed. They include end-to-end runs of the real LangGraph pipeline, tools, RAG,
scoring, database and evaluation harness, with a scripted stand-in for the LLM.

### 5. Run the Full Comparative Benchmark (Evaluation Report)
```powershell
cd backend
python scripts/run_evaluation.py              # 4 configurations x 15 scenarios
python scripts/run_evaluation.py --delay 20   # pause between cases on free-tier rate limits
```
Results appear in the dashboard's **Evaluation Lab** and are written to `docs/EVALUATION_REPORT.md`.
Any run can also be downloaded from the Evaluation Lab as Markdown. Cases that still fail after
retries (e.g. HTTP 429) are listed separately and excluded from the metrics instead of aborting the run.

---

## Documentation
- [`docs/PROJECT_REPORT.md`](docs/PROJECT_REPORT.md) — final report: objectives mapped to implementation, architecture, data, evaluation, testing, ethics
- [`docs/EVALUATION_REPORT.md`](docs/EVALUATION_REPORT.md) — comparative evaluation results
- [`docs/ARCHITECTURE_AND_GUIDE.md`](docs/ARCHITECTURE_AND_GUIDE.md) — technical walkthrough, scoring, HITL policy and API reference

---

## Labeled Scenarios & Comparative Evaluation
SentinelAI includes **15 ground-truth labeled scenarios** (3 per required category: **Brute Force**, **Suspicious Login**, **Phishing Indicators**, **Suspicious PowerShell**, and **Benign Look-Alikes**) interleaved with realistic background noise logs.

The **Evaluation Lab** compares 4 configurations end-to-end without fabricated data:
1. **Single-Prompt LLM** (no tools, no RAG)
2. **Single Agent (Tools + RAG)** (generalist single-pass agent)
3. **Multi-Agent without Critic** (ablation)
4. **Full 5-Agent SentinelAI** (with Critic verification & re-investigation loop)

Measured metrics: **Verdict Accuracy**, **False-Positive Rate**, **Severity Agreement (Exact & ±1)**, **Evidence & Report Quality**, **Investigation Time**, **Tool Usage**, and **Error Breakdown** (Hallucinated Citations, Missed Indicators, Incorrect Classifications, Unnecessary Escalations).
