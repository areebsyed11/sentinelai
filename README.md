# SentinelAI

**An agentic SOC analyst: a team of LLM agents that triages security alerts, investigates them with real tools, checks its own evidence, and asks a human before anything disruptive happens.**

FAST NUCES Karachi · Computer Science (Agentic AI)

> **Read-only by design.** SentinelAI runs on a synthetic company's telemetry, never touches a live system, and only *simulates* response actions. It is a research and teaching prototype.

---

## What it does

1. **Detect.** 27 Sigma rules run over a week of synthetic telemetry (1,514 events from Windows auth, Entra ID, M365, mail gateway, endpoint and network sources) for a fictional logistics company, *Halcyon Freight*. Related detections are grouped into 47 alerts.
2. **Investigate.** For each alert a LangGraph agent team plans hypotheses, dispatches specialists that query the telemetry with tools, has a critic challenge the findings, and writes a report in which every claim cites an evidence ID.
3. **Verify.** Every citation is checked deterministically against the evidence the agents actually retrieved; ATT&CK techniques are grounded in a ChromaDB knowledge base; confidence blends the model's estimate with citation precision, evidence coverage and the critic's verdict.
4. **Ask.** A human-in-the-loop policy decides when an analyst must approve. The graph pauses with `interrupt()`, stores its state in a SQLite checkpoint, and resumes with the analyst's decision.
5. **Measure.** A built-in evaluation harness benchmarks architectures, models and guardrails on 47 labelled scenarios, with paired statistics, calibration, cost and an LLM judge from a different model family.

## Agentic AI concepts, and where each one lives

| Concept | How SentinelAI implements it | Code |
|---|---|---|
| Planning | The orchestrator writes competing malicious and benign hypotheses, then one task per specialist, before any tool runs | `agents/graph.py` · `node_plan` |
| Supervisor / multi-agent routing | Planned tasks run in order; when the plan is exhausted an LLM router decides whether more work could change the verdict (at most two extensions) | `node_supervisor` |
| Tool use (ReAct) | Three specialists reason and act in a loop with 15 read-only tools and finish through a typed submit tool; parallel tool calls allowed | `agents/react.py`, `tools/registry.py` |
| Specialisation | Log Analyst (HQL search over telemetry), Context (directory, assets, tickets, travel, history, case memory), Threat Intel (IOC feed, ATT&CK and CVE RAG). Each sees only its own tools | `agents/prompts.py` |
| Reflection | A Critic audits findings, tests the strongest benign explanation and sends targeted follow-up tasks back to a specialist | `node_critic` |
| Shared memory (blackboard) | An evidence ledger records every record any agent retrieved, with provenance; agents cite ledger IDs | `tools/runtime.py` |
| Long-term memory | Analyst-reviewed cases are embedded in ChromaDB and recalled for similar alerts | `rag/knowledge_base.py` · `CaseMemory` |
| Grounding (RAG) | MITRE ATT&CK techniques and CVEs in ChromaDB (MiniLM embeddings); techniques the KB does not contain are dropped | `rag/knowledge_base.py` |
| Self-verification | Deterministic citation check, ATT&CK grounding and a hybrid confidence score after synthesis | `agents/scoring.py` |
| Guardrails | Attacker-controlled fields are screened by heuristics and Llama Prompt Guard 2, then wrapped as untrusted data rather than deleted | `guardrails/injection.py` |
| Human in the loop | Policy-driven approval with LangGraph `interrupt()` and durable SQLite checkpoints | `node_human_review` |
| Bounded autonomy | Budgets for tool turns, dispatches, critic rounds and follow-ups; per-provider rate and token limits | `config.py`, `llm/runtime.py` |
| Observability | Every plan, route, thought, tool call, review and token is streamed over SSE, stored and replayable | `services/investigations.py` |
| Evaluation | Ablations, cross-model comparison, adversarial robustness, run-to-run consistency, LLM-as-judge and a human study | `services/evaluation/` |

All paths are under `backend/app/`.

## Architecture

```mermaid
flowchart LR
    S((start)) --> P[Plan]
    P --> SUP{Supervisor}
    SUP -->|task| LA[Log Analyst<br/>ReAct · HQL]
    SUP -->|task| CX[Context<br/>ReAct · business]
    SUP -->|task| TI[Threat Intel<br/>ReAct · RAG]
    LA --> SUP
    CX --> SUP
    TI --> SUP
    SUP -->|review| CR[Critic]
    CR -->|follow-ups| SUP
    CR --> SY[Synthesize]
    SUP --> SY
    SY --> V[Verify<br/>citations · ATT&CK · confidence]
    V --> H[Human review<br/>interrupt]
    H --> R[Respond<br/>simulated actions]
    R --> E((end))
```

The same graph is compiled in four variants so each design choice can be measured on its own:

| Pipeline | What it is |
|---|---|
| `single_prompt` | One LLM call with the alert, no tools (baseline) |
| `single_agent` | One ReAct agent with every tool |
| `multi_agent_no_critic` | Planner, supervisor and specialists, no reflection |
| `multi_agent` | The full team with the critic |

More detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Models

Any agent can run on any supported provider, and agents can be mixed (for example a large orchestrator with small specialists). Models are written as `provider:model`.

| Provider | Example models | Key | Cost |
|---|---|---|---|
| Groq | `groq:openai/gpt-oss-20b`, `groq:openai/gpt-oss-120b`, `groq:qwen/qwen3.8-27b` | `GROQ_API_KEY` | free tier, low daily token cap |
| Google Gemini | `gemini:gemini-2.5-flash`, `gemini:gemini-2.5-flash-lite` | `GEMINI_API_KEY` | free tier |
| Ollama (local) | `ollama:qwen2.5:3b`, `ollama:llama3.2:3b`, `ollama:qwen2.5:7b` | none (`OLLAMA_BASE_URL`) | free, offline |
| Anthropic | `anthropic:claude-haiku-5-5`, `anthropic:claude-sonnet-5-5` | `ANTHROPIC_API_KEY` | paid |
| OpenAI-compatible, OpenRouter, xAI | any | see `.env.example` | varies |

The **Models & settings** page shows which providers are ready, tests any model with one click, and assigns a model to each agent.

## Quick start

Requirements: Python 3.11+ and Node 20+ (or just Docker).

```powershell
# Windows
.\start_sentinelai.ps1          # API on :8000 and dashboard on :5173
.\start_sentinelai.ps1 -Prod    # build once, serve everything on :8000
```

```bash
# Linux / macOS
./start_sentinelai.sh
./start_sentinelai.sh --prod
```

The first run creates `backend/.venv`, installs dependencies and copies `backend/.env.example` to `backend/.env`. Add at least one provider key to `backend/.env`, or use the settings page. The database, checkpoints and vector store are created on first start under `backend/storage/`; delete that folder to reset everything.

**Docker**

```bash
docker compose up --build                    # http://localhost:8000
docker compose --profile local up --build    # also starts an Ollama container
docker compose exec ollama ollama pull qwen2.5:3b
```

**Ollama without Docker:** install from https://ollama.com/download, then run `ollama pull qwen2.5:3b` and `ollama pull llama3.2:3b`. Those models then show as ready in the dashboard.

**Manual start**

```bash
cd backend && python -m venv .venv && .venv/Scripts/pip install -r requirements.txt   # .venv/bin/pip on Linux/macOS
.venv/Scripts/python -m uvicorn app.main:app --port 8000
cd frontend && npm install && npm run dev
```

The API's OpenAPI docs are at http://127.0.0.1:8000/docs.

## The dashboard

| Page | What it is for |
|---|---|
| Overview | Alerts awaiting triage, approvals, verdicts, token use, triage queue, recent agent activity |
| Alerts / alert detail | Queue with keyboard navigation (`j`/`k`/`enter`); detections, a timeline in source swimlanes, triggering events, and a launcher (architecture, model, HITL) |
| Investigation | Live agent graph, streamed trace, report with clickable citations, plan and findings, evidence ledger, Gantt timeline of agents, cost, quality ratings, and replay |
| Approvals | Reports paused at the human-review interrupt |
| Hunt | HQL search over the telemetry lake, with a histogram, events and aggregations |
| Detection rules | The 27 Sigma rules as YAML |
| Agent architecture | The compiled graph for each pipeline, the concepts above, each agent's tools, prompts and budgets |
| Evaluation / experiment | Presets and a factorial experiment builder; results with confidence intervals, paired tests, confusion, calibration, cost and judge scores |
| Analyst study | A within-subject study: analysts triage alerts with and without the AI report |
| Models & settings | Provider keys, model tests, per-agent models, budgets, guardrails, HITL threshold |

Press `Ctrl K` for the command palette, `g` followed by a letter to jump between pages, and `t` to switch between the dark and light themes.

## Evaluation

The ground truth has 47 scenarios: 25 confirmed incidents, 15 false positives and 7 suspicious cases. They cover brute force, phishing, suspicious logins, PowerShell, lateral movement, web compromise, exfiltration, benign look-alikes and 6 prompt-injection attacks. Scenarios are split into a development set (23), used while building, and a held-out test set (24), used for reporting.

Experiments are YAML presets in `backend/experiments/`:

| Preset | Question it answers |
|---|---|
| `smoke.yaml` | Does a newly configured model work end to end? (3 cases) |
| `ablation.yaml` | Do planning, specialisation and reflection improve accuracy, and at what cost? |
| `models.yaml` | How do hosted open-weight, proprietary and local models compare in the same pipeline? |
| `adversarial.yaml` | Do guardrails stop prompt injection hidden in log fields? |
| `consistency.yaml` | How stable are verdicts across repeated runs? |
| `local.yaml` | Can small offline models do the job? |

Run them from the Evaluation page or the command line:

```bash
cd backend
.venv/Scripts/python scripts/run_experiment.py experiments/ablation.yaml --dry-run   # plan and cost estimate
.venv/Scripts/python scripts/run_experiment.py experiments/ablation.yaml
.venv/Scripts/python scripts/run_experiment.py --resume EXP-XXXXXX                    # after a daily-quota pause
.venv/Scripts/python scripts/run_experiment.py --report EXP-XXXXXX > report.md
```

**Metrics.**
- **Verdict quality:** accuracy and macro-F1 over verdicts; escalation false-negative and false-positive rates; severity exact and within-one.
- **Evidence:** ATT&CK precision and recall; evidence recall (cited and retrieved); citation precision.
- **Robustness and calibration:** injection resistance; calibration as Brier score and ECE.
- **Cost:** tokens, LLM calls, tool calls and latency.

**Statistics.**
- 95% bootstrap confidence intervals.
- Exact McNemar tests between arms that differ in exactly one factor.
- Wilcoxon signed-rank and weighted kappa for the human study and judge agreement.

**LLM judge.** The judge scores report quality on five criteria and is chosen from a different model family than the agents, to avoid self-preference.

Each provider runs in its own worker at its own rate limit. If a free-tier daily quota runs out, the experiment pauses and can be resumed.

## Project layout

```
backend/
  app/
    agents/       LangGraph graph, prompts, ReAct loop, schemas, confidence and verification
    api/          FastAPI routers (system, alerts, telemetry, investigations, evaluation, study)
    data/         synthetic dataset, generator, telemetry store
    detection/    Sigma engine and 27 rules
    guardrails/   prompt-injection screening
    llm/          provider catalogue, rate limiting, retries
    query/        HQL query language
    rag/          ChromaDB knowledge base and case memory
    services/     investigation runner, detection, evaluation harness
    tools/        the agents' read-only tools and evidence ledger
  experiments/    experiment presets (YAML)
  scripts/        run_experiment.py, generate_dataset.py
  tests/          pytest suite
frontend/         React 18 + TypeScript + Vite + Tailwind dashboard
docs/             architecture notes and reports
```

## Tests

```bash
cd backend && .venv/Scripts/python -m pytest -q
```

The suite covers the dataset and detection, the tools and scoring, the agent graph (with a scripted fake LLM, including the HITL interrupt and resume) and the evaluation statistics. It makes no network calls.

## Limitations

- The telemetry is synthetic. It is realistic in structure but far smaller and cleaner than a production SIEM.
- Free tiers cap daily tokens. A full benchmark needs a paid tier (Groq's developer tier costs very little), several days of resumed runs, or local models.
- Response actions are simulated. Nothing is ever executed.
