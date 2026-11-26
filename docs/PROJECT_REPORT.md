# SentinelAI — Final Project Report

**An Autonomous Multi-Agent System for Security Alert Triage and Incident Investigation**

FAST NUCES Karachi — Department of Computer Science — Agentic AI

| Roll No. | Name | Role |
|---|---|---|
| 22k-4042 | Syed Areeb Hussain | Multi-agent architecture and backend development |
| 22k-4083 | Arooba Faisal | Security investigation, log analysis and RAG integration |
| 22k-8714 | Amanullah Kazi | Critic Agent, dashboard development and evaluation |

---

## 1. Summary

SentinelAI is a working prototype of the system described in our proposal. Five specialised agents
(Orchestrator, Log Analyst, Context, Threat Intelligence and Critic) collaborate through a shared
LangGraph state to investigate security alerts. They use read-only Python tools over synthetic
authentication, network and endpoint logs, a ChromaDB RAG knowledge base of MITRE ATT&CK techniques
and CVE records, and simulated user/asset context. Each investigation ends with a verdict
(false positive, suspicious, confirmed incident), a severity (low to critical), a hybrid confidence
score, an evidence-referenced incident report, and a human-approval step for high-severity or
uncertain cases. A React dashboard shows the investigation live, and an evaluation harness compares
the system against a single-prompt LLM and a single tool-using agent on 15 labelled scenarios.

## 2. Objectives and How Each Was Met

| # | Proposal objective | Implementation |
|---|---|---|
| 1 | Multi-agent architecture with delegation and shared state | `backend/app/agents/graph.py` builds a LangGraph `StateGraph`: Orchestrator plan → Log Analyst → Context → Threat Intel → Critic → (optional re-investigation loop) → Orchestrator synthesis. All agents read and write the typed `InvestigationState` (`agents/state.py`), which is the shared memory. The Orchestrator's plan includes per-agent delegated tasks. |
| 2 | Log search, filtering, correlation and timelines | `backend/app/tools/log_tools.py`: `search_authentication_logs`, `search_network_logs`, `search_endpoint_logs`, and `correlate_events_and_build_timeline`, which joins events by user, host, IP and indicators inside a time window and returns a sorted timeline with event IDs (`AUTH-*`, `NET-*`, `END-*`). |
| 3 | RAG over MITRE ATT&CK and CVE descriptions with a vector DB | `backend/app/rag/knowledge_base.py`: persistent ChromaDB collection of 26 ATT&CK techniques and 12 CVE records (`data/mitre_cve_kb.py`). Uses `all-MiniLM-L6-v2` sentence embeddings when available, with a local TF-IDF embedding fallback so it works offline. The index rebuilds itself when the knowledge base changes. |
| 4 | Context retrieval and Context Agent | `backend/app/tools/context_tools.py`: user profiles (role, normal hours/locations, approved change tickets, travel notices), asset criticality and open CVEs, and related past alerts. Used by the Context Agent node. |
| 5 | Critic Agent with evidence checks, gaps, benign explanations and follow-up | `critic_agent_node` first runs a deterministic citation check (every cited ID must have been returned by a tool), then an LLM review of gaps and benign hypotheses. It can request a targeted re-investigation (`reinvestigate_node`), bounded by `MAX_CRITIC_LOOPS`. |
| 6 | Verdict categories, severity levels, confidence | `backend/app/agents/scoring.py`: verdict/severity normalisation, and a hybrid confidence score (35% LLM self-assessment, 25% evidence breadth, 20% citation grounding, 20% Critic verification) so the score does not rely on the model alone. |
| 7 | Structured reports and human approval | The Orchestrator synthesises an executive summary, timeline, MITRE/CVE mapping, Critic notes and recommended actions; exported as Markdown (`/api/investigations/{id}/export/markdown`). The HITL policy routes high/critical, suspicious, low-confidence, critic-flagged or hallucination-flagged cases to the **Approvals** page, where an analyst approves, overrides or rejects. |
| 8 | Evaluation against single-prompt and single-agent baselines | `backend/app/agents/baselines.py` (single prompt, single agent with tools + RAG), plus a no-Critic ablation. `services/evaluation_service.py` runs the benchmark and computes verdict accuracy, false-positive rate, severity agreement, evidence quality, time, tool usage and an error breakdown. `scripts/run_evaluation.py` runs it headless and writes `docs/EVALUATION_REPORT.md`. |

## 3. System Architecture

```
            ┌──────────────── React + TypeScript dashboard (Vite, Tailwind, Recharts) ─────────────────┐
            │ Overview · Alert queue · Live investigation · Approvals · History · Evaluation · Settings │
            └──────────────────────────────┬───────────────────────────────────────────────────────────┘
                                           │ REST + Server-Sent Events
            ┌──────────────────────────────▼───────────────────────────────────────────────────────────┐
            │ FastAPI  ── investigation service ── evaluation harness ── SQLite (SQLAlchemy)           │
            │                     │                                                                    │
            │          LangGraph StateGraph (shared InvestigationState)                                │
            │  Orchestrator ─► Log Analyst ─► Context ─► Threat Intel ─► Critic ─┬─► Orchestrator      │
            │      (plan)                                                    ▲   │     (synthesis)     │
            │                                                                └───┘ re-investigate      │
            │                     │ read-only tools                                                    │
            │   auth / network / endpoint logs · users & assets · past alerts · IOC feed · ChromaDB RAG│
            └──────────────────────────────────────────────────────────────────────────────────────────┘
```

**LLM provider.** The proposal called for a local or freely available model. SentinelAI supports
Ollama (fully local), Groq's free tier (open-weight models such as `gpt-oss-20b/120b`), Google Gemini's
free tier, xAI and any OpenAI-compatible endpoint, selectable at runtime from the Settings page.

**Evidence over generation.** Tools, not the LLM, produce the evidence. Every tool result is added to
an evidence ledger with a canonical ID; agents may only cite IDs from that ledger, and any other ID
is flagged as hallucinated, lowers confidence and forces human review.

## 4. Data and Scenarios

All data is synthetic (no real organisational logs), generated by `backend/app/data/seed_data.py`:
authentication, network and endpoint logs with background noise, simulated users and assets, an IOC
feed with an allowlist, and historical alerts. There are 15 labelled scenarios, three per category:

| Category | Scenarios | Ground-truth mix |
|---|---|---|
| Brute-force logins | SCN-BF-01..03 | confirmed (high, critical) and suspicious |
| Suspicious login activity | SCN-SL-01..03 | confirmed (critical, high) and suspicious |
| Phishing indicators | SCN-PH-01..03 | confirmed (high, critical) and suspicious |
| Suspicious PowerShell | SCN-PS-01..03 | confirmed (high, critical) and suspicious |
| Benign look-alikes | SCN-BN-01..03 | false positives: approved IT maintenance, business travel on split-tunnel VPN, authorised vulnerability scanner |

Ground-truth labels are stored for scoring only and are stripped before any agent sees the alert.

## 5. Evaluation

The benchmark compares four configurations: single-prompt LLM, single agent with tools and RAG,
multi-agent without the Critic (ablation), and the full five-agent system. Results are in
[`EVALUATION_REPORT.md`](EVALUATION_REPORT.md).

The run currently in the report used Groq `gpt-oss-120b` on 7 of the 15 scenarios (one per attack
category plus all three benign traps). On that subset, both tool-using designs clearly beat the
single prompt (42.9% verdict accuracy and a 100% false-positive rate on the benign traps for the
single prompt, against 0% false positives for every tool-using design). The no-Critic multi-agent
configuration scored 100% verdict accuracy with zero hallucinated citations; the full system scored
85.7% (one brute-force case downgraded to "suspicious") and also zero hallucinations, while the
single agent produced two hallucinated citations and two unnecessary escalations. Seven cases per
configuration is too few to rank the multi-agent variants with confidence, so the final numbers
should come from the full 15-scenario run (`python scripts/run_evaluation.py`).

## 6. Testing

`backend/tests/` holds 12 automated tests (`pytest tests/ -v`):

- Every one of the 15 scenarios correlates exactly its expected evidence IDs.
- Context tools surface the benign authorisations (change ticket, travel notice, scanner allowlist).
- RAG retrieves the right ATT&CK techniques and CVEs; IOC reputations are correct.
- Citation verification, hybrid confidence, evidence quality and HITL policy behave as specified.
- End-to-end pipeline tests (no API key needed): a scripted stand-in for the LLM drives the real
  graph, tools, RAG, scoring, database and report code. They check that all five agents run, that the
  Critic's follow-up triggers a re-investigation round, that a fabricated citation is caught and forces
  human review, that all four configurations complete all 15 scenarios (60 cases) in the evaluation
  harness, and that a rate-limited case is retried and then recorded as failed without aborting the run.

## 7. Ethics and Safety

The system is read-only: tools only read local synthetic data and nothing can block users, change
systems or contain hosts. Recommended actions are advisory, and high-impact or uncertain cases need
analyst approval. No real credentials or personal data are processed. The dashboard shows each
agent's steps, tool calls and evidence so the reasoning can be audited.

## 8. Limitations and Future Work

- The benchmark is small (15 scenarios) and synthetic; larger public datasets would give stronger results.
- LLM output varies between runs and providers; repeated runs with averaged metrics would reduce noise.
- Free-tier rate limits make full benchmark runs slow (the harness retries and can pause between cases).
- The knowledge base is a curated subset of ATT&CK and CVE; it could be synced from the official feeds.
- Possible extensions: more agents (e.g. malware or email specialists), richer scenario sets, and
  integration with real SIEM exports in a separate, properly secured phase.

## 9. References

1. NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management*, 2025.
2. MITRE ATT&CK, https://attack.mitre.org/
3. Q. Wu et al., "AutoGen: Enabling Next-Gen LLM Applications via Multi-Agent Conversation," arXiv:2308.08155, 2023.
4. P. Lewis et al., "Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks," NeurIPS 2020.
5. LangGraph documentation, https://docs.langchain.com/oss/python/langgraph/overview
6. Ollama, https://ollama.com/
