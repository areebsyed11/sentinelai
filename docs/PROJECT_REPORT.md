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
| 5 | Critic Agent with evidence checks, gaps, benign explanations and follow-up | `critic_agent_node` first runs a deterministic citation check (every cited ID must have been returned by a tool), then an LLM review of gaps and benign hypotheses. It can request a targeted re-investigation (`reinvestigate_node`), bounded by `MAX_CRITIC_LOOPS`. A deterministic evidence gate (`gate_critic_adjustment` in `graph.py`) decides whether the Critic's verdict recommendation reaches the Orchestrator: escalations always pass, a downgrade to "suspicious" needs major evidence gaps or unsupported claims, and a "false positive" needs a retrieved authorization record (approved change, travel notice, scanner allowlist or allowlisted indicator). |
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
multi-agent without the Critic (ablation), and the full five-agent system with the Critic evidence
gate. Each one ran on all 15 labeled scenarios (60 cases in total, none failed) using Groq
`openai/gpt-oss-20b`. Groq's free daily token limit split the work across several runs. The first
three configurations come from run `BENCH-A5FADD05`. The gated full system comes from runs
`BENCH-076AB71B` (SCN-BF-01..03, SCN-SL-01) and `BENCH-3E2A3A8D` (the other 11 scenarios). The runs
were merged with `run_evaluation.py --combine`, which only reads stored results and never re-runs or
estimates a case. Full results, including every case, are in
[`EVALUATION_REPORT.md`](EVALUATION_REPORT.md).

| Metric | Single prompt | Single agent | Multi-agent, no Critic | Full system (gated) |
|---|---:|---:|---:|---:|
| Verdict accuracy | 60.0% | 73.3% | 93.3% | 86.7% |
| False-positive rate (benign) | 33.3% | 0.0% | 0.0% | 0.0% |
| Severity agreement (exact / ±1) | 66.7% / 93.3% | 73.3% / 100% | 86.7% / 100% | 73.3% / 100% |
| Evidence & report quality (0–100) | 15.0 | 95.2 | 97.3 | 97.9 |
| Avg investigation time | 2.25 s | 2.32 s | 39.38 s | 64.72 s |
| Hallucinated citations | 0 | 4 | 1 | 0 |
| Unnecessary escalations | 3 | 1 | 0 | 0 |

Grounding the agents in tool output is clearly what matters most. The single prompt flagged one of
the three benign traps as suspicious (33.3% false-positive rate), made three unnecessary escalations,
missed 38 expected indicators and scored 15 for evidence quality. Every tool-using design had zero
false positives and scored above 95 for evidence quality.

Splitting the work across specialised agents also helped. The multi-agent pipeline without the Critic
scored best, with 93.3% verdict accuracy, compared with 73.3% for the single agent, and it cut
hallucinated citations from 4 to 1.

### Critic ablation and evidence gate

The first full-system run (`BENCH-24615124`, report in
[`EVALUATION_REPORT_multi_agent_ungated.md`](EVALUATION_REPORT_multi_agent_ungated.md)) scored only
60.0% verdict accuracy. In that version the Critic's verdict recommendation always overrode the
Orchestrator, and the Critic kept downgrading verified incidents on benign hypotheses that no
retrieved record supported. All six errors were one-step downgrades. Four confirmed incidents
(SCN-BF-01, SCN-PH-03, SCN-SL-01, SCN-SL-03) were rated "suspicious", and two suspicious cases
(SCN-PH-02, SCN-SL-02) were rated "false positive". To fix this we added a deterministic evidence gate,
`gate_critic_adjustment`. A downgrade to "suspicious" now needs major evidence gaps or unsupported
claims, a "false positive" needs an authorization record, and escalations always pass. We then reran
the full system (`BENCH-076AB71B` and `BENCH-3E2A3A8D`, split by Groq's free daily token limit).

| Metric (full system) | Ungated (`BENCH-24615124`) | Gated (`BENCH-076AB71B` + `BENCH-3E2A3A8D`) |
|---|---:|---:|
| Verdict accuracy | 60.0% | 86.7% |
| False-positive rate (benign) | 0.0% | 0.0% |
| Severity agreement (exact / ±1) | 60.0% / 86.7% | 73.3% / 100% |
| Evidence & report quality (0–100) | 97.9 | 97.9 |
| Avg investigation time | 68.04 s | 64.72 s |
| Avg tool calls | 7.3 | 7.0 |
| Incorrect classifications | 6 | 2 |
| Hallucinated citations | 0 | 0 |
| Unnecessary escalations | 0 | 0 |

The gate ruled on a recommendation in every one of the 15 gated cases. It accepted 9: six escalations
to "confirmed incident" and three "false positive" verdicts on the benign scenarios, each backed by an
authorization record. It rejected 6 downgrades to "suspicious", because in each case the Critic had
verified the evidence and found no major gaps. The two remaining errors are SCN-SL-03 and SCN-PH-01.
Both are confirmed incidents, and both were rated "suspicious" with medium severity (high expected).
In both, the gate had already rejected the Critic's downgrade, so the Orchestrator lowered the verdict
on its own. Its summaries still described confirmed malicious activity.

With the gate, the full system is close to the no-Critic ablation (86.7% against 93.3%). It keeps the
best evidence quality (97.9) and is the only tool-using design with zero hallucinated citations and
zero unnecessary escalations. It still costs about 1.6× the time per case (64.7 s against 39.4 s).

**Caveats.** We designed the gate after inspecting the failures on this same 15-scenario benchmark, so
the gated result is not an independent test of it. A held-out scenario set is needed to confirm that
the gate generalises. Each configuration ran only once, with a 20B model, and the runs took place on
different days, so run-to-run variance cannot be ruled out. The difference between 86.7% and 93.3% is
a single case out of 15.

## 6. Testing

`backend/tests/` holds 14 automated tests (`pytest tests/ -v`):

- Every one of the 15 scenarios correlates exactly its expected evidence IDs.
- The Critic evidence gate accepts escalations, accepts a false positive only with an authorization record, rejects downgrades on verified evidence, and records its decision on the investigation.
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
