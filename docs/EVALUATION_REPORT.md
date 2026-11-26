# SentinelAI Comparative Evaluation Report — BENCH-4A40EB6D

- **Run name:** Phase 5 Comparative Benchmark (All 5 Categories + 3 Benign Traps)
- **Status:** `completed` (28/28 cases processed)
- **LLM:** `groq/openai/gpt-oss-120b`
- **Started:** 2026-11-22 20:16 UTC
- **Scenarios (7):** SCN-BF-01, SCN-SL-01, SCN-PH-01, SCN-PS-01, SCN-BN-01, SCN-BN-02, SCN-BN-03
- **Configurations:** Single-Prompt LLM (no tools, no RAG), Single Agent (tools + RAG), Multi-Agent without Critic (ablation), Full 5-Agent SentinelAI (with Critic)

> **Note:** this run covers 7 of the 15 labeled scenarios. Results on a subset have wide uncertainty; run the full benchmark (`python scripts/run_evaluation.py`) for the final numbers.

## 1. Headline Metrics

| Metric | Single-Prompt LLM (no tools, no RAG) | Single Agent (tools + RAG) | Multi-Agent without Critic (ablation) | Full 5-Agent SentinelAI (with Critic) |
|---|---:|---:|---:|---:|
| Cases evaluated | 7 | 7 | 7 | 7 |
| Verdict accuracy | 42.9% | 100.0% | 100.0% | 85.7% |
| False-positive rate (benign cases) | 100.0% | 0.0% | 0.0% | 0.0% |
| Severity agreement (exact) | 42.9% | 85.7% | 100.0% | 71.4% |
| Severity agreement (within ±1) | 57.1% | 100.0% | 100.0% | 100.0% |
| Evidence & report quality (0–100) | 15.0 | 94.4 | 98.0 | 98.0 |
| Avg confidence | 50.3% | 93.5% | 97.1% | 95.0% |
| Avg investigation time | 6.53 s | 20.93 s | 57.95 s | 85.91 s |
| Avg tool calls | 0.0 | 6.0 | 7.0 | 7.7 |

## 2. Error Analysis

| Error type | Single-Prompt LLM (no tools, no RAG) | Single Agent (tools + RAG) | Multi-Agent without Critic (ablation) | Full 5-Agent SentinelAI (with Critic) |
|---|---:|---:|---:|---:|
| Incorrect classifications | 4 | 0 | 0 | 1 |
| Hallucinated (unsupported) evidence citations | 0 | 2 | 0 | 0 |
| Missed expected indicators | 18 | 0 | 0 | 0 |
| Unnecessary escalations (benign → high/critical or HITL) | 3 | 2 | 0 | 0 |

## 3. Verdict Accuracy by Scenario Category

| Category | Single-Prompt LLM (no tools, no RAG) | Single Agent (tools + RAG) | Multi-Agent without Critic (ablation) | Full 5-Agent SentinelAI (with Critic) |
|---|---:|---:|---:|---:|
| Benign look-alike | 0.0% | 100.0% | 100.0% | 100.0% |
| Brute force | 100.0% | 100.0% | 100.0% | 0.0% |
| Phishing indicators | 100.0% | 100.0% | 100.0% | 100.0% |
| Suspicious login | 0.0% | 100.0% | 100.0% | 100.0% |
| Suspicious PowerShell | 100.0% | 100.0% | 100.0% | 100.0% |

## 4. Per-Case Results

| Scenario | Category | Configuration | Expected | Predicted | Severity (exp → pred) | Evidence quality | Errors |
|---|---|---|---|---|---|---:|---|
| SCN-BF-01 | Brute force | single_prompt | confirmed_incident | ✅ confirmed_incident | high → high | 15.0 | missed_indicators |
| SCN-BF-01 | Brute force | single_agent | confirmed_incident | ✅ confirmed_incident | high → high | 99.2 | — |
| SCN-BF-01 | Brute force | multi_agent_no_critic | confirmed_incident | ✅ confirmed_incident | high → high | 99.2 | — |
| SCN-BF-01 | Brute force | multi_agent | confirmed_incident | ❌ suspicious | high → medium | 99.2 | incorrect_classification |
| SCN-BN-01 | Benign look-alike | single_prompt | false_positive | ❌ suspicious | low → high | 15.0 | incorrect_classification, false_positive, missed_indicators, unnecessary_escalation |
| SCN-BN-01 | Benign look-alike | single_agent | false_positive | ✅ false_positive | low → low | 85.9 | hallucinated_evidence, unnecessary_escalation |
| SCN-BN-01 | Benign look-alike | multi_agent_no_critic | false_positive | ✅ false_positive | low → low | 98.5 | — |
| SCN-BN-01 | Benign look-alike | multi_agent | false_positive | ✅ false_positive | low → low | 98.5 | — |
| SCN-BN-02 | Benign look-alike | single_prompt | false_positive | ❌ suspicious | low → high | 15.0 | incorrect_classification, false_positive, missed_indicators, unnecessary_escalation |
| SCN-BN-02 | Benign look-alike | single_agent | false_positive | ✅ false_positive | low → low | 82.9 | hallucinated_evidence, unnecessary_escalation |
| SCN-BN-02 | Benign look-alike | multi_agent_no_critic | false_positive | ✅ false_positive | low → low | 95.5 | — |
| SCN-BN-02 | Benign look-alike | multi_agent | false_positive | ✅ false_positive | low → low | 95.5 | — |
| SCN-BN-03 | Benign look-alike | single_prompt | false_positive | ❌ suspicious | low → high | 15.0 | incorrect_classification, false_positive, missed_indicators, unnecessary_escalation |
| SCN-BN-03 | Benign look-alike | single_agent | false_positive | ✅ false_positive | low → low | 99.2 | — |
| SCN-BN-03 | Benign look-alike | multi_agent_no_critic | false_positive | ✅ false_positive | low → low | 99.2 | — |
| SCN-BN-03 | Benign look-alike | multi_agent | false_positive | ✅ false_positive | low → low | 99.2 | — |
| SCN-PH-01 | Phishing indicators | single_prompt | confirmed_incident | ✅ confirmed_incident | high → high | 15.0 | missed_indicators |
| SCN-PH-01 | Phishing indicators | single_agent | confirmed_incident | ✅ confirmed_incident | high → high | 98.5 | — |
| SCN-PH-01 | Phishing indicators | multi_agent_no_critic | confirmed_incident | ✅ confirmed_incident | high → high | 98.5 | — |
| SCN-PH-01 | Phishing indicators | multi_agent | confirmed_incident | ✅ confirmed_incident | high → high | 98.5 | — |
| SCN-PS-01 | Suspicious PowerShell | single_prompt | confirmed_incident | ✅ confirmed_incident | high → high | 15.0 | missed_indicators |
| SCN-PS-01 | Suspicious PowerShell | single_agent | confirmed_incident | ✅ confirmed_incident | high → high | 99.2 | — |
| SCN-PS-01 | Suspicious PowerShell | multi_agent_no_critic | confirmed_incident | ✅ confirmed_incident | high → high | 99.2 | — |
| SCN-PS-01 | Suspicious PowerShell | multi_agent | confirmed_incident | ✅ confirmed_incident | high → high | 99.2 | — |
| SCN-SL-01 | Suspicious login | single_prompt | confirmed_incident | ❌ suspicious | critical → high | 15.0 | incorrect_classification, missed_indicators |
| SCN-SL-01 | Suspicious login | single_agent | confirmed_incident | ✅ confirmed_incident | critical → high | 96.2 | — |
| SCN-SL-01 | Suspicious login | multi_agent_no_critic | confirmed_incident | ✅ confirmed_incident | critical → critical | 96.2 | — |
| SCN-SL-01 | Suspicious login | multi_agent | confirmed_incident | ✅ confirmed_incident | critical → high | 96.2 | — |

## 5. Observations (computed from the table above)

- **Highest verdict accuracy:** Single Agent (tools + RAG) (100.0), Multi-Agent without Critic (ablation) (100.0)
- **Lowest false-positive rate:** Single Agent (tools + RAG) (0.0), Multi-Agent without Critic (ablation) (0.0), Full 5-Agent SentinelAI (with Critic) (0.0)
- **Highest evidence quality:** Multi-Agent without Critic (ablation) (98.0), Full 5-Agent SentinelAI (with Critic) (98.0)
- **Fastest investigations:** Single-Prompt LLM (no tools, no RAG) (6.53)
- **Critic ablation:** with Critic 85.7% accuracy / 0 hallucinated citations vs. without Critic 100.0% / 0; time cost 85.91 s vs 57.95 s per case.
- **No-tools baseline:** the single prompt missed 18 expected indicators and had a 100.0% false-positive rate, showing what tool-grounded evidence adds.

## 6. Failed Cases

_None._

## 7. Method

Each labeled scenario's alert is investigated by every configuration with ground-truth labels stripped before any agent sees it. Verdict and severity are compared with the label; evidence quality blends citation validity, timeline coverage, evidence diversity, report completeness and recall of the scenario's expected evidence IDs. Hallucinated citations are evidence IDs cited by an agent that no tool ever returned. Unnecessary escalation counts benign scenarios rated high/critical or sent for human approval.

---
_Generated by SentinelAI's evaluation harness from stored results._