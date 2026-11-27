# SentinelAI Comparative Evaluation Report — COMBINED

- **Run name:** Combined benchmark from runs: BENCH-A5FADD05 (single_prompt, single_agent, multi_agent_no_critic); BENCH-24615124 (multi_agent)
- **Status:** `completed` (60/60 cases processed)
- **LLM:** `groq/openai/gpt-oss-20b`
- **Started:** n/a
- **Scenarios (15):** SCN-BF-01, SCN-BF-02, SCN-BF-03, SCN-SL-01, SCN-SL-02, SCN-SL-03, SCN-PH-01, SCN-PH-02, SCN-PH-03, SCN-PS-01, SCN-PS-02, SCN-PS-03, SCN-BN-01, SCN-BN-02, SCN-BN-03
- **Configurations:** Single-Prompt LLM (no tools, no RAG), Single Agent (tools + RAG), Multi-Agent without Critic (ablation), Full 5-Agent SentinelAI (with Critic)

## 1. Headline Metrics

| Metric | Single-Prompt LLM (no tools, no RAG) | Single Agent (tools + RAG) | Multi-Agent without Critic (ablation) | Full 5-Agent SentinelAI (with Critic) |
|---|---:|---:|---:|---:|
| Cases evaluated | 15 | 15 | 15 | 15 |
| Verdict accuracy | 60.0% | 73.3% | 93.3% | 60.0% |
| False-positive rate (benign cases) | 33.3% | 0.0% | 0.0% | 0.0% |
| Severity agreement (exact) | 66.7% | 73.3% | 86.7% | 60.0% |
| Severity agreement (within ±1) | 93.3% | 100.0% | 100.0% | 86.7% |
| Evidence & report quality (0–100) | 15.0 | 95.2 | 97.3 | 97.9 |
| Avg confidence | 44.8% | 89.6% | 95.6% | 94.8% |
| Avg investigation time | 2.25 s | 2.32 s | 39.38 s | 68.04 s |
| Avg tool calls | 0.0 | 6.0 | 7.0 | 7.3 |

## 2. Error Analysis

| Error type | Single-Prompt LLM (no tools, no RAG) | Single Agent (tools + RAG) | Multi-Agent without Critic (ablation) | Full 5-Agent SentinelAI (with Critic) |
|---|---:|---:|---:|---:|
| Incorrect classifications | 6 | 4 | 1 | 6 |
| Hallucinated (unsupported) evidence citations | 0 | 4 | 1 | 0 |
| Missed expected indicators | 38 | 0 | 0 | 0 |
| Unnecessary escalations (benign → high/critical or HITL) | 3 | 1 | 0 | 0 |

## 3. Verdict Accuracy by Scenario Category

| Category | Single-Prompt LLM (no tools, no RAG) | Single Agent (tools + RAG) | Multi-Agent without Critic (ablation) | Full 5-Agent SentinelAI (with Critic) |
|---|---:|---:|---:|---:|
| Benign look-alike | 66.7% | 100.0% | 100.0% | 100.0% |
| Brute force | 33.3% | 100.0% | 100.0% | 66.7% |
| Phishing indicators | 100.0% | 66.7% | 66.7% | 33.3% |
| Suspicious login | 33.3% | 33.3% | 100.0% | 0.0% |
| Suspicious PowerShell | 66.7% | 66.7% | 100.0% | 100.0% |

## 4. Per-Case Results

| Scenario | Category | Configuration | Expected | Predicted | Severity (exp → pred) | Evidence quality | Errors |
|---|---|---|---|---|---|---:|---|
| SCN-BF-01 | Brute force | single_prompt | confirmed_incident | ❌ suspicious | high → high | 15.0 | incorrect_classification, missed_indicators |
| SCN-BF-01 | Brute force | single_agent | confirmed_incident | ✅ confirmed_incident | high → critical | 99.2 | — |
| SCN-BF-01 | Brute force | multi_agent_no_critic | confirmed_incident | ✅ confirmed_incident | high → high | 99.2 | — |
| SCN-BF-01 | Brute force | multi_agent | confirmed_incident | ❌ suspicious | high → medium | 99.2 | incorrect_classification |
| SCN-BF-02 | Brute force | single_prompt | suspicious | ✅ suspicious | medium → high | 15.0 | missed_indicators |
| SCN-BF-02 | Brute force | single_agent | suspicious | ✅ suspicious | medium → medium | 95.5 | — |
| SCN-BF-02 | Brute force | multi_agent_no_critic | suspicious | ✅ suspicious | medium → medium | 95.5 | — |
| SCN-BF-02 | Brute force | multi_agent | suspicious | ✅ suspicious | medium → medium | 95.5 | — |
| SCN-BF-03 | Brute force | single_prompt | confirmed_incident | ❌ suspicious | critical → high | 15.0 | incorrect_classification, missed_indicators |
| SCN-BF-03 | Brute force | single_agent | confirmed_incident | ✅ confirmed_incident | critical → high | 100.0 | — |
| SCN-BF-03 | Brute force | multi_agent_no_critic | confirmed_incident | ✅ confirmed_incident | critical → high | 100.0 | — |
| SCN-BF-03 | Brute force | multi_agent | confirmed_incident | ✅ confirmed_incident | critical → high | 100.0 | — |
| SCN-BN-01 | Benign look-alike | single_prompt | false_positive | ✅ false_positive | low → low | 15.0 | missed_indicators, unnecessary_escalation |
| SCN-BN-01 | Benign look-alike | single_agent | false_positive | ✅ false_positive | low → low | 98.5 | — |
| SCN-BN-01 | Benign look-alike | multi_agent_no_critic | false_positive | ✅ false_positive | low → low | 98.5 | — |
| SCN-BN-01 | Benign look-alike | multi_agent | false_positive | ✅ false_positive | low → low | 98.5 | — |
| SCN-BN-02 | Benign look-alike | single_prompt | false_positive | ✅ false_positive | low → low | 15.0 | missed_indicators, unnecessary_escalation |
| SCN-BN-02 | Benign look-alike | single_agent | false_positive | ✅ false_positive | low → low | 82.9 | hallucinated_evidence, unnecessary_escalation |
| SCN-BN-02 | Benign look-alike | multi_agent_no_critic | false_positive | ✅ false_positive | low → low | 95.5 | — |
| SCN-BN-02 | Benign look-alike | multi_agent | false_positive | ✅ false_positive | low → low | 95.5 | — |
| SCN-BN-03 | Benign look-alike | single_prompt | false_positive | ❌ suspicious | low → high | 15.0 | incorrect_classification, false_positive, missed_indicators, unnecessary_escalation |
| SCN-BN-03 | Benign look-alike | single_agent | false_positive | ✅ false_positive | low → low | 99.2 | — |
| SCN-BN-03 | Benign look-alike | multi_agent_no_critic | false_positive | ✅ false_positive | low → low | 99.2 | — |
| SCN-BN-03 | Benign look-alike | multi_agent | false_positive | ✅ false_positive | low → low | 99.2 | — |
| SCN-PH-01 | Phishing indicators | single_prompt | confirmed_incident | ✅ confirmed_incident | high → high | 15.0 | missed_indicators |
| SCN-PH-01 | Phishing indicators | single_agent | confirmed_incident | ❌ suspicious | high → high | 98.5 | incorrect_classification |
| SCN-PH-01 | Phishing indicators | multi_agent_no_critic | confirmed_incident | ❌ suspicious | high → high | 98.5 | incorrect_classification |
| SCN-PH-01 | Phishing indicators | multi_agent | confirmed_incident | ✅ confirmed_incident | high → high | 98.5 | — |
| SCN-PH-02 | Phishing indicators | single_prompt | suspicious | ✅ suspicious | medium → medium | 15.0 | missed_indicators |
| SCN-PH-02 | Phishing indicators | single_agent | suspicious | ✅ suspicious | medium → medium | 94.8 | — |
| SCN-PH-02 | Phishing indicators | multi_agent_no_critic | suspicious | ✅ suspicious | medium → medium | 94.8 | — |
| SCN-PH-02 | Phishing indicators | multi_agent | suspicious | ❌ false_positive | medium → low | 94.8 | incorrect_classification |
| SCN-PH-03 | Phishing indicators | single_prompt | confirmed_incident | ✅ confirmed_incident | critical → critical | 15.0 | missed_indicators |
| SCN-PH-03 | Phishing indicators | single_agent | confirmed_incident | ✅ confirmed_incident | critical → critical | 99.2 | — |
| SCN-PH-03 | Phishing indicators | multi_agent_no_critic | confirmed_incident | ✅ confirmed_incident | critical → critical | 99.2 | — |
| SCN-PH-03 | Phishing indicators | multi_agent | confirmed_incident | ❌ suspicious | critical → medium | 99.2 | incorrect_classification |
| SCN-PS-01 | Suspicious PowerShell | single_prompt | confirmed_incident | ❌ suspicious | high → high | 15.0 | incorrect_classification, missed_indicators |
| SCN-PS-01 | Suspicious PowerShell | single_agent | confirmed_incident | ❌ suspicious | high → high | 89.9 | incorrect_classification, hallucinated_evidence |
| SCN-PS-01 | Suspicious PowerShell | multi_agent_no_critic | confirmed_incident | ✅ confirmed_incident | high → high | 90.3 | hallucinated_evidence |
| SCN-PS-01 | Suspicious PowerShell | multi_agent | confirmed_incident | ✅ confirmed_incident | high → high | 99.2 | — |
| SCN-PS-02 | Suspicious PowerShell | single_prompt | suspicious | ✅ suspicious | medium → medium | 15.0 | missed_indicators |
| SCN-PS-02 | Suspicious PowerShell | single_agent | suspicious | ✅ suspicious | medium → high | 84.2 | hallucinated_evidence |
| SCN-PS-02 | Suspicious PowerShell | multi_agent_no_critic | suspicious | ✅ suspicious | medium → medium | 95.5 | — |
| SCN-PS-02 | Suspicious PowerShell | multi_agent | suspicious | ✅ suspicious | medium → medium | 95.5 | — |
| SCN-PS-03 | Suspicious PowerShell | single_prompt | confirmed_incident | ✅ confirmed_incident | critical → critical | 15.0 | missed_indicators |
| SCN-PS-03 | Suspicious PowerShell | single_agent | confirmed_incident | ✅ confirmed_incident | critical → critical | 90.8 | hallucinated_evidence |
| SCN-PS-03 | Suspicious PowerShell | multi_agent_no_critic | confirmed_incident | ✅ confirmed_incident | critical → critical | 99.2 | — |
| SCN-PS-03 | Suspicious PowerShell | multi_agent | confirmed_incident | ✅ confirmed_incident | critical → critical | 99.2 | — |
| SCN-SL-01 | Suspicious login | single_prompt | confirmed_incident | ❌ suspicious | critical → high | 15.0 | incorrect_classification, missed_indicators |
| SCN-SL-01 | Suspicious login | single_agent | confirmed_incident | ❌ suspicious | critical → high | 96.2 | incorrect_classification |
| SCN-SL-01 | Suspicious login | multi_agent_no_critic | confirmed_incident | ✅ confirmed_incident | critical → high | 96.2 | — |
| SCN-SL-01 | Suspicious login | multi_agent | confirmed_incident | ❌ suspicious | critical → medium | 96.2 | incorrect_classification |
| SCN-SL-02 | Suspicious login | single_prompt | suspicious | ✅ suspicious | low → medium | 15.0 | missed_indicators |
| SCN-SL-02 | Suspicious login | single_agent | suspicious | ✅ suspicious | low → low | 98.5 | — |
| SCN-SL-02 | Suspicious login | multi_agent_no_critic | suspicious | ✅ suspicious | low → low | 98.5 | — |
| SCN-SL-02 | Suspicious login | multi_agent | suspicious | ❌ false_positive | low → low | 98.5 | incorrect_classification |
| SCN-SL-03 | Suspicious login | single_prompt | confirmed_incident | ❌ suspicious | high → high | 15.0 | incorrect_classification, missed_indicators |
| SCN-SL-03 | Suspicious login | single_agent | confirmed_incident | ❌ suspicious | high → high | 100.0 | incorrect_classification |
| SCN-SL-03 | Suspicious login | multi_agent_no_critic | confirmed_incident | ✅ confirmed_incident | high → high | 100.0 | — |
| SCN-SL-03 | Suspicious login | multi_agent | confirmed_incident | ❌ suspicious | high → medium | 100.0 | incorrect_classification |

## 5. Observations (computed from the table above)

- **Highest verdict accuracy:** Multi-Agent without Critic (ablation) (93.3)
- **Lowest false-positive rate:** Single Agent (tools + RAG) (0.0), Multi-Agent without Critic (ablation) (0.0), Full 5-Agent SentinelAI (with Critic) (0.0)
- **Highest evidence quality:** Full 5-Agent SentinelAI (with Critic) (97.9)
- **Fastest investigations:** Single-Prompt LLM (no tools, no RAG) (2.25)
- **Critic ablation:** with Critic 60.0% accuracy / 0 hallucinated citations vs. without Critic 93.3% / 1; time cost 68.04 s vs 39.38 s per case.
- **No-tools baseline:** the single prompt missed 38 expected indicators and had a 33.3% false-positive rate, showing what tool-grounded evidence adds.

## 6. Failed Cases

_None._

## 7. Method

Each labeled scenario's alert is investigated by every configuration with ground-truth labels stripped before any agent sees it. Verdict and severity are compared with the label; evidence quality blends citation validity, timeline coverage, evidence diversity, report completeness and recall of the scenario's expected evidence IDs. Hallucinated citations are evidence IDs cited by an agent that no tool ever returned. Unnecessary escalation counts benign scenarios rated high/critical or sent for human approval.

---
_Generated by SentinelAI's evaluation harness from stored results._