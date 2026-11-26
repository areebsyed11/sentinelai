import React, { useEffect, useState } from 'react'
import { BarChart3, CheckCircle2, Download, Loader2, Play, ShieldAlert, XCircle } from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api } from '../api/client'
import { ArchitectureBadge, CategoryBadge, SeverityBadge, VerdictBadge } from '../components/SeverityBadge'
import type { ArchitectureMode, EvaluationRun, EvaluationScenarioMeta } from '../types'

interface Props {
  onOpenInvestigation: (id: string) => void
}

const ALL_CONFIGS: { id: ArchitectureMode; label: string }[] = [
  { id: 'single_prompt', label: 'Single-Prompt LLM' },
  { id: 'single_agent', label: 'Single Agent (Tools+RAG)' },
  { id: 'multi_agent_no_critic', label: 'Multi-Agent (No Critic)' },
  { id: 'multi_agent', label: 'Full 5-Agent SentinelAI' },
]

export const EvaluationPage: React.FC<Props> = ({ onOpenInvestigation }) => {
  const [scenarios, setScenarios] = useState<EvaluationScenarioMeta[]>([])
  const [runs, setRuns] = useState<EvaluationRun[]>([])
  const [selectedRun, setSelectedRun] = useState<EvaluationRun | null>(null)

  const [runName, setRunName] = useState('SentinelAI Comparative Benchmark')
  const [selectedConfigs, setSelectedConfigs] = useState<ArchitectureMode[]>([
    'single_prompt',
    'single_agent',
    'multi_agent_no_critic',
    'multi_agent',
  ])
  const [selectedScenarios, setSelectedScenarios] = useState<string[]>([])
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const refreshRuns = async (pickId?: string) => {
    const list = await api.listEvaluationRuns()
    setRuns(list)
    const targetId = pickId || selectedRun?.id || list[0]?.id
    if (targetId) {
      const detail = await api.getEvaluationRun(targetId)
      setSelectedRun(detail)
    }
  }

  useEffect(() => {
    api.listEvalScenarios().then((sc) => {
      setScenarios(sc)
      setSelectedScenarios(sc.map((s) => s.scenario_id))
    })
    refreshRuns()
  }, [])

  // Poll live while selected evaluation run is in progress
  useEffect(() => {
    if (!selectedRun || selectedRun.status !== 'running') return
    const timer = setInterval(async () => {
      try {
        const updated = await api.getEvaluationRun(selectedRun.id)
        setSelectedRun(updated)
        setRuns((prev) => prev.map((r) => (r.id === updated.id ? updated : r)))
      } catch {
        // ignore transient poll errors
      }
    }, 2500)
    return () => clearInterval(timer)
  }, [selectedRun?.id, selectedRun?.status])

  const toggleConfig = (id: ArchitectureMode) => {
    setSelectedConfigs((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const toggleScenario = (sid: string) => {
    setSelectedScenarios((prev) => (prev.includes(sid) ? prev.filter((x) => x !== sid) : [...prev, sid]))
  }

  const selectBalancedQuickSet = () => {
    // Pick 1 from each of the 5 categories (5 scenarios = fast smoke benchmark!)
    const seen = new Set<string>()
    const picks: string[] = []
    for (const sc of scenarios) {
      if (!seen.has(sc.category)) {
        seen.add(sc.category)
        picks.push(sc.scenario_id)
      }
    }
    setSelectedScenarios(picks)
  }

  const handleStart = async () => {
    setError(null)
    if (selectedConfigs.length === 0 || selectedScenarios.length === 0) {
      setError('Select at least one architecture configuration and one labeled scenario.')
      return
    }
    setStarting(true)
    try {
      const created = await api.startEvaluationRun({
        name: runName || 'Comparative Benchmark',
        configurations: selectedConfigs,
        scenario_ids: selectedScenarios,
      })
      setSelectedRun(created)
      await refreshRuns(created.id)
    } catch (e: any) {
      setError(e.message)
    } finally {
      setStarting(false)
    }
  }

  const byCfg = selectedRun?.summary_metrics?.by_configuration || {}
  const chartData = Object.entries(byCfg).map(([cfg, m]: [string, any]) => ({
    name:
      cfg === 'single_prompt'
        ? 'Single Prompt'
        : cfg === 'single_agent'
          ? 'Single Agent'
          : cfg === 'multi_agent_no_critic'
            ? 'Multi (No Critic)'
            : '5-Agent SentinelAI',
    verdictAccuracy: m.verdict_accuracy_pct ?? 0,
    severityExact: m.severity_exact_agreement_pct ?? 0,
    evidenceQuality: m.avg_evidence_quality ?? 0,
    fpr: m.false_positive_rate_pct ?? 0,
    avgLatency: m.avg_investigation_time_sec ?? 0,
    avgTools: m.avg_tool_calls ?? 0,
  }))

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Comparative Evaluation Lab</h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Empirical comparison of Single-Prompt LLM, Single-Agent (Tools + RAG), Multi-Agent (No Critic), and Full
          5-Agent SentinelAI on labeled scenarios — zero fabricated results.
        </p>
      </div>

      {error && (
        <div className="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/40 text-xs text-rose-200 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Benchmark Launcher */}
      <div className="bg-soc-card border border-soc-border rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="text-sm font-semibold text-slate-100">Launch Real Comparative Benchmark</div>
          <div className="flex items-center gap-2 text-xs">
            <button
              onClick={selectBalancedQuickSet}
              className="px-2.5 py-1 rounded bg-soc-surface border border-soc-border hover:border-cyan-500/40 text-cyan-300"
            >
              Quick 5-Scenario Set (1 per category)
            </button>
            <button
              onClick={() => setSelectedScenarios(scenarios.map((s) => s.scenario_id))}
              className="px-2.5 py-1 rounded bg-soc-surface border border-soc-border hover:border-cyan-500/40 text-slate-200"
            >
              All 15 Scenarios
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-2">
            <label className="text-xs text-slate-400">Benchmark Name</label>
            <input
              value={runName}
              onChange={(e) => setRunName(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-soc-surface border border-soc-border text-sm text-slate-100"
            />
          </div>
          <div className="space-y-2">
            <label className="text-xs text-slate-400">Configurations to Compare</label>
            <div className="flex flex-wrap gap-2">
              {ALL_CONFIGS.map((cfg) => {
                const active = selectedConfigs.includes(cfg.id)
                return (
                  <button
                    key={cfg.id}
                    type="button"
                    onClick={() => toggleConfig(cfg.id)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                      active
                        ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
                        : 'bg-soc-surface text-slate-400 border-soc-border'
                    }`}
                  >
                    {cfg.label}
                  </button>
                )
              })}
            </div>
          </div>
        </div>

        {/* Scenario selector chips */}
        <div>
          <div className="text-xs text-slate-400 mb-2">
            Selected Labeled Scenarios ({selectedScenarios.length} / {scenarios.length}) — Total real LLM runs:{' '}
            <span className="text-cyan-300 font-mono">{selectedScenarios.length * selectedConfigs.length}</span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {scenarios.map((sc) => {
              const on = selectedScenarios.includes(sc.scenario_id)
              return (
                <button
                  key={sc.scenario_id}
                  type="button"
                  onClick={() => toggleScenario(sc.scenario_id)}
                  title={`${sc.title} (Expected: ${sc.expected_verdict} / ${sc.expected_severity})`}
                  className={`px-2 py-1 rounded text-[11px] font-mono border ${
                    on
                      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                      : 'bg-soc-surface text-slate-500 border-soc-border'
                  }`}
                >
                  {sc.scenario_id}
                </button>
              )
            })}
          </div>
        </div>

        <div className="flex items-center justify-between pt-1">
          <div className="text-xs text-slate-400">
            Executes genuine backend investigations against your configured LLM and saves all results to SQLite.
          </div>
          <button
            onClick={handleStart}
            disabled={starting}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 disabled:opacity-50"
          >
            {starting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
            Run Evaluation Benchmark
          </button>
        </div>
      </div>

      {/* Past Evaluation Runs Switcher */}
      {runs.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-slate-400">Saved Runs:</span>
          {runs.map((r) => (
            <button
              key={r.id}
              onClick={async () => setSelectedRun(await api.getEvaluationRun(r.id))}
              className={`px-3 py-1.5 rounded-lg text-xs font-mono border ${
                selectedRun?.id === r.id
                  ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
                  : 'bg-soc-card text-slate-400 border-soc-border hover:text-slate-200'
              }`}
            >
              {r.id} ({r.completed_cases}/{r.total_cases} • {r.status})
            </button>
          ))}
        </div>
      )}

      {/* Selected Run Results */}
      {selectedRun ? (
        <div className="space-y-5">
          {/* Progress banner if running */}
          {selectedRun.status === 'running' && (
            <div className="bg-cyan-500/10 border border-cyan-500/35 rounded-xl p-4 space-y-2">
              <div className="flex items-center justify-between text-xs text-cyan-200">
                <span className="inline-flex items-center gap-2 font-semibold">
                  <Loader2 className="w-4 h-4 animate-spin" /> Running Live Evaluation: {selectedRun.name}
                </span>
                <span className="font-mono">
                  {selectedRun.completed_cases} / {selectedRun.total_cases} cases completed
                </span>
              </div>
              <div className="w-full h-2 bg-slate-900 rounded-full overflow-hidden">
                <div
                  className="h-full bg-cyan-400 transition-all"
                  style={{
                    width: `${selectedRun.total_cases ? (selectedRun.completed_cases / selectedRun.total_cases) * 100 : 0}%`,
                  }}
                />
              </div>
            </div>
          )}

          {selectedRun.status !== 'running' && (
            <div className="flex justify-end">
              <a
                href={api.evaluationReportUrl(selectedRun.id)}
                className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/15 text-cyan-300 border border-cyan-500/40 hover:bg-cyan-500/25"
              >
                <Download className="w-3.5 h-3.5" /> Download Evaluation Report (.md)
              </a>
            </div>
          )}

          {(selectedRun.summary_metrics.failed_cases?.length ?? 0) > 0 && (
            <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/40 text-xs text-amber-200 space-y-1">
              <div className="font-semibold">
                {selectedRun.summary_metrics.failed_cases!.length} case(s) failed after retries and are excluded from the metrics:
              </div>
              {selectedRun.summary_metrics.failed_cases!.map((f, i) => (
                <div key={i} className="font-mono text-[11px] text-amber-300/90 truncate">
                  {f.configuration} / {f.scenario_id}: {f.error}
                </div>
              ))}
            </div>
          )}

          {selectedRun.error_message && (
            <div className="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/40 text-xs text-rose-200">
              Evaluation Run Error: {selectedRun.error_message}
            </div>
          )}

          {/* Side-by-Side Comparison Metrics Table */}
          {Object.keys(byCfg).length > 0 && (
            <>
              <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden">
                <div className="p-4 border-b border-soc-border flex items-center justify-between">
                  <div className="text-sm font-semibold text-slate-100">
                    Comparative Architecture Metrics ({selectedRun.llm_provider}/{selectedRun.llm_model})
                  </div>
                  <span className="text-xs font-mono text-slate-400">{selectedRun.id}</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-soc-border bg-soc-surface/70 text-slate-400 uppercase">
                        <th className="py-3 px-4">Configuration</th>
                        <th className="py-3 px-3">Verdict Acc</th>
                        <th className="py-3 px-3">False-Positive Rate</th>
                        <th className="py-3 px-3">Severity Exact / ±1</th>
                        <th className="py-3 px-3">Evidence Quality</th>
                        <th className="py-3 px-3">Avg Time / Tools</th>
                        <th className="py-3 px-3">Errors (Halluc / Missed / Over-Esc)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-soc-border font-mono">
                      {Object.entries(byCfg).map(([cfg, m]: [string, any]) => (
                        <tr key={cfg} className="hover:bg-slate-800/25">
                          <td className="py-3 px-4 font-sans">
                            <ArchitectureBadge mode={cfg} />
                          </td>
                          <td className="py-3 px-3 text-emerald-300 font-bold">{m.verdict_accuracy_pct}%</td>
                          <td className="py-3 px-3 text-amber-300">{m.false_positive_rate_pct}%</td>
                          <td className="py-3 px-3 text-slate-200">
                            {m.severity_exact_agreement_pct}% / {m.severity_within_one_pct}%
                          </td>
                          <td className="py-3 px-3 text-cyan-300 font-semibold">{m.avg_evidence_quality}/100</td>
                          <td className="py-3 px-3 text-slate-300">
                            {m.avg_investigation_time_sec}s • {m.avg_tool_calls} tools
                          </td>
                          <td className="py-3 px-3 text-rose-300">
                            {m.errors?.hallucinated_citations ?? 0} / {m.errors?.missed_indicators ?? 0} /{' '}
                            {m.errors?.unnecessary_escalations ?? 0}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Charts */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                <div className="bg-soc-card border border-soc-border rounded-xl p-5">
                  <h3 className="text-sm font-semibold text-slate-100 mb-3">
                    Accuracy, Severity Agreement &amp; Evidence Quality (%)
                  </h3>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={chartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e2c45" />
                        <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                        <YAxis stroke="#94a3b8" fontSize={11} domain={[0, 100]} />
                        <Tooltip contentStyle={{ backgroundColor: '#0f172a', border: '1px solid #1e2c45' }} />
                        <Legend />
                        <Bar dataKey="verdictAccuracy" name="Verdict Acc %" fill="#10b981" radius={[4, 4, 0, 0]} />
                        <Bar dataKey="severityExact" name="Severity Exact %" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                        <Bar dataKey="evidenceQuality" name="Evidence Quality" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="bg-soc-card border border-soc-border rounded-xl p-5">
                  <h3 className="text-sm font-semibold text-slate-100 mb-3">
                    False-Positive Rate (%) vs Investigation Latency (s)
                  </h3>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={chartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e2c45" />
                        <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                        <YAxis stroke="#94a3b8" fontSize={11} />
                        <Tooltip contentStyle={{ backgroundColor: '#0f172a', border: '1px solid #1e2c45' }} />
                        <Legend />
                        <Bar dataKey="fpr" name="False-Positive Rate %" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                        <Bar dataKey="avgLatency" name="Avg Time (sec)" fill="#818cf8" radius={[4, 4, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>
            </>
          )}

          {/* Per-Scenario Case Results Drilldown */}
          {selectedRun.case_results?.length > 0 && (
            <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden">
              <div className="p-4 border-b border-soc-border text-sm font-semibold text-slate-100">
                Per-Case Evaluation Log ({selectedRun.case_results.length} cases)
              </div>
              <div className="overflow-x-auto max-h-96">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 bg-soc-surface">
                    <tr className="border-b border-soc-border text-slate-400 uppercase">
                      <th className="py-2.5 px-3">Scenario</th>
                      <th className="py-2.5 px-3">Config</th>
                      <th className="py-2.5 px-3">Expected vs Predicted</th>
                      <th className="py-2.5 px-3">Sev</th>
                      <th className="py-2.5 px-3">Quality</th>
                      <th className="py-2.5 px-3">Errors</th>
                      <th className="py-2.5 px-3 text-right">Trace</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-soc-border">
                    {selectedRun.case_results.map((c) => (
                      <tr key={c.id} className="hover:bg-slate-800/25">
                        <td className="py-2.5 px-3">
                          <div className="font-mono text-cyan-300">{c.scenario_id}</div>
                          <CategoryBadge category={c.category} />
                        </td>
                        <td className="py-2.5 px-3">
                          <ArchitectureBadge mode={c.configuration} />
                        </td>
                        <td className="py-2.5 px-3">
                          <div className="flex items-center gap-1.5">
                            {c.verdict_correct ? (
                              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                            ) : (
                              <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                            )}
                            <VerdictBadge verdict={c.expected_verdict} />
                            <span className="text-slate-500">→</span>
                            <VerdictBadge verdict={c.predicted_verdict} />
                          </div>
                        </td>
                        <td className="py-2.5 px-3">
                          <span className="font-mono text-slate-400">{c.expected_severity}</span> →{' '}
                          <SeverityBadge severity={c.predicted_severity} />
                        </td>
                        <td className="py-2.5 px-3 font-mono text-cyan-300">{c.evidence_quality_score}</td>
                        <td className="py-2.5 px-3">
                          {c.error_tags.length ? (
                            <div className="flex flex-wrap gap-1">
                              {c.error_tags.map((tag) => (
                                <span
                                  key={tag}
                                  className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 text-[10px]"
                                >
                                  {tag}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <span className="text-emerald-400">Clean</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 text-right">
                          {c.investigation_id && (
                            <button
                              onClick={() => onOpenInvestigation(c.investigation_id!)}
                              className="text-cyan-400 hover:text-cyan-300 font-mono"
                            >
                              {c.investigation_id}
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="bg-soc-card border border-soc-border rounded-xl p-10 text-center text-slate-400 text-sm">
          <BarChart3 className="w-8 h-8 text-cyan-400 mx-auto mb-2" />
          No benchmark runs yet. Configure your LLM API key and launch a comparative benchmark above!
        </div>
      )}
    </div>
  )
}
