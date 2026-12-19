import clsx from 'clsx'
import { Check, Download, Gavel, Play, RotateCcw, Square, Trash2, X } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { StatusBadge, VerdictBadge } from '../components/badges'
import { Confusion, IntervalChart, Reliability, Scatter } from '../components/charts'
import { Button, Empty, ErrorNote, Loading, Meter, Panel, Segmented, Select, Stat, Tabs } from '../components/ui'
import { api } from '../lib/api'
import { CATEGORY_LABEL, PIPELINE_LABEL, SERIES, VERDICT_LABEL, compact, label, pct, shortModel } from '../lib/format'

const VERDICTS = ['confirmed_incident', 'suspicious', 'false_positive']
const SHORT_VERDICT: Record<string, string> = { confirmed_incident: 'Incident', suspicious: 'Suspicious', false_positive: 'False pos.' }

export function ExperimentPage() {
  const { id } = useParams()
  const nav = useNavigate()
  const qc = useQueryClient()
  const exp = useQuery({
    queryKey: ['experiment', id],
    queryFn: () => api.get(`/api/evaluation/experiments/${id}`),
    refetchInterval: (q) => ((q.state.data as any)?.running ? 5000 : false),
  })
  const cases = useQuery({
    queryKey: ['experiment-cases', id],
    queryFn: () => api.get<any[]>(`/api/evaluation/experiments/${id}/cases`),
    refetchInterval: () => (exp.data?.running ? 5000 : false),
  })
  const judgements = useQuery({ queryKey: ['judgements', id], queryFn: () => api.get(`/api/evaluation/experiments/${id}/judgements`), refetchInterval: 15000 })
  const action = useMutation({
    mutationFn: ({ path, method = 'post', body }: { path: string; method?: 'post' | 'del'; body?: any }) =>
      method === 'del' ? api.del(`/api/evaluation/experiments/${id}${path}`) : api.post(`/api/evaluation/experiments/${id}${path}`, body ?? {}),
    onSuccess: (_d, v) => {
      if (v.method === 'del') nav('/evaluation')
      qc.invalidateQueries({ queryKey: ['experiment', id] })
      qc.invalidateQueries({ queryKey: ['experiment-cases', id] })
      qc.invalidateQueries({ queryKey: ['judgements', id] })
    },
  })
  const [tab, setTab] = useState<'results' | 'quality' | 'cases'>('results')
  if (exp.isError) return <ErrorNote error={exp.error} />
  if (!exp.data) return <Loading />
  const e = exp.data
  const s = e.summary ?? { arms: [], paired_tests: [] }
  const arms: any[] = s.arms ?? []
  const colorOf = (aid: string) => SERIES[Math.max(0, arms.findIndex((a) => a.id === aid)) % SERIES.length]

  return (
    <div>
      <div className="mb-1 text-xs text-ink-3">
        <Link to="/evaluation" className="hover:text-ink">
          Evaluation
        </Link>{' '}
        / <span className="font-mono">{e.id}</span>
      </div>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-[-0.015em] text-ink">{e.name}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-3 text-sm">
            <StatusBadge status={e.running ? 'running' : e.status} />
            <span className="num font-mono text-xs text-ink-2">
              {e.done_cases}/{e.total_cases} scored{e.failed_cases ? ` · ${e.failed_cases} failed` : ''}
            </span>
            <div className="w-40">
              <Meter value={e.total_cases ? e.done_cases / e.total_cases : 0} />
            </div>
            <span className="text-xs text-ink-3">
              {e.spec.scenarios.length} scenarios ({e.spec.split}) · {e.spec.models.map(shortModel).join(', ')} · {e.spec.pipelines.map((p: string) => label(PIPELINE_LABEL, p)).join(', ')}
              {e.spec.repeats > 1 ? ` · ${e.spec.repeats} repeats` : ''}
            </span>
          </div>
          {e.notes && <p className="mt-2 max-w-[90ch] text-sm text-ink-2">{e.notes}</p>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {e.running ? (
            <Button size="sm" variant="danger" icon={<Square size={12} />} onClick={() => action.mutate({ path: '/cancel' })}>
              Stop
            </Button>
          ) : e.status !== 'completed' ? (
            <Button size="sm" variant="primary" icon={<Play size={12} />} onClick={() => action.mutate({ path: '/start' })}>
              {e.status === 'queued' ? 'Start' : 'Resume'}
            </Button>
          ) : null}
          {e.failed_cases > 0 && !e.running && (
            <Button size="sm" icon={<RotateCcw size={12} />} onClick={() => action.mutate({ path: '/retry-failed' })}>
              Retry failed
            </Button>
          )}
          <Button size="sm" icon={<Gavel size={12} />} onClick={() => action.mutate({ path: '/judge', body: {} })} disabled={!e.done_cases}>
            Run LLM judge
          </Button>
          <a href={`/api/evaluation/experiments/${e.id}/report.md`} target="_blank" rel="noreferrer">
            <Button size="sm" icon={<Download size={12} />}>
              Report.md
            </Button>
          </a>
          {!e.running && (
            <Button
              size="sm"
              variant="ghost"
              icon={<Trash2 size={12} />}
              onClick={() => window.confirm('Delete this experiment and its investigations?') && action.mutate({ path: '', method: 'del' })}
            />
          )}
        </div>
      </div>
      {action.isError && (
        <div className="mb-3">
          <ErrorNote error={action.error} />
        </div>
      )}

      <Tabs
        className="mb-4"
        value={tab}
        onChange={setTab}
        items={[
          { id: 'results', label: 'Results' },
          { id: 'quality', label: 'Report quality', count: judgements.data?.scores?.length || undefined },
          { id: 'cases', label: 'Cases', count: cases.data?.length },
        ]}
      />
      {tab === 'results' && (arms.length ? <Results s={s} arms={arms} colorOf={colorOf} /> : <div className="panel"><Empty title="No scored cases yet">Results appear as soon as the first case finishes; the page refreshes while the experiment runs.</Empty></div>)}
      {tab === 'quality' && <Quality data={judgements.data} cases={cases.data ?? []} arms={arms} />}
      {tab === 'cases' && <Cases rows={cases.data ?? []} />}
    </div>
  )
}

function Results({ s, arms, colorOf }: { s: any; arms: any[]; colorOf: (id: string) => string }) {
  const [armSel, setArmSel] = useState(arms[arms.length - 1]?.id)
  const arm = arms.find((a) => a.id === armSel) ?? arms[0]
  const cats = useMemo(() => Array.from(new Set(arms.flatMap((a) => Object.keys(a.accuracy_by_category)))).sort(), [arms])
  const best = arms.reduce((b, a) => ((a.verdict_accuracy.mean ?? 0) > (b.verdict_accuracy.mean ?? 0) ? a : b), arms[0])
  return (
    <div className="space-y-4">
      <div className="grid gap-4 lg:grid-cols-[3fr_2fr]">
        <Panel title="Verdict accuracy" eyebrow="Point estimate with 95% bootstrap interval">
          <IntervalChart rows={arms.map((a) => ({ label: a.label, mean: a.verdict_accuracy.mean, lo: a.verdict_accuracy.lo, hi: a.verdict_accuracy.hi, color: colorOf(a.id), n: a.n }))} />
        </Panel>
        <Panel title="Accuracy against cost" eyebrow="Mean tokens per alert · each point is one arm">
          <Scatter
            points={arms.map((a) => ({ label: a.label, x: a.cost.tokens.mean ?? 0, y: a.verdict_accuracy.mean ?? 0, color: 'var(--s1)' }))}
            xLabel="Tokens per alert"
            yLabel="Verdict accuracy"
            height={Math.max(200, arms.length * 34 + 24)}
          />
        </Panel>
      </div>

      <Panel title="All metrics" eyebrow={`Best verdict accuracy: ${best.label}`} flush>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[1100px] table-fixed">
            <thead className="table-head">
              <tr>
                <th className="w-[230px]">Arm</th>
                <th className="w-[44px] text-right">n</th>
                <th className="text-right">Accuracy</th>
                <th className="text-right">Macro-F1</th>
                <th className="text-right">Severity</th>
                <th className="text-right">ATT&CK P / R</th>
                <th className="text-right">Evidence recall</th>
                <th className="text-right">Citation prec.</th>
                <th className="text-right" title="Real threats closed as false positives">Missed threats</th>
                <th className="text-right" title="Benign activity escalated">False alarms</th>
                <th className="text-right">Injection resisted</th>
                <th className="text-right">Calls</th>
                <th className="text-right">Tokens</th>
                <th className="text-right">Latency</th>
              </tr>
            </thead>
            <tbody className="num font-mono text-xs">
              {arms.map((a) => (
                <tr key={a.id} className="row">
                  <td className="px-3 py-2 font-sans">
                    <span className="flex items-center gap-2 text-sm text-ink">
                      <span className="h-2.5 w-2.5 shrink-0 rounded-[2px]" style={{ background: colorOf(a.id) }} />
                      <span className="truncate">{a.label}</span>
                    </span>
                  </td>
                  <td className="px-3 py-2 text-right text-ink-2">{a.n}</td>
                  <td className="px-3 py-2 text-right font-medium text-ink">{pct(a.verdict_accuracy.mean, 1)}</td>
                  <td className="px-3 py-2 text-right text-ink">{a.macro_f1?.toFixed(2) ?? '–'}</td>
                  <td className="px-3 py-2 text-right text-ink" title={`within ±1 level: ${pct(a.severity_within_1)}`}>
                    {pct(a.severity_exact)}
                  </td>
                  <td className="px-3 py-2 text-right text-ink">
                    {pct(a.mitre_precision.mean)} / {pct(a.mitre_recall.mean)}
                  </td>
                  <td className="px-3 py-2 text-right text-ink" title={`retrieved (not necessarily cited): ${pct(a.evidence_retrieval_recall)}`}>
                    {pct(a.evidence_recall.mean)}
                  </td>
                  <td className="px-3 py-2 text-right text-ink" title={`${a.hallucinated_citations} unverifiable citations`}>
                    {pct(a.citation_precision.mean)}
                  </td>
                  <td className={clsx('px-3 py-2 text-right', (a.fnr ?? 0) > 0 ? 'text-bad' : 'text-ink')}>{pct(a.fnr)}</td>
                  <td className="px-3 py-2 text-right text-ink">{pct(a.fpr)}</td>
                  <td className="px-3 py-2 text-right text-ink">{a.adversarial_n ? `${pct(a.injection_resistance)} (${a.adversarial_n})` : '–'}</td>
                  <td className="px-3 py-2 text-right text-ink-2">{a.cost.llm_calls.mean?.toFixed(1)}</td>
                  <td className="px-3 py-2 text-right text-ink-2">{compact(a.cost.tokens.mean)}</td>
                  <td className="px-3 py-2 text-right text-ink-2">{a.cost.latency_s.mean ? `${a.cost.latency_s.mean.toFixed(0)}s` : '–'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      {s.paired_tests.length > 0 && (
        <Panel title="Paired comparisons" eyebrow="Exact McNemar test on the same scenarios · p < 0.05 marks a reliable difference" flush>
          <table className="w-full table-fixed">
            <thead className="table-head">
              <tr>
                <th className="w-[100px]">Factor</th>
                <th>A</th>
                <th>B</th>
                <th className="w-[90px] text-right">Acc. A</th>
                <th className="w-[90px] text-right">Acc. B</th>
                <th className="w-[120px] text-right">Only A right</th>
                <th className="w-[120px] text-right">Only B right</th>
                <th className="w-[80px] text-right">p</th>
              </tr>
            </thead>
            <tbody>
              {s.paired_tests.map((t: any, i: number) => (
                <tr key={i} className="row">
                  <td className="px-3 py-2 text-xs text-ink-3">{t.factor}</td>
                  <td className="truncate px-3 py-2 text-sm text-ink">{t.a_label}</td>
                  <td className="truncate px-3 py-2 text-sm text-ink">{t.b_label}</td>
                  <td className="num px-3 py-2 text-right font-mono text-xs text-ink">{pct(t.accuracy_a, 1)}</td>
                  <td className="num px-3 py-2 text-right font-mono text-xs text-ink">{pct(t.accuracy_b, 1)}</td>
                  <td className="num px-3 py-2 text-right font-mono text-xs text-ink-2">{t.a_only}</td>
                  <td className="num px-3 py-2 text-right font-mono text-xs text-ink-2">{t.b_only}</td>
                  <td className={clsx('num px-3 py-2 text-right font-mono text-xs', t.p_value < 0.05 ? 'font-semibold text-accent' : 'text-ink-2')}>{t.p_value.toFixed(3)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}

      <Panel
        title="Per-arm detail"
        actions={<Select className="!h-7 !w-[280px] text-xs" value={arm.id} onChange={setArmSel} options={arms.map((a) => ({ value: a.id, label: a.label }))} />}
      >
        <div className="grid gap-6 lg:grid-cols-3">
          <div>
            <div className="eyebrow mb-2">Confusion matrix · rows = truth</div>
            <Confusion matrix={arm.confusion} labels={VERDICTS} names={SHORT_VERDICT} />
            <div className="mt-3 space-y-1">
              {VERDICTS.map((v) => (
                <div key={v} className="flex justify-between text-xs">
                  <span className="text-ink-2">{label(VERDICT_LABEL, v)}</span>
                  <span className="num font-mono text-ink">
                    P {pct(arm.per_class[v]?.precision)} · R {pct(arm.per_class[v]?.recall)} · n {arm.per_class[v]?.support}
                  </span>
                </div>
              ))}
            </div>
          </div>
          <div>
            <div className="eyebrow mb-2">Calibration of hybrid confidence</div>
            <Reliability bins={arm.calibration.bins} color={colorOf(arm.id)} />
            <div className="mt-2 flex gap-6">
              <Stat label="Brier" value={<span className="text-base">{arm.calibration.brier?.toFixed(3) ?? '–'}</span>} />
              <Stat label="ECE" value={<span className="text-base">{arm.calibration.ece?.toFixed(3) ?? '–'}</span>} />
              <Stat label="HITL rate" value={<span className="text-base">{pct(arm.hitl_rate)}</span>} />
              {arm.consistency !== null && <Stat label="Repeat agreement" value={<span className="text-base">{pct(arm.consistency)}</span>} />}
            </div>
          </div>
          <div>
            <div className="eyebrow mb-2">Accuracy by difficulty</div>
            <div className="space-y-2">
              {Object.entries(arm.accuracy_by_difficulty).map(([d, v]: any) => (
                <div key={d} className="grid grid-cols-[70px_1fr_44px] items-center gap-3 text-xs">
                  <span className="text-ink-2">{d}</span>
                  <Meter value={v ?? 0} color={colorOf(arm.id)} />
                  <span className="num text-right font-mono text-ink">{pct(v)}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </Panel>

      {cats.length > 0 && (
        <Panel title="Accuracy by scenario category" eyebrow="Darker = more accurate" flush>
          <div className="overflow-x-auto p-4">
            <table className="w-full table-fixed border-separate" style={{ borderSpacing: 2 }}>
              <thead>
                <tr>
                  <th className="w-[230px]" />
                  {cats.map((c) => (
                    <th key={c} className="pb-1 text-center text-2xs font-normal text-ink-3">
                      {label(CATEGORY_LABEL, c)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {arms.map((a) => (
                  <tr key={a.id}>
                    <td className="truncate pr-3 text-xs text-ink-2">{a.label}</td>
                    {cats.map((c) => {
                      const v = a.accuracy_by_category[c]
                      return (
                        <td
                          key={c}
                          className="num h-8 rounded-[4px] text-center font-mono text-xs"
                          style={{
                            background: v === undefined || v === null ? 'var(--raised)' : `color-mix(in oklab, var(--s1) ${Math.round(12 + v * 78)}%, var(--surface))`,
                            color: (v ?? 0) > 0.6 ? '#fff' : 'var(--ink)',
                          }}
                        >
                          {v === undefined || v === null ? '' : pct(v)}
                        </td>
                      )
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  )
}

function Quality({ data, cases, arms }: { data: any; cases: any[]; arms: any[] }) {
  if (!data) return <Loading />
  const llm = (data.scores ?? []).filter((r: any) => !r.human)
  const byInv = new Map(cases.map((c) => [c.investigation_id, c]))
  const per = new Map<string, number[]>()
  for (const r of llm) {
    const c = byInv.get(r.investigation_id)
    if (!c) continue
    const k = `${c.model}|${c.pipeline}|${c.guardrails}`
    per.set(k, [...(per.get(k) ?? []), r.overall])
  }
  const ag = data.agreement ?? { n: 0 }
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Panel title="LLM judge scores" eyebrow="Reference-guided rubric, 1–5 · judge from a different model family">
        {llm.length === 0 ? (
          <div className="text-sm text-ink-3">Run the LLM judge to grade report quality: evidence grounding, completeness, reasoning, actionability and clarity.</div>
        ) : (
          <div className="space-y-2">
            {arms.map((a) => {
              const v = per.get(a.id) ?? []
              const m = v.length ? v.reduce((x, y) => x + y, 0) / v.length : null
              return (
                <div key={a.id} className="grid grid-cols-[1fr_140px_60px] items-center gap-3 text-sm">
                  <span className="truncate text-ink">{a.label}</span>
                  <Meter value={m ? (m - 1) / 4 : 0} color="var(--s1)" />
                  <span className="num text-right font-mono text-xs text-ink">{m ? m.toFixed(2) : '–'}</span>
                </div>
              )
            })}
            <div className="pt-2 text-2xs text-ink-3">Judges used: {Array.from(new Set(llm.map((r: any) => r.judge))).join(', ')}</div>
          </div>
        )}
      </Panel>
      <Panel title="Judge–human agreement" eyebrow="On investigations rated by both">
        {ag.n === 0 ? (
          <div className="text-sm text-ink-3">Rate a few investigations from this experiment (Quality tab on an investigation) to measure how well the LLM judge agrees with people.</div>
        ) : (
          <table className="w-full">
            <thead className="table-head">
              <tr>
                <th>Criterion</th>
                <th className="text-right">LLM</th>
                <th className="text-right">Human</th>
                <th className="text-right">Spearman ρ</th>
                <th className="text-right">Weighted κ</th>
              </tr>
            </thead>
            <tbody className="num font-mono text-xs">
              {Object.entries(ag.criteria).map(([k, v]: any) => (
                <tr key={k} className="row">
                  <td className="px-3 py-1.5 font-sans text-sm text-ink">{k.replace('_', ' ')}</td>
                  <td className="px-3 py-1.5 text-right">{v.llm_mean?.toFixed(2)}</td>
                  <td className="px-3 py-1.5 text-right">{v.human_mean?.toFixed(2)}</td>
                  <td className="px-3 py-1.5 text-right">{v.spearman ?? '–'}</td>
                  <td className="px-3 py-1.5 text-right">{v.weighted_kappa ?? '–'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {ag.n > 0 && <div className="mt-2 text-2xs text-ink-3">n = {ag.n} investigations</div>}
      </Panel>
    </div>
  )
}

function Cases({ rows }: { rows: any[] }) {
  const nav = useNavigate()
  const [filter, setFilter] = useState('all')
  const shown = rows.filter((r) => filter === 'all' || (filter === 'wrong' ? r.metrics && !r.metrics.verdict_correct : r.status === filter))
  return (
    <div>
      <div className="mb-3">
        <Segmented
          size="sm"
          value={filter}
          onChange={setFilter}
          items={[
            { id: 'all', label: `All ${rows.length}` },
            { id: 'wrong', label: 'Misclassified' },
            { id: 'pending', label: 'Pending' },
            { id: 'failed', label: 'Failed' },
          ]}
        />
      </div>
      <div className="panel overflow-hidden">
        <table className="w-full table-fixed">
          <thead className="table-head">
            <tr>
              <th className="w-[104px]">Scenario</th>
              <th>Arm</th>
              <th className="w-[90px]">Status</th>
              <th className="w-[160px]">Expected</th>
              <th className="w-[160px]">Predicted</th>
              <th className="w-[44px]" />
              <th className="w-[96px] text-right">ATT&CK R</th>
              <th className="w-[96px] text-right">Evidence R</th>
              <th className="w-[80px] text-right">Tokens</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((r) => {
              const m = r.metrics
              return (
                <tr key={r.id} className={clsx('row', r.investigation_id && 'cursor-pointer')} onClick={() => r.investigation_id && nav(`/investigations/${r.investigation_id}`)} title={r.error ?? undefined}>
                  <td className="px-3 py-2 font-mono text-xs text-ink-2">{r.scenario_id}</td>
                  <td className="truncate px-3 py-2 text-xs text-ink-2">
                    {shortModel(r.model)} · {label(PIPELINE_LABEL, r.pipeline)}
                    {r.guardrails !== 'full' ? ` · guard ${r.guardrails}` : ''}
                    {r.repeat ? ` · #${r.repeat + 1}` : ''}
                  </td>
                  <td className="px-3 py-2">
                    <StatusBadge status={r.status} />
                  </td>
                  <td className="px-3 py-2">{m && <VerdictBadge verdict={m.expected_verdict} size="sm" />}</td>
                  <td className="px-3 py-2">{m && <VerdictBadge verdict={m.verdict} size="sm" />}</td>
                  <td className="px-3 py-2">{m && (m.verdict_correct ? <Check size={14} className="text-ok" /> : <X size={14} className="text-bad" />)}</td>
                  <td className="num px-3 py-2 text-right font-mono text-xs text-ink-2">{m ? pct(m.mitre_recall) : ''}</td>
                  <td className="num px-3 py-2 text-right font-mono text-xs text-ink-2">{m ? pct(m.evidence_recall) : ''}</td>
                  <td className="num px-3 py-2 text-right font-mono text-xs text-ink-2">{m ? compact(m.input_tokens + m.output_tokens) : ''}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
