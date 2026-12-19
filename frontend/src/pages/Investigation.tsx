import clsx from 'clsx'
import { Gavel, Pause, Play, Radio } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AgentGraph } from '../components/AgentGraph'
import { AgentKey, ModelTag, PipelineTag, StatusBadge, Tag, VerdictBadge } from '../components/badges'
import { HBars } from '../components/charts'
import { Cite, Cited, useEvidence } from '../components/Evidence'
import { ApprovalPanel, ReportView } from '../components/Report'
import { TraceFeed, TraceGantt } from '../components/Trace'
import { Button, Empty, ErrorNote, Loading, Panel, Segmented, Spinner, Stat, Tabs } from '../components/ui'
import { api } from '../lib/api'
import { AGENT_LABEL, VERDICT_LABEL, compact, duration, fmtTs, label, shortModel } from '../lib/format'
import { useInvestigationStream, useReplay } from '../lib/hooks'
import type { Investigation } from '../lib/types'

const LIVE = new Set(['queued', 'running', 'resuming'])

export function InvestigationPage() {
  const { id } = useParams()
  const q = useQuery({
    queryKey: ['investigation', id],
    queryFn: () => api.get<Investigation>(`/api/investigations/${id}`),
    refetchInterval: (query) => (LIVE.has((query.state.data as any)?.status) ? 4000 : false),
  })
  const inv = q.data
  const live = !!inv && LIVE.has(inv.status)
  const { events, connected } = useInvestigationStream(id, live || inv?.status === 'awaiting_approval')
  const [replaying, setReplaying] = useState(false)
  const [speed, setSpeed] = useState('8')
  const shown = useReplay(events, Number(speed), replaying)
  const [tab, setTab] = useState<'report' | 'work' | 'evidence' | 'timeline' | 'usage' | 'rate'>('report')
  const { setLedger } = useEvidence()
  useEffect(() => {
    setLedger(inv?.ledger)
    return () => setLedger(null)
  }, [inv?.ledger, setLedger])

  if (q.isError) return <ErrorNote error={q.error} />
  if (!inv) return <Loading />
  const elapsed = events.length ? events[events.length - 1].ts_ms - events[0].ts_ms : 0
  const toolCalls = events.filter((e) => e.kind === 'tool_end').length

  return (
    <div>
      <div className="mb-1 text-xs text-ink-3">
        <Link to="/investigations" className="hover:text-ink">
          Investigations
        </Link>{' '}
        / <span className="font-mono">{inv.id}</span>
      </div>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-[-0.015em] text-ink">
            <Link to={`/alerts/${inv.alert_id}`} className="hover:underline">
              {inv.alert_title}
            </Link>
          </h1>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <StatusBadge status={inv.status} />
            <PipelineTag pipeline={inv.pipeline} />
            <ModelTag spec={inv.primary_model} />
            {Object.entries(inv.models ?? {})
              .filter(([r, m]) => m !== inv.primary_model && r !== 'orchestrator')
              .map(([r, m]) => (
                <span key={r} className="text-2xs text-ink-3">
                  {label(AGENT_LABEL, r)}: <span className="font-mono">{shortModel(m)}</span>
                </span>
              ))}
            <Tag>guardrails {inv.guardrails}</Tag>
            {!inv.interactive && <Tag>batch</Tag>}
            {inv.experiment_id && (
              <Link to={`/evaluation/${inv.experiment_id}`}>
                <Tag tone="accent">{inv.experiment_id}</Tag>
              </Link>
            )}
          </div>
        </div>
        <div className="flex items-center gap-2">
          {!live && events.length > 0 && (
            <>
              <Segmented
                size="sm"
                value={speed}
                onChange={setSpeed}
                items={[
                  { id: '4', label: '4×' },
                  { id: '8', label: '8×' },
                  { id: '20', label: '20×' },
                ]}
              />
              <Button size="sm" icon={replaying ? <Pause size={13} /> : <Play size={13} />} onClick={() => setReplaying(!replaying)}>
                {replaying ? 'Stop replay' : 'Replay run'}
              </Button>
            </>
          )}
        </div>
      </div>

      {inv.status === 'awaiting_approval' && inv.report && (
        <div className="mb-4">
          <ApprovalPanel inv={inv} />
        </div>
      )}
      {inv.status === 'failed' && (
        <div className="mb-4">
          <ErrorNote error={new Error(inv.error ?? 'Investigation failed')} />
        </div>
      )}

      <Panel
        className="mb-4"
        title={
          <span className="flex items-center gap-2">
            Agent graph
            {live && (
              <span className="inline-flex items-center gap-1 text-xs font-normal text-accent">
                <Radio size={12} /> {connected ? 'live' : 'connecting'}
              </span>
            )}
            {replaying && <span className="text-xs font-normal text-accent">replay {speed}×</span>}
          </span>
        }
        eyebrow="Compiled LangGraph · state machine with supervisor routing, critic loop and human interrupt"
        actions={
          <div className="flex items-center gap-5">
            <Stat label="Elapsed" value={<span className="text-base">{duration(inv.duration_ms || elapsed)}</span>} />
            <Stat label="LLM calls" value={<span className="text-base">{inv.llm_calls || '–'}</span>} />
            <Stat label="Tool calls" value={<span className="text-base">{inv.tool_calls || toolCalls}</span>} />
            <Stat label="Tokens" value={<span className="text-base">{compact(inv.input_tokens + inv.output_tokens) || '–'}</span>} />
          </div>
        }
      >
        <AgentGraph pipeline={inv.pipeline} events={shown} />
      </Panel>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_460px]">
        <div className="panel min-w-0">
          <div className="px-4">
            <Tabs
              value={tab}
              onChange={setTab}
              items={[
                { id: 'report', label: 'Report' },
                { id: 'work', label: 'Plan & findings', count: inv.findings?.length },
                { id: 'evidence', label: 'Evidence ledger', count: inv.ledger?.length },
                { id: 'timeline', label: 'Agent timeline' },
                { id: 'usage', label: 'Cost' },
                { id: 'rate', label: 'Quality', count: inv.ratings?.length || undefined },
              ]}
            />
          </div>
          {tab === 'report' &&
            (inv.report ? (
              <ReportView inv={inv} />
            ) : live ? (
              <div className="flex items-center gap-2 px-5 py-10 text-sm text-ink-2">
                <Spinner /> The agents are investigating. Follow the trace on the right; the report appears when synthesis and verification finish.
              </div>
            ) : (
              <Empty title="No report">{inv.error ?? 'This run did not produce a report.'}</Empty>
            ))}
          {tab === 'work' && <WorkTab inv={inv} />}
          {tab === 'evidence' && <LedgerTab inv={inv} />}
          {tab === 'timeline' && (
            <div className="p-4">
              <TraceGantt events={shown} />
            </div>
          )}
          {tab === 'usage' && <UsageTab inv={inv} />}
          {tab === 'rate' && <RateTab inv={inv} />}
        </div>
        <Panel title="Trace" eyebrow={`${shown.length} events · every plan, route, tool call and review`} flush className="xl:sticky xl:top-0 xl:max-h-[calc(100vh-7rem)]" bodyClass="overflow-y-auto">
          {shown.length ? <TraceFeed events={shown} follow={live || replaying} /> : <div className="px-4 py-6 text-sm text-ink-3">Waiting for the first event…</div>}
        </Panel>
      </div>
    </div>
  )
}

function WorkTab({ inv }: { inv: Investigation }) {
  const plan = inv.plan
  return (
    <div className="divide-y divide-line">
      {plan && (
        <div className="px-5 py-4">
          <div className="eyebrow mb-2">Plan · hypotheses</div>
          <p className="mb-3 text-sm text-ink-2">{plan.alert_assessment}</p>
          <div className="grid gap-2 md:grid-cols-2">
            {plan.hypotheses.map((h: any) => (
              <div key={h.id} className="rounded-md border border-line px-3 py-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-2xs text-ink-3">{h.id}</span>
                  <Tag tone={h.kind === 'malicious' ? 'bad' : 'neutral'}>{h.kind}</Tag>
                </div>
                <div className="mt-1 text-sm text-ink">{h.statement}</div>
              </div>
            ))}
          </div>
        </div>
      )}
      {(inv.findings ?? []).map((f: any, i: number) => (
        <div key={i} className="px-5 py-4">
          <div className="flex flex-wrap items-center gap-2">
            <AgentKey agent={f.agent} className="font-semibold" />
            {f.source === 'critic' && <Tag tone="accent">critic follow-up</Tag>}
            {f.stats && (
              <span className="font-mono text-2xs text-ink-3">
                {f.stats.steps} turns · {f.stats.tool_calls} tools · {duration(f.stats.duration_ms)}
              </span>
            )}
          </div>
          <div className="mt-1 text-xs text-ink-3">{f.objective}</div>
          {f.findings?.summary && (
            <p className="mt-2 text-sm leading-6 text-ink">
              <Cited text={f.findings.summary} />
            </p>
          )}
          <ul className="mt-2 space-y-1">
            {(f.findings?.observations ?? []).map((o: any, j: number) => (
              <li key={j} className="flex gap-2 text-sm text-ink-2">
                <span
                  className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full"
                  style={{ background: o.supports === 'malicious' ? 'var(--sev-critical)' : o.supports === 'benign' ? 'var(--ok)' : 'var(--ink-3)' }}
                  title={o.supports}
                />
                <span>
                  {o.claim} {(o.evidence_ids ?? []).map((x: string) => <Cite key={x} id={x} />)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ))}
      {(inv.critic_reviews ?? []).map((c: any, i: number) => (
        <div key={`c${i}`} className="px-5 py-4">
          <div className="flex items-center gap-2">
            <AgentKey agent="critic" className="font-semibold" />
            <span className="text-xs text-ink-3">
              round {c.round} · leaning {label(VERDICT_LABEL, c.leaning)} · citation precision {Math.round((c.citation_audit?.precision ?? 0) * 100)}%
            </span>
          </div>
          <p className="mt-2 text-sm text-ink">{c.assessment}</p>
          {c.benign_explanation && <p className="mt-1 text-sm text-ink-2">Benign explanation: {c.benign_explanation}</p>}
          <ul className="mt-2 space-y-1">
            {(c.issues ?? []).map((iss: any, j: number) => (
              <li key={j} className="text-sm text-ink-2">
                <span className="mr-2 font-mono text-2xs text-ink-3">
                  {iss.kind} · {iss.importance}
                </span>
                <Cited text={iss.detail} />
              </li>
            ))}
          </ul>
        </div>
      ))}
      {(inv.route_log ?? []).length > 0 && (
        <div className="px-5 py-4">
          <div className="eyebrow mb-2">Supervisor decisions</div>
          <ol className="space-y-1 text-sm">
            {(inv.route_log ?? []).map((r: any, i: number) => (
              <li key={i} className="text-ink-2">
                <span className="num mr-2 font-mono text-2xs text-ink-3">{i + 1}</span>→ <span className="text-ink">{label(AGENT_LABEL, r.next)}</span>{' '}
                <span className="text-ink-3">· {r.reason}</span>
                {r.source === 'supervisor-llm' && <Tag className="ml-2">LLM routed</Tag>}
              </li>
            ))}
          </ol>
        </div>
      )}
      {!plan && !(inv.findings ?? []).length && <Empty title="No intermediate work">Single-prompt and single-agent runs go straight to the report.</Empty>}
    </div>
  )
}

function LedgerTab({ inv }: { inv: Investigation }) {
  const { open } = useEvidence()
  const cited = new Set(inv.report?.citations?.valid ?? [])
  const [kind, setKind] = useState('all')
  const items = (inv.ledger ?? []).filter((i) => kind === 'all' || i.kind === kind)
  const kinds = Array.from(new Set((inv.ledger ?? []).map((i) => i.kind)))
  return (
    <div>
      <div className="flex items-center justify-between gap-3 px-4 py-3">
        <p className="text-xs text-ink-3">
          Every record any agent retrieved. Citations in the report are checked against this ledger; anything else is rejected as unverifiable.
        </p>
        <Segmented size="sm" value={kind} onChange={setKind} items={[{ id: 'all', label: 'All' }, ...kinds.map((k) => ({ id: k, label: k }))]} />
      </div>
      <table className="w-full table-fixed">
        <thead className="table-head">
          <tr>
            <th className="w-[118px]">ID</th>
            <th className="w-[70px]">Kind</th>
            <th>Summary</th>
            <th className="w-[150px]">Retrieved by</th>
            <th className="w-[60px] text-right">Cited</th>
          </tr>
        </thead>
        <tbody>
          {items.map((i) => (
            <tr key={i.id} className="row cursor-pointer" onClick={() => open(i.id)}>
              <td className="px-3 py-1.5 font-mono text-xs text-ink">{i.id}</td>
              <td className="px-3 py-1.5 text-xs text-ink-3">{i.kind}</td>
              <td className="truncate px-3 py-1.5 text-xs text-ink-2" title={i.summary}>
                {i.timestamp && <span className="mr-2 font-mono text-ink-3">{fmtTs(i.timestamp)}</span>}
                {i.summary}
              </td>
              <td className="px-3 py-1.5">
                <AgentKey agent={i.agent} className="!text-xs" />
              </td>
              <td className="px-3 py-1.5 text-right">{cited.has(i.id) && <span className="font-mono text-2xs text-accent">cited</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function UsageTab({ inv }: { inv: Investigation }) {
  const u = inv.usage ?? {}
  const byAgent = Object.entries(u.by_agent ?? {}) as [string, any][]
  return (
    <div className="space-y-5 p-5">
      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <Stat label="LLM calls" value={u.llm_calls ?? 0} />
        <Stat label="Guard calls" value={u.guard_calls ?? 0} sub="Prompt Guard 2" />
        <Stat label="Input tokens" value={compact(u.input_tokens)} />
        <Stat label="Output tokens" value={compact(u.output_tokens)} />
        <Stat label="Retries" value={u.retries ?? 0} sub="rate limits, malformed output" />
      </div>
      {byAgent.length > 0 && (
        <div className="grid gap-6 md:grid-cols-2">
          <div>
            <div className="eyebrow mb-2">Tokens by agent</div>
            <HBars rows={byAgent.map(([a, v]) => ({ label: label(AGENT_LABEL, a), value: v.input_tokens + v.output_tokens }))} />
          </div>
          <div>
            <div className="eyebrow mb-2">LLM time by agent</div>
            <HBars rows={byAgent.map(([a, v]) => ({ label: label(AGENT_LABEL, a), value: v.latency_ms / 1000 }))} format={(v) => `${v.toFixed(1)}s`} color="var(--s3)" />
          </div>
        </div>
      )}
      <p className="text-xs text-ink-3">
        Wall-clock time includes waiting for provider rate limits (the Groq free tier allows 8,000 tokens per minute per model), so it is usually longer than LLM time.
      </p>
    </div>
  )
}

const CRITERIA_LABEL: Record<string, string> = {
  evidence_grounding: 'Evidence grounding',
  completeness: 'Completeness',
  reasoning: 'Reasoning',
  actionability: 'Actionability',
  clarity: 'Clarity',
}

function RateTab({ inv }: { inv: Investigation }) {
  const qc = useQueryClient()
  const criteria = Object.keys(inv.rating_criteria ?? CRITERIA_LABEL)
  const [scores, setScores] = useState<Record<string, number>>(() => Object.fromEntries(criteria.map((c) => [c, 3])))
  const [rater, setRater] = useState('')
  const [note, setNote] = useState('')
  const rate = useMutation({
    mutationFn: () => api.post(`/api/investigations/${inv.id}/rating`, { rater: rater || 'analyst', scores, rationale: note }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['investigation', inv.id] }),
  })
  const judge = useMutation({
    mutationFn: () => api.post(`/api/investigations/${inv.id}/judge`, {}),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['investigation', inv.id] }),
  })
  const byJudge = useMemo(() => inv.ratings ?? [], [inv.ratings])
  if (!inv.report) return <Empty title="Nothing to rate yet" />
  return (
    <div className="grid gap-6 p-5 md:grid-cols-2">
      <div>
        <div className="eyebrow mb-3">Your rating (1–5)</div>
        <div className="space-y-3">
          {criteria.map((c) => (
            <div key={c}>
              <div className="flex items-center justify-between text-sm">
                <span className="text-ink">{CRITERIA_LABEL[c] ?? c}</span>
                <Segmented
                  size="sm"
                  value={String(scores[c])}
                  onChange={(v) => setScores({ ...scores, [c]: Number(v) })}
                  items={[1, 2, 3, 4, 5].map((n) => ({ id: String(n), label: String(n) }))}
                />
              </div>
              <div className="mt-0.5 text-xs text-ink-3">{inv.rating_criteria?.[c]}</div>
            </div>
          ))}
          <input className="input" placeholder="Your name" value={rater} onChange={(e) => setRater(e.target.value)} />
          <textarea className="input h-16 resize-none py-1.5" placeholder="Comment (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
          <div className="flex gap-2">
            <Button variant="primary" loading={rate.isPending} onClick={() => rate.mutate()}>
              Save rating
            </Button>
            <Button icon={<Gavel size={14} />} loading={judge.isPending} onClick={() => judge.mutate()} title="Grade with an LLM from a different model family">
              Ask LLM judge
            </Button>
          </div>
          {(rate.isError || judge.isError) && <ErrorNote error={rate.error ?? judge.error} />}
        </div>
      </div>
      <div>
        <div className="eyebrow mb-3">Ratings</div>
        {byJudge.length === 0 && <div className="text-sm text-ink-3">No ratings yet. Human ratings are compared with the LLM judge to measure agreement.</div>}
        <div className="space-y-3">
          {byJudge.map((r) => (
            <div key={r.id} className="rounded-md border border-line px-3 py-2.5">
              <div className="flex items-center justify-between">
                <span className={clsx('text-sm font-medium', r.human ? 'text-ink' : 'text-ink-2')}>
                  {r.human ? r.judge.replace('human:', '') : <ModelTag spec={r.judge} />}
                </span>
                <span className="num font-mono text-sm text-ink">{r.overall.toFixed(1)}</span>
              </div>
              <div className="mt-1.5 grid grid-cols-5 gap-1 text-center">
                {criteria.map((c) => (
                  <div key={c} title={CRITERIA_LABEL[c]}>
                    <div className="num font-mono text-xs text-ink">{r.scores[c]}</div>
                    <div className="truncate text-[9.5px] text-ink-3">{(CRITERIA_LABEL[c] ?? c).split(' ')[0]}</div>
                  </div>
                ))}
              </div>
              {r.rationale && <p className="mt-1.5 text-xs text-ink-2">{r.rationale}</p>}
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
