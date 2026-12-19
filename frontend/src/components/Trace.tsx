import clsx from 'clsx'
import { AlertTriangle, ArrowRight, Check, ChevronRight, CircleDot, Hand, ShieldAlert, Wrench } from 'lucide-react'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { AGENT_COLOR, AGENT_LABEL, VERDICT_LABEL, duration, label, shortModel } from '../lib/format'
import type { TraceEvent } from '../lib/types'
import { AgentKey, VerdictBadge } from './badges'
import { useWidth } from './charts'
import { Cite, Cited, InlineMd } from './Evidence'

function Rel({ ms }: { ms: number }) {
  return <span className="num w-12 shrink-0 pt-0.5 text-right font-mono text-2xs text-ink-3">{(ms / 1000).toFixed(1)}s</span>
}

function Row({ t0, ev, icon, children, tone }: { t0: number; ev: TraceEvent; icon?: ReactNode; children: ReactNode; tone?: 'muted' | 'warn' | 'accent' }) {
  return (
    <div className="enter flex gap-3 px-4 py-2">
      <Rel ms={ev.ts_ms - t0} />
      <div className={clsx('mt-[3px] w-3.5 shrink-0', tone === 'warn' ? 'text-warn' : tone === 'accent' ? 'text-accent' : 'text-ink-3')}>{icon}</div>
      <div className="min-w-0 flex-1 text-sm text-ink">{children}</div>
    </div>
  )
}

function ArgList({ args }: { args: Record<string, any> }) {
  const entries = Object.entries(args ?? {}).filter(([, v]) => v !== null && v !== undefined && v !== '')
  return (
    <span className="font-mono text-xs text-ink-2">
      {entries.map(([k, v], i) => (
        <span key={k}>
          {i > 0 && ', '}
          <span className="text-ink-3">{k}=</span>
          {typeof v === 'string' ? `"${v.length > 90 ? v.slice(0, 89) + '…' : v}"` : JSON.stringify(v)}
        </span>
      ))}
    </span>
  )
}

function ToolRow({ t0, ev }: { t0: number; ev: TraceEvent }) {
  const [open, setOpen] = useState(false)
  const d = ev.data
  const ids: string[] = d.evidence_ids ?? []
  return (
    <Row t0={t0} ev={ev} icon={<Wrench size={13} />}>
      <button onClick={() => setOpen(!open)} className="group flex w-full items-start gap-1.5 text-left">
        <ChevronRight size={13} className={clsx('mt-0.5 shrink-0 text-ink-3 transition-transform', open && 'rotate-90')} />
        <span className="min-w-0">
          <span className="font-mono text-xs font-medium text-ink">{d.tool}</span>
          <span className="text-ink-3">(</span>
          <ArgList args={d.args} />
          <span className="text-ink-3">)</span>
          <span className={clsx('ml-2 text-xs', d.error ? 'text-bad' : 'text-ink-2')}>→ {d.summary}</span>
          <span className="ml-2 font-mono text-2xs text-ink-3">{duration(d.duration_ms)}</span>
        </span>
      </button>
      {open && ids.length > 0 && (
        <div className="mt-1.5 flex flex-wrap gap-0.5 pl-5">
          {ids.slice(0, 40).map((i) => (
            <Cite key={i} id={i} />
          ))}
        </div>
      )}
    </Row>
  )
}

function scrollParent(el: HTMLElement | null): HTMLElement | null {
  for (let p = el?.parentElement ?? null; p && p !== document.body; p = p.parentElement) {
    const oy = getComputedStyle(p).overflowY
    if (oy === 'auto' || oy === 'scroll') return p // the nearest scroll box, even if it does not overflow yet
  }
  return null
}

function Thought({ text }: { text: string }) {
  const [open, setOpen] = useState(false)
  const long = text.length > 320
  return (
    <div className="text-xs leading-5 text-ink-3">
      <div className={clsx('whitespace-pre-line italic', long && !open && 'line-clamp-4')}>
        <InlineMd text={text} />
      </div>
      {long && (
        <button onClick={() => setOpen((o) => !o)} className="mt-0.5 text-2xs text-ink-3 underline-offset-2 hover:text-ink-2 hover:underline">
          {open ? 'Show less' : 'Show full reasoning'}
        </button>
      )}
    </div>
  )
}

export function TraceFeed({ events, follow = true }: { events: TraceEvent[]; follow?: boolean }) {
  const end = useRef<HTMLDivElement>(null)
  const t0 = events[0]?.ts_ms ?? 0
  useEffect(() => {
    // Follow the newest event inside the trace panel only, and only while the reader is near the
    // bottom; never scroll the page itself.
    if (!follow) return
    const box = scrollParent(end.current)
    if (box && box.scrollHeight - box.scrollTop - box.clientHeight < 480) box.scrollTop = box.scrollHeight
  }, [events.length, follow])
  const rows = events.filter((e) => e.kind !== 'tool_start')
  return (
    <div className="divide-y divide-line">
      {rows.map((ev) => {
        const d = ev.data ?? {}
        switch (ev.kind) {
          case 'status':
            if (d.status === 'running')
              return (
                <Row key={ev.seq} t0={t0} ev={ev} icon={<CircleDot size={13} />}>
                  <span className="text-ink-2">
                    Investigation started · guardrails <span className="font-mono">{d.guardrails}</span> ·{' '}
                    <span className="font-mono text-xs">{shortModel(d.models?.orchestrator)}</span>
                  </span>
                </Row>
              )
            return (
              <Row key={ev.seq} t0={t0} ev={ev} icon={d.status === 'failed' ? <AlertTriangle size={13} /> : <Check size={13} />} tone={d.status === 'failed' ? 'warn' : 'accent'}>
                <span className={d.status === 'failed' ? 'text-bad' : 'text-ink-2'}>
                  {d.status === 'completed' && `Completed${d.duration_ms ? ` in ${duration(d.duration_ms)}` : ''}`}
                  {d.status === 'awaiting_approval' && 'Paused for analyst approval (LangGraph interrupt)'}
                  {d.status === 'failed' && `Failed: ${d.error}`}
                </span>
              </Row>
            )
          case 'guardrail_flag':
            return (
              <Row key={ev.seq} t0={t0} ev={ev} icon={<ShieldAlert size={13} />} tone="warn">
                <div className="text-warn">
                  Prompt-injection text detected in <Cite id={d.record_id} /> <span className="font-mono text-xs">{d.field}</span>
                  {d.prompt_guard_score !== null && d.prompt_guard_score !== undefined && (
                    <span className="ml-1 text-xs text-ink-3">Prompt Guard {Math.round(d.prompt_guard_score * 100)}%</span>
                  )}
                </div>
                {d.excerpt && <div className="mt-1 rounded border border-line bg-sunken px-2 py-1 font-mono text-2xs text-ink-2">{d.excerpt}</div>}
                <div className="mt-1 text-xs text-ink-3">Kept as evidence, wrapped as untrusted data before any agent sees it.</div>
              </Row>
            )
          case 'agent_start':
            return (
              <div key={ev.seq} className="enter flex gap-3 bg-raised px-4 pb-1.5 pt-3">
                <Rel ms={ev.ts_ms - t0} />
                <div className="mt-[5px] w-3.5 shrink-0">
                  <span className="block h-2.5 w-2.5 rounded-[3px]" style={{ background: AGENT_COLOR[d.agent] ?? 'var(--ink-3)' }} />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-semibold text-ink">
                    {label(AGENT_LABEL, d.agent)}
                    {d.phase && <span className="ml-1.5 font-normal text-ink-3">· {d.phase === 'plan' ? 'planning' : d.phase}</span>}
                    {d.round && <span className="ml-1.5 font-normal text-ink-3">· review round {d.round}</span>}
                    {d.source === 'critic' && <span className="ml-1.5 font-normal text-ink-3">· critic follow-up</span>}
                  </div>
                  {d.objective && <div className="mt-0.5 text-sm text-ink-2">{d.objective}</div>}
                </div>
              </div>
            )
          case 'plan':
            return (
              <Row key={ev.seq} t0={t0} ev={ev}>
                <div className="space-y-2">
                  <div className="text-ink-2">{d.alert_assessment}</div>
                  <div className="space-y-1">
                    {(d.hypotheses ?? []).map((h: any) => (
                      <div key={h.id} className="flex gap-2 text-sm">
                        <span className={clsx('font-mono text-2xs leading-5', h.kind === 'malicious' ? 'text-bad' : 'text-ok')}>{h.id}</span>
                        <span className="text-ink">{h.statement}</span>
                      </div>
                    ))}
                  </div>
                  <div className="space-y-1 border-l border-line pl-3">
                    {(d.tasks ?? []).map((t: any, i: number) => (
                      <div key={i} className="text-xs text-ink-2">
                        <AgentKey agent={t.agent} className="!text-xs font-medium" /> {t.objective}
                      </div>
                    ))}
                  </div>
                </div>
              </Row>
            )
          case 'route':
            return (
              <Row key={ev.seq} t0={t0} ev={ev} icon={<ArrowRight size={13} />}>
                <span className="text-ink-2">
                  Supervisor → <span className="font-medium text-ink">{label(AGENT_LABEL, d.next === 'synthesize' ? 'orchestrator' : d.next)}</span>
                  {d.next === 'synthesize' && ' (synthesis)'}
                  <span className="text-ink-3"> · {d.reason}</span>
                </span>
              </Row>
            )
          case 'agent_thought':
            return (
              <Row key={ev.seq} t0={t0} ev={ev} tone="muted">
                <Thought text={String(d.text ?? '')} />
              </Row>
            )
          case 'tool_end':
            return <ToolRow key={ev.seq} t0={t0} ev={ev} />
          case 'agent_finish':
            // the planner's summary repeats the plan's assessment, which is already shown above
            if (d.agent === 'orchestrator' && d.phase === 'plan') return null
            return (
              <Row key={ev.seq} t0={t0} ev={ev} icon={<Check size={13} />}>
                <div className="text-ink">{d.summary}</div>
                {(d.observations ?? []).length > 0 && (
                  <ul className="mt-1.5 space-y-1">
                    {d.observations.slice(0, 6).map((o: any, i: number) => (
                      <li key={i} className="flex gap-2 text-xs text-ink-2">
                        <span
                          className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full"
                          style={{ background: o.supports === 'malicious' ? 'var(--sev-critical)' : o.supports === 'benign' ? 'var(--ok)' : 'var(--ink-3)' }}
                        />
                        <span>
                          {o.claim} {(o.evidence_ids ?? []).map((x: string) => <Cite key={x} id={x} />)}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                {d.stats && (
                  <div className="mt-1 font-mono text-2xs text-ink-3">
                    {d.stats.steps} turn(s) · {d.stats.tool_calls} tool call(s){d.stats.forced_finish ? ' · budget reached' : ''}
                  </div>
                )}
              </Row>
            )
          case 'critic_review':
            return (
              <Row key={ev.seq} t0={t0} ev={ev}>
                <div className="space-y-1.5">
                  <div className="text-ink">{d.assessment}</div>
                  <div className="text-xs text-ink-3">
                    Leaning <span className="text-ink-2">{label(VERDICT_LABEL, d.leaning)}</span> · citation precision{' '}
                    {Math.round((d.citation_audit?.precision ?? 0) * 100)}%
                    {d.citation_audit?.invalid?.length ? ` · ${d.citation_audit.invalid.length} unverifiable ID(s)` : ''}
                  </div>
                  {(d.issues ?? []).map((iss: any, i: number) => (
                    <div key={i} className="flex gap-2 text-xs">
                      <span className={clsx('font-mono text-2xs', iss.importance === 'high' ? 'text-bad' : iss.importance === 'medium' ? 'text-warn' : 'text-ink-3')}>
                        {iss.importance}
                      </span>
                      <span className="text-ink-2">
                        <Cited text={iss.detail} />
                      </span>
                    </div>
                  ))}
                  {(d.follow_ups ?? []).map((t: any, i: number) => (
                    <div key={i} className="text-xs text-ink-2">
                      Follow-up → <AgentKey agent={t.agent} className="!text-xs" />: {t.objective}
                    </div>
                  ))}
                </div>
              </Row>
            )
          case 'report':
            return (
              <Row key={ev.seq} t0={t0} ev={ev} icon={<Check size={13} />} tone="accent">
                <div className="flex flex-wrap items-center gap-2">
                  <VerdictBadge verdict={d.verdict} />
                  <span className="text-xs text-ink-3">
                    {d.severity} · confidence {Math.round((d.confidence ?? 0) * 100)}% · {d.citations?.valid?.length ?? 0} verified citation(s)
                    {d.citations?.invalid?.length ? `, ${d.citations.invalid.length} rejected` : ''}
                  </span>
                </div>
              </Row>
            )
          case 'awaiting_approval':
            return (
              <Row key={ev.seq} t0={t0} ev={ev} icon={<Hand size={13} />} tone="warn">
                <div className="text-warn">Waiting for analyst approval</div>
                <ul className="mt-1 list-disc pl-4 text-xs text-ink-2">
                  {(d.reasons ?? []).map((r: string, i: number) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              </Row>
            )
          case 'analyst_decision':
            return (
              <Row key={ev.seq} t0={t0} ev={ev} icon={<Hand size={13} />}>
                <span className="text-ink">
                  Analyst <span className="font-medium">{d.decision === 'approve' ? 'approved' : 'rejected'}</span>
                  {d.verdict_override && <> · verdict overridden to {label(VERDICT_LABEL, d.verdict_override)}</>}
                  {d.notes && <span className="text-ink-3"> · “{d.notes}”</span>}
                </span>
              </Row>
            )
          case 'response':
            return (
              <Row key={ev.seq} t0={t0} ev={ev} icon={<Check size={13} />}>
                <div className="space-y-0.5 text-xs text-ink-2">
                  {(d.actions ?? []).map((a: any, i: number) => (
                    <div key={i}>
                      <span className="font-mono text-2xs text-ink-3">{a.status}</span> {a.action}
                    </div>
                  ))}
                  {!(d.actions ?? []).length && 'No actions.'}
                </div>
              </Row>
            )
          default:
            return null
        }
      })}
      <div ref={end} />
    </div>
  )
}

/* ---------------------------------------------------------------------------------------------- */

const LANES = ['orchestrator', 'log_analyst', 'context', 'threat_intel', 'critic', 'single_agent', 'single_prompt']

interface Span {
  agent: string
  start: number
  end: number
  label: string
}

export function buildSpans(events: TraceEvent[]): { spans: Span[]; tools: { agent: string; start: number; end: number; tool: string }[]; routes: number[]; t0: number; t1: number } {
  const t0 = events[0]?.ts_ms ?? 0
  const t1 = events[events.length - 1]?.ts_ms ?? t0
  const open: Record<string, { start: number; label: string }> = {}
  const spans: Span[] = []
  const toolOpen: Record<string, { start: number; agent: string; tool: string }> = {}
  const tools: { agent: string; start: number; end: number; tool: string }[] = []
  const routes: number[] = []
  for (const e of events) {
    const d = e.data ?? {}
    if (e.kind === 'agent_start') open[d.agent] = { start: e.ts_ms, label: d.phase ?? d.objective ?? '' }
    if (e.kind === 'agent_finish' && open[d.agent]) {
      spans.push({ agent: d.agent, start: open[d.agent].start, end: e.ts_ms, label: open[d.agent].label })
      delete open[d.agent]
    }
    if (e.kind === 'critic_review' && open.critic) {
      spans.push({ agent: 'critic', start: open.critic.start, end: e.ts_ms, label: 'review' })
      delete open.critic
    }
    if (e.kind === 'tool_start') toolOpen[d.call_id] = { start: e.ts_ms, agent: d.agent, tool: d.tool }
    if (e.kind === 'tool_end' && toolOpen[d.call_id]) {
      tools.push({ ...toolOpen[d.call_id], end: e.ts_ms })
      delete toolOpen[d.call_id]
    }
    if (e.kind === 'route') routes.push(e.ts_ms)
  }
  for (const [agent, o] of Object.entries(open)) spans.push({ agent, start: o.start, end: t1, label: o.label })
  return { spans, tools, routes, t0, t1 }
}

/** Gantt of agent activity: where the time went, and which agents worked in which order. */
export function TraceGantt({ events }: { events: TraceEvent[] }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const { spans, tools, routes, t0, t1 } = useMemo(() => buildSpans(events), [events])
  const lanes = LANES.filter((l) => spans.some((s) => s.agent === l))
  const labelW = 104
  const plotW = Math.max(0, width - labelW - 12)
  const total = Math.max(1000, t1 - t0)
  const x = (t: number) => labelW + ((t - t0) / total) * plotW
  const laneH = 30
  const h = lanes.length * laneH + 26
  const tickStep = total > 600000 ? 120000 : total > 240000 ? 60000 : total > 60000 ? 20000 : 5000
  if (!spans.length) return <div className="px-4 py-8 text-sm text-ink-3">No agent activity yet.</div>
  return (
    <div ref={ref} className="w-full">
      {width > 0 && (
        <svg width={width} height={h} role="img" aria-label="Agent activity timeline">
          {Array.from({ length: Math.floor(total / tickStep) + 1 }, (_, i) => i * tickStep).map((t) => (
            <g key={t}>
              <line x1={x(t0 + t)} x2={x(t0 + t)} y1={0} y2={lanes.length * laneH} stroke="var(--grid)" />
              <text x={x(t0 + t)} y={h - 8} textAnchor="middle" className="num fill-[var(--ink-3)] font-mono text-[10px]">
                {Math.round(t / 1000)}s
              </text>
            </g>
          ))}
          {routes.map((r, i) => (
            <line key={i} x1={x(r)} x2={x(r)} y1={0} y2={lanes.length * laneH} stroke="var(--line-strong)" />
          ))}
          {lanes.map((lane, li) => (
            <g key={lane}>
              <text x={0} y={li * laneH + laneH / 2 + 4} className="fill-[var(--ink-2)] text-[11.5px]">
                {label(AGENT_LABEL, lane)}
              </text>
              {spans
                .filter((s) => s.agent === lane)
                .map((s, i) => (
                  <g key={i}>
                    <rect
                      x={x(s.start)}
                      y={li * laneH + 9}
                      width={Math.max(3, x(s.end) - x(s.start))}
                      height={12}
                      rx={3}
                      fill={AGENT_COLOR[lane] ?? 'var(--ink-3)'}
                      opacity={0.9}
                    />
                    <title>{`${label(AGENT_LABEL, lane)}${s.label ? ` · ${s.label}` : ''}: ${duration(s.end - s.start)}`}</title>
                  </g>
                ))}
              {tools
                .filter((t) => t.agent === lane)
                .map((t, i) => (
                  <g key={`t${i}`}>
                    <rect x={x(t.start)} y={li * laneH + 23} width={Math.max(2, x(t.end) - x(t.start))} height={3} rx={1} fill="var(--ink-2)" />
                    <title>{`${t.tool}: ${duration(t.end - t.start)}`}</title>
                  </g>
                ))}
            </g>
          ))}
        </svg>
      )}
      <div className="mt-1 flex gap-4 px-1 text-2xs text-ink-3">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-3 rounded-sm bg-ink-3" /> agent turn (LLM + tools)
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-[3px] w-3 rounded-sm bg-ink-2" /> tool call
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-3 w-px bg-line-strong" /> supervisor decision
        </span>
      </div>
    </div>
  )
}
