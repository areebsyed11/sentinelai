import clsx from 'clsx'
import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '../lib/api'
import { AGENT_COLOR } from '../lib/format'
import type { TraceEvent } from '../lib/types'

/* Draws the *compiled* LangGraph topology (edges come from the backend) and lights it up from the
   live trace: visited nodes, the active node, and how many times each node ran. */

type Pos = { x: number; y: number }
type Layout = { w: number; h: number; pos: Record<string, Pos> }
const NODE_W = 126

/* Main flow runs along the top row; the supervisor's workers (specialists and critic) sit in a
   row beneath it, so every edge is a straight or short diagonal line and nothing crosses a node. */
const TEAM: Layout = {
  w: 1160,
  h: 214,
  pos: {
    __start__: { x: 18, y: 48 },
    plan: { x: 116, y: 48 },
    supervisor: { x: 310, y: 48 },
    log_analyst: { x: 166, y: 172 },
    context: { x: 310, y: 172 },
    threat_intel: { x: 454, y: 172 },
    critic: { x: 620, y: 172 },
    synthesize: { x: 620, y: 48 },
    finalize: { x: 770, y: 48 },
    human_review: { x: 920, y: 48 },
    respond: { x: 1070, y: 48 },
    __end__: { x: 1144, y: 48 },
  },
}

const SINGLE: Layout = {
  w: 1160,
  h: 92,
  pos: {
    __start__: { x: 40, y: 40 },
    single_agent: { x: 250, y: 40 },
    single_prompt: { x: 250, y: 40 },
    finalize: { x: 490, y: 40 },
    human_review: { x: 730, y: 40 },
    respond: { x: 970, y: 40 },
    __end__: { x: 1120, y: 40 },
  },
}

const NODE_LABEL: Record<string, string> = {
  plan: 'Plan',
  supervisor: 'Supervisor',
  critic: 'Critic',
  log_analyst: 'Log Analyst',
  context: 'Context',
  threat_intel: 'Threat Intel',
  synthesize: 'Synthesize',
  finalize: 'Verify',
  human_review: 'Human review',
  respond: 'Respond',
  single_agent: 'Single agent',
  single_prompt: 'Single prompt',
}

const NODE_SUB: Record<string, string> = {
  plan: 'hypotheses + tasks',
  supervisor: 'routes work',
  critic: 'reflection',
  log_analyst: 'ReAct · HQL',
  context: 'ReAct · business',
  threat_intel: 'ReAct · RAG',
  synthesize: 'final report',
  finalize: 'citations, ATT&CK',
  human_review: 'interrupt()',
  respond: 'simulated actions',
  single_agent: 'ReAct · all tools',
  single_prompt: 'no tools',
}

const NODE_COLOR: Record<string, string> = {
  plan: AGENT_COLOR.orchestrator,
  supervisor: AGENT_COLOR.orchestrator,
  synthesize: AGENT_COLOR.orchestrator,
  log_analyst: AGENT_COLOR.log_analyst,
  context: AGENT_COLOR.context,
  threat_intel: AGENT_COLOR.threat_intel,
  critic: AGENT_COLOR.critic,
  single_agent: AGENT_COLOR.orchestrator,
  single_prompt: AGENT_COLOR.orchestrator,
}

/** Map the trace to the sequence of graph nodes that ran. */
export function nodeSequence(events: TraceEvent[]): { seq: string[]; active: string | null; waiting: boolean; done: boolean } {
  const seq: string[] = []
  const push = (n: string) => {
    if (seq[seq.length - 1] !== n) seq.push(n)
  }
  let done = false
  let waiting = false
  let failed = false
  for (const e of events) {
    const d = e.data ?? {}
    if (e.kind === 'agent_start') {
      if (d.agent === 'orchestrator') push(d.phase === 'synthesis' ? 'synthesize' : 'plan')
      else push(d.agent)
    } else if (e.kind === 'route') {
      push('supervisor')
    } else if (e.kind === 'report') {
      push('finalize')
    } else if (e.kind === 'awaiting_approval') {
      push('human_review')
      waiting = true
    } else if (e.kind === 'analyst_decision') {
      waiting = false
    } else if (e.kind === 'response') {
      push('human_review')
      push('respond')
    } else if (e.kind === 'status' && d.status === 'completed') {
      done = true
    } else if (e.kind === 'status' && d.status === 'failed') {
      failed = true
    }
  }
  if (done) push('__end__')
  const active = done || failed ? null : waiting ? 'human_review' : (seq[seq.length - 1] ?? (events.length ? '__start__' : null))
  return { seq: events.length ? ['__start__', ...seq] : [], active, waiting, done }
}

function edgePath(a: Pos, b: Pos, bend: number): string {
  const dx = b.x - a.x
  const dy = b.y - a.y
  const len = Math.hypot(dx, dy) || 1
  // trim to node borders (approximate with an ellipse around the node box)
  const trim = (p: Pos, q: Pos, sign: number) => {
    const ux = (q.x - p.x) / len
    const uy = (q.y - p.y) / len
    const rx = NODE_W / 2
    const ry = 17
    const t = 1 / Math.sqrt((ux * ux) / (rx * rx) + (uy * uy) / (ry * ry))
    return { x: p.x + sign * 0 + ux * t, y: p.y + uy * t }
  }
  const s = trim(a, b, 1)
  const e = trim(b, a, 1)
  const mx = (s.x + e.x) / 2 - (dy / len) * bend
  const my = (s.y + e.y) / 2 + (dx / len) * bend
  return `M${s.x},${s.y} Q${mx},${my} ${e.x},${e.y}`
}

export function AgentGraph({ pipeline, events, compact = false }: { pipeline: string; events: TraceEvent[]; compact?: boolean }) {
  const topo = useQuery({ queryKey: ['graph', pipeline], queryFn: () => api.get(`/api/system/graph?pipeline=${pipeline}`), staleTime: Infinity })
  const { w: W, h: H, pos: layout } = pipeline.startsWith('multi') ? TEAM : SINGLE
  const { seq, active, waiting } = useMemo(() => nodeSequence(events), [events])
  const visits = useMemo(() => {
    const c: Record<string, number> = {}
    for (const n of seq) c[n] = (c[n] ?? 0) + 1
    return c
  }, [seq])
  const traversed = useMemo(() => {
    const t = new Set<string>()
    for (let i = 1; i < seq.length; i++) t.add(`${seq[i - 1]}>${seq[i]}`)
    return t
  }, [seq])
  const lastEdge = seq.length > 1 ? `${seq[seq.length - 2]}>${seq[seq.length - 1]}` : ''

  const edges: { source: string; target: string; conditional: boolean }[] = topo.data?.edges ?? []
  const nodes: string[] = (topo.data?.nodes ?? []).map((n: any) => n.id)
  const pairs = new Set(edges.map((e) => `${e.source}>${e.target}`))

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className={clsx('block w-full', compact ? 'max-h-[200px]' : 'max-h-[250px]')} role="img" aria-label="Agent graph">
      <defs>
        <marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M0,0 L8,4 L0,8 z" fill="var(--line-strong)" />
        </marker>
        <marker id="arrow-on" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M0,0 L8,4 L0,8 z" fill="var(--ink-2)" />
        </marker>
        <marker id="arrow-live" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M0,0 L8,4 L0,8 z" fill="var(--accent)" />
        </marker>
      </defs>
      {edges.map((e) => {
        const a = layout[e.source]
        const b = layout[e.target]
        if (!a || !b) return null
        const key = `${e.source}>${e.target}`
        const hasReverse = pairs.has(`${e.target}>${e.source}`)
        const bend = hasReverse ? 12 : 0
        const on = traversed.has(key)
        const live = key === lastEdge && !!active
        return (
          <path
            key={key}
            d={edgePath(a, b, bend)}
            fill="none"
            stroke={live ? 'var(--accent)' : on ? 'var(--ink-2)' : 'var(--line-strong)'}
            strokeWidth={live || on ? 1.6 : 1}
            strokeDasharray={e.conditional && !on ? '3 3' : undefined}
            className={live ? 'flow' : undefined}
            markerEnd={`url(#${live ? 'arrow-live' : on ? 'arrow-on' : 'arrow'})`}
          />
        )
      })}
      {nodes.map((id) => {
        const p = layout[id]
        if (!p) return null
        if (id === '__start__' || id === '__end__') {
          const on = (visits[id] ?? 0) > 0
          return (
            <g key={id}>
              <circle cx={p.x} cy={p.y} r={7} fill={on ? 'var(--ink-2)' : 'var(--raised)'} stroke="var(--line-strong)" />
              <text x={p.x} y={p.y + 22} textAnchor="middle" className="fill-[var(--ink-3)] font-mono text-[9.5px] uppercase tracking-wider">
                {id === '__start__' ? 'start' : 'end'}
              </text>
            </g>
          )
        }
        const isActive = active === id
        const n = visits[id] ?? 0
        const color = NODE_COLOR[id]
        return (
          <g key={id} transform={`translate(${p.x - NODE_W / 2},${p.y - 17})`}>
            {isActive && <rect x={-4} y={-4} width={NODE_W + 8} height={42} rx={10} fill="var(--accent-soft)" className="live-dot" />}
            <rect
              width={NODE_W}
              height={34}
              rx={7}
              fill={n ? 'var(--raised)' : 'var(--surface)'}
              stroke={isActive ? 'var(--accent)' : n ? 'var(--ink-3)' : 'var(--line)'}
              strokeWidth={isActive ? 1.6 : 1}
            />
            {color && <rect x={9} y={11} width={4} height={12} rx={1.5} fill={color} opacity={n || isActive ? 1 : 0.45} />}
            <text x={color ? 19 : 10} y={15} className={clsx('text-[12px] font-medium', n || isActive ? 'fill-[var(--ink)]' : 'fill-[var(--ink-3)]')}>
              {NODE_LABEL[id] ?? id}
            </text>
            <text x={color ? 19 : 10} y={27} className="fill-[var(--ink-3)] font-mono text-[9.5px]">
              {isActive && waiting && id === 'human_review' ? 'waiting for analyst' : NODE_SUB[id] ?? ''}
            </text>
            {n > 1 && (
              <g transform={`translate(${NODE_W - 16},-6)`}>
                <rect width={20} height={13} rx={6.5} fill="var(--surface)" stroke="var(--line-strong)" />
                <text x={10} y={9.5} textAnchor="middle" className="num fill-[var(--ink-2)] font-mono text-[9px]">
                  ×{n}
                </text>
              </g>
            )}
          </g>
        )
      })}
    </svg>
  )
}
