import clsx from 'clsx'
import { AGENT_COLOR, AGENT_LABEL, PIPELINE_LABEL, VERDICT_LABEL, label, providerOf, shortModel } from '../lib/format'

const SEV_LEVEL: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4, informational: 0 }
const SEV_VAR: Record<string, string> = {
  low: 'var(--sev-low)',
  medium: 'var(--sev-medium)',
  high: 'var(--sev-high)',
  critical: 'var(--sev-critical)',
  informational: 'var(--sev-low)',
}

/** Four-step meter glyph: the number of filled steps carries severity, so it never relies on colour alone. */
export function SeverityGlyph({ severity, size = 12 }: { severity?: string | null; size?: number }) {
  const level = SEV_LEVEL[severity ?? ''] ?? 0
  const color = SEV_VAR[severity ?? ''] ?? 'var(--ink-3)'
  const w = 2.5
  const gap = 1.5
  return (
    <svg width={4 * w + 3 * gap} height={size} viewBox={`0 0 ${4 * w + 3 * gap} ${size}`} aria-hidden="true">
      {[0, 1, 2, 3].map((i) => {
        const h = size * (0.4 + 0.2 * i)
        return (
          <rect
            key={i}
            x={i * (w + gap)}
            y={size - h}
            width={w}
            height={h}
            rx={1}
            fill={i < level ? color : 'var(--line-strong)'}
          />
        )
      })}
    </svg>
  )
}

export function Severity({ severity, className }: { severity?: string | null; className?: string }) {
  return (
    <span className={clsx('inline-flex items-center gap-1.5 text-sm capitalize text-ink', className)}>
      <SeverityGlyph severity={severity} />
      {severity ?? '–'}
    </span>
  )
}

const VERDICT_STYLE: Record<string, { color: string; glyph: 'full' | 'half' | 'ring' }> = {
  confirmed_incident: { color: 'var(--sev-critical)', glyph: 'full' },
  suspicious: { color: 'var(--sev-medium)', glyph: 'half' },
  false_positive: { color: 'var(--ink-3)', glyph: 'ring' },
}

export function VerdictGlyph({ verdict, size = 10 }: { verdict?: string | null; size?: number }) {
  const s = VERDICT_STYLE[verdict ?? '']
  const r = size / 2 - 1
  if (!s) return <svg width={size} height={size} />
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
      <circle cx={size / 2} cy={size / 2} r={r} fill={s.glyph === 'full' ? s.color : 'none'} stroke={s.color} strokeWidth={1.5} />
      {s.glyph === 'half' && <path d={`M${size / 2} ${size / 2 - r} A${r} ${r} 0 0 1 ${size / 2} ${size / 2 + r} Z`} fill={s.color} />}
    </svg>
  )
}

export function VerdictBadge({ verdict, size = 'md' }: { verdict?: string | null; size?: 'sm' | 'md' | 'lg' }) {
  if (!verdict) return <span className="text-sm text-ink-3">–</span>
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1.5 whitespace-nowrap font-medium text-ink',
        size === 'sm' && 'text-xs',
        size === 'md' && 'text-sm',
        size === 'lg' && 'text-lg',
      )}
    >
      <VerdictGlyph verdict={verdict} size={size === 'lg' ? 14 : 10} />
      {label(VERDICT_LABEL, verdict)}
    </span>
  )
}

const STATUS: Record<string, { label: string; color: string; live?: boolean }> = {
  new: { label: 'New', color: 'var(--ink-2)' },
  investigating: { label: 'Investigating', color: 'var(--accent)', live: true },
  awaiting_approval: { label: 'Needs approval', color: 'var(--sev-medium)' },
  closed: { label: 'Closed', color: 'var(--ink-3)' },
  queued: { label: 'Queued', color: 'var(--ink-3)', live: true },
  running: { label: 'Running', color: 'var(--accent)', live: true },
  resuming: { label: 'Resuming', color: 'var(--accent)', live: true },
  completed: { label: 'Completed', color: 'var(--ok)' },
  failed: { label: 'Failed', color: 'var(--bad)' },
  paused: { label: 'Paused', color: 'var(--sev-medium)' },
  cancelled: { label: 'Cancelled', color: 'var(--ink-3)' },
  done: { label: 'Done', color: 'var(--ok)' },
  pending: { label: 'Pending', color: 'var(--ink-3)' },
}

export function StatusBadge({ status }: { status?: string | null }) {
  const s = STATUS[status ?? ''] ?? { label: status ?? '–', color: 'var(--ink-3)' }
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-sm text-ink-2">
      <span className={clsx('h-1.5 w-1.5 rounded-full', s.live && 'live-dot')} style={{ background: s.color }} />
      {s.label}
    </span>
  )
}

export function AgentKey({ agent, className }: { agent?: string | null; className?: string }) {
  const color = AGENT_COLOR[agent ?? ''] ?? 'var(--ink-3)'
  return (
    <span className={clsx('inline-flex items-center gap-1.5 whitespace-nowrap text-sm text-ink', className)}>
      <span className="h-2 w-2 rounded-[2px]" style={{ background: color }} />
      {label(AGENT_LABEL, agent)}
    </span>
  )
}

export function PipelineTag({ pipeline }: { pipeline?: string | null }) {
  return (
    <span className="inline-flex h-5 items-center whitespace-nowrap rounded border border-line px-1.5 text-xs text-ink-2">
      {label(PIPELINE_LABEL, pipeline)}
    </span>
  )
}

export function ModelTag({ spec, className }: { spec?: string | null; className?: string }) {
  if (!spec) return null
  return (
    <span
      title={spec}
      className={clsx('inline-flex h-5 items-center gap-1 whitespace-nowrap rounded border border-line px-1.5 font-mono text-2xs text-ink-2', className)}
    >
      <span className="text-ink-3">{providerOf(spec)}</span>
      {shortModel(spec)}
    </span>
  )
}

export function Tag({ children, tone = 'neutral', className }: { children: React.ReactNode; tone?: 'neutral' | 'accent' | 'bad' | 'warn'; className?: string }) {
  return (
    <span
      className={clsx(
        'inline-flex h-5 items-center whitespace-nowrap rounded px-1.5 font-mono text-2xs',
        tone === 'neutral' && 'border border-line text-ink-2',
        tone === 'accent' && 'bg-accent-soft text-accent',
        tone === 'bad' && 'bg-bad/10 text-bad',
        tone === 'warn' && 'bg-warn/10 text-warn',
        className,
      )}
    >
      {children}
    </span>
  )
}

export function Confidence({ value }: { value?: number | null }) {
  if (value === undefined || value === null) return <span className="text-ink-3">–</span>
  return <span className="num font-mono text-xs text-ink-2">{Math.round(value * 100)}%</span>
}
