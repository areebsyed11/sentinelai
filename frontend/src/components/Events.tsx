import clsx from 'clsx'
import { useMemo, useState } from 'react'
import { fmtTs } from '../lib/format'
import type { EventRec } from '../lib/types'
import { useWidth } from './charts'
import { useEvidence } from './Evidence'

export const SOURCE_LABEL: Record<string, string> = {
  auth: 'Windows auth',
  idp: 'Entra ID',
  cloud: 'M365 audit',
  email: 'Mail gateway',
  endpoint: 'Endpoint',
  network: 'Network',
}

function principal(e: EventRec): string {
  const u = e.user && e.user !== '-' ? e.user : ''
  const h = e.host && e.host !== '-' ? e.host : ''
  return [u, h].filter(Boolean).join(' @ ')
}

export function EventTable({
  events,
  highlight = [],
  dense = false,
  compact = false,
}: {
  events: EventRec[]
  highlight?: string[]
  dense?: boolean
  /** For narrow panels: source and principal fold under the action so the message keeps its width. */
  compact?: boolean
}) {
  const { open } = useEvidence()
  const hl = useMemo(() => new Set(highlight), [highlight])
  const py = dense ? 'py-1' : 'py-1.5'
  return (
    <table className="w-full table-fixed text-left">
      <thead className="table-head">
        <tr>
          <th className="w-[132px]">Time (UTC)</th>
          {compact ? (
            <th className="w-[210px]">Event</th>
          ) : (
            <>
              <th className="w-[104px]">Source</th>
              <th className="w-[168px]">Action</th>
              <th className="w-[200px]">Principal</th>
            </>
          )}
          <th>Message</th>
          <th className="w-[96px] text-right">ID</th>
        </tr>
      </thead>
      <tbody>
        {events.map((e) => (
          <tr key={e.event_id} className={clsx('row cursor-pointer', hl.has(e.event_id) && 'bg-accent-soft')} onClick={() => open(e.event_id)}>
            <td className={clsx('num whitespace-nowrap px-3 align-top font-mono text-xs text-ink-2', py)}>{fmtTs(e.timestamp, true)}</td>
            {compact ? (
              <td className={clsx('px-3 align-top', py)}>
                <div className="truncate font-mono text-xs text-ink">{e.event_action}</div>
                <div className="truncate text-2xs text-ink-3">
                  {SOURCE_LABEL[e.source] ?? e.source}
                  {principal(e) && ` · ${principal(e)}`}
                </div>
              </td>
            ) : (
              <>
                <td className={clsx('px-3 text-xs text-ink-2', py)}>{SOURCE_LABEL[e.source] ?? e.source}</td>
                <td className={clsx('truncate px-3 font-mono text-xs text-ink', py)}>{e.event_action}</td>
                <td className={clsx('truncate px-3 text-xs text-ink-2', py)}>{principal(e)}</td>
              </>
            )}
            <td className={clsx('px-3 text-xs text-ink-2', py, compact ? 'align-top' : 'truncate')} title={e.message}>
              {compact ? <span className="line-clamp-2 break-words">{e.message}</span> : e.message}
            </td>
            <td className={clsx('px-3 text-right align-top font-mono text-2xs text-ink-3', py)}>{e.event_id}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

/** Event timeline in swimlanes by telemetry source; highlighted events are the alert's triggers. */
export function Swimlanes({ events, highlight = [], height }: { events: EventRec[]; highlight?: string[]; height?: number }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const { open } = useEvidence()
  const [hover, setHover] = useState<EventRec | null>(null)
  const hl = useMemo(() => new Set(highlight), [highlight])
  const lanes = useMemo(() => Array.from(new Set(events.map((e) => e.source))).sort(), [events])
  if (!events.length) return null
  const times = events.map((e) => new Date(e.timestamp).getTime())
  // pad the domain so a lone event (or a burst) sits inside the plot rather than on its edge
  const lo = Math.min(...times)
  const hi = Math.max(...times)
  const pad = Math.max((hi - lo) * 0.06, hi - lo < 10 * 60e3 ? (10 * 60e3 - (hi - lo)) / 2 : 0)
  const t0 = lo - pad
  const t1 = hi + pad
  const labelW = 96
  const laneH = 28
  const h = height ?? lanes.length * laneH + 24
  const plotW = Math.max(0, width - labelW - 16)
  const x = (t: number) => labelW + ((t - t0) / (t1 - t0)) * plotW
  const span = t1 - t0
  const step = span > 6 * 3600e3 ? 3600e3 : span > 3600e3 ? 15 * 60e3 : span > 15 * 60e3 ? 5 * 60e3 : 60e3
  const first = Math.ceil(t0 / step) * step
  return (
    <div ref={ref} className="relative w-full">
      {width > 0 && (
        <svg width={width} height={h} role="img" aria-label="Event timeline by source">
          {Array.from({ length: Math.floor((t1 - first) / step) + 1 }, (_, i) => first + i * step).map((t) => (
            <g key={t}>
              <line x1={x(t)} x2={x(t)} y1={0} y2={lanes.length * laneH} stroke="var(--grid)" />
              <text x={x(t)} y={h - 6} textAnchor="middle" className="num fill-[var(--ink-3)] font-mono text-[10px]">
                {new Date(t).toISOString().slice(11, 16)}
              </text>
            </g>
          ))}
          {lanes.map((lane, li) => (
            <g key={lane}>
              <line x1={labelW} x2={width - 8} y1={li * laneH + laneH / 2} y2={li * laneH + laneH / 2} stroke="var(--line)" />
              <text x={0} y={li * laneH + laneH / 2 + 4} className="fill-[var(--ink-2)] text-[11px]">
                {SOURCE_LABEL[lane] ?? lane}
              </text>
            </g>
          ))}
          {events.map((e) => {
            const li = lanes.indexOf(e.source)
            const on = hl.has(e.event_id)
            const cx = x(new Date(e.timestamp).getTime())
            const cy = li * laneH + laneH / 2
            return (
              <g key={e.event_id} className="cursor-pointer" onClick={() => open(e.event_id)} onPointerEnter={() => setHover(e)} onPointerLeave={() => setHover(null)}>
                <circle cx={cx} cy={cy} r={11} fill="transparent" />
                <circle cx={cx} cy={cy} r={on ? 4.5 : 3.5} fill={on ? 'var(--accent)' : 'var(--ink-3)'} stroke="var(--surface)" strokeWidth={2} />
              </g>
            )
          })}
        </svg>
      )}
      {hover && (
        <div className="pointer-events-none absolute right-2 top-0 max-w-[60%] rounded-md border border-line bg-surface px-3 py-2 shadow-pop">
          <div className="font-mono text-2xs text-ink-3">
            {hover.event_id} · {fmtTs(hover.timestamp, true)}
          </div>
          <div className="mt-0.5 text-xs text-ink">{hover.message}</div>
        </div>
      )}
    </div>
  )
}
