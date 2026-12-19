import { useEffect, useRef, useState, type ReactNode } from 'react'
import { compact, pct } from '../lib/format'

/* Charts follow one spec: thin marks (<=24px bars, 4px rounded data-end, square at the baseline),
   2px surface gaps between touching fills, 2px surface rings on dots, hairline solid grid, text in
   ink tokens (never the series colour), a legend for >=2 series and a tooltip on every mark. */

export function useWidth<T extends HTMLElement>(): [React.RefObject<T>, number] {
  const ref = useRef<T>(null)
  const [w, setW] = useState(0)
  useEffect(() => {
    if (!ref.current) return
    const ro = new ResizeObserver(([e]) => setW(Math.floor(e.contentRect.width)))
    ro.observe(ref.current)
    return () => ro.disconnect()
  }, [])
  return [ref, w]
}

function niceMax(v: number): number {
  if (v <= 0) return 1
  const p = Math.pow(10, Math.floor(Math.log10(v)))
  const n = v / p
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10) * p
}

function ticks(max: number, count = 4): number[] {
  const step = max / count
  return Array.from({ length: count + 1 }, (_, i) => i * step)
}

/** Path for a bar with a rounded data-end (top) and a square base. */
function barPath(x: number, y: number, w: number, h: number, r = 4, roundTop = true): string {
  if (h <= 0) return ''
  const rr = roundTop ? Math.min(r, h, w / 2) : 0
  return `M${x},${y + h} V${y + rr} Q${x},${y} ${x + rr},${y} H${x + w - rr} Q${x + w},${y} ${x + w},${y + rr} V${y + h} Z`
}

function hbarPath(x: number, y: number, w: number, h: number, r = 4): string {
  if (w <= 0) return ''
  const rr = Math.min(r, w, h / 2)
  return `M${x},${y} H${x + w - rr} Q${x + w},${y} ${x + w},${y + rr} V${y + h - rr} Q${x + w},${y + h} ${x + w - rr},${y + h} H${x} Z`
}

export function Legend({ items }: { items: { label: string; color: string; shape?: 'rect' | 'line' | 'dot' }[] }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
      {items.map((it) => (
        <span key={it.label} className="inline-flex items-center gap-1.5 text-xs text-ink-2">
          {it.shape === 'line' ? (
            <span className="h-0.5 w-3 rounded" style={{ background: it.color }} />
          ) : it.shape === 'dot' ? (
            <span className="h-2 w-2 rounded-full" style={{ background: it.color }} />
          ) : (
            <span className="h-2.5 w-2.5 rounded-[2px]" style={{ background: it.color }} />
          )}
          {it.label}
        </span>
      ))}
    </div>
  )
}

function Tip({ x, y, width, children }: { x: number; y: number; width: number; children: ReactNode }) {
  const left = Math.min(Math.max(8, x + 14), Math.max(8, width - 220))
  return (
    <div
      role="tooltip"
      className="pointer-events-none absolute z-10 min-w-[140px] max-w-[260px] rounded-md border border-line bg-surface px-3 py-2 shadow-pop"
      style={{ left, top: Math.max(0, y - 10) }}
    >
      {children}
    </div>
  )
}

export function TipRow({ color, label, value }: { color?: string; label: string; value: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 py-0.5">
      <span className="flex items-center gap-1.5 text-xs text-ink-2">
        {color && <span className="h-0.5 w-3 rounded" style={{ background: color }} />}
        {label}
      </span>
      <span className="num text-sm font-semibold text-ink">{value}</span>
    </div>
  )
}

/* ---------------------------------------------------------------------------------------------- */

export interface StackSeries {
  key: string
  label: string
  color: string
}

export function StackedColumns({
  data,
  series,
  xKey,
  xFormat = (v) => String(v),
  height = 180,
  xTickEvery = 1,
  tipTitle,
}: {
  data: Record<string, any>[]
  series: StackSeries[]
  xKey: string
  xFormat?: (v: any) => string
  height?: number
  xTickEvery?: number
  tipTitle?: (d: Record<string, any>) => string
}) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const [hover, setHover] = useState<{ i: number; x: number; y: number } | null>(null)
  const padL = 36
  const padB = 22
  const plotH = height - padB - 6
  const totals = data.map((d) => series.reduce((s, k) => s + (Number(d[k.key]) || 0), 0))
  const max = niceMax(Math.max(1, ...totals))
  const plotW = Math.max(0, width - padL - 4)
  const band = data.length ? plotW / data.length : 0
  const bw = Math.min(24, Math.max(2, band * 0.62))
  const y = (v: number) => (v / max) * plotH
  return (
    <div ref={ref} className="relative w-full" style={{ height }}>
      {width > 0 && (
        <svg width={width} height={height} className="block" role="img" aria-label="Stacked column chart">
          {ticks(max).map((t) => (
            <g key={t}>
              <line x1={padL} x2={width} y1={6 + plotH - y(t)} y2={6 + plotH - y(t)} stroke={t === 0 ? 'var(--axis)' : 'var(--grid)'} />
              <text x={padL - 8} y={6 + plotH - y(t) + 3.5} textAnchor="end" className="num fill-[var(--ink-3)] font-mono text-[10px]">
                {compact(t)}
              </text>
            </g>
          ))}
          {data.map((d, i) => {
            const x = padL + i * band + (band - bw) / 2
            let acc = 0
            const segs = series.filter((s) => (Number(d[s.key]) || 0) > 0)
            return (
              <g
                key={i}
                onPointerMove={(e) => {
                  const r = (e.currentTarget.ownerSVGElement as SVGSVGElement).getBoundingClientRect()
                  setHover({ i, x: e.clientX - r.left, y: e.clientY - r.top })
                }}
                onPointerLeave={() => setHover(null)}
                opacity={hover && hover.i !== i ? 0.55 : 1}
              >
                <rect x={padL + i * band} y={0} width={band} height={height - padB} fill="transparent" />
                {segs.map((s, j) => {
                  const v = Number(d[s.key]) || 0
                  const h = y(v)
                  const top = 6 + plotH - acc - h
                  acc += h
                  const isTop = j === segs.length - 1
                  // 2px surface gap between stacked segments
                  const gap = j > 0 ? 2 : 0
                  return <path key={s.key} d={barPath(x, top, bw, Math.max(0, h - gap), 4, isTop)} fill={s.color} />
                })}
              </g>
            )
          })}
          {data.map((d, i) =>
            i % xTickEvery === 0 ? (
              <text key={i} x={padL + i * band + band / 2} y={height - 6} textAnchor="middle" className="fill-[var(--ink-3)] font-mono text-[10px]">
                {xFormat(d[xKey])}
              </text>
            ) : null,
          )}
        </svg>
      )}
      {hover && data[hover.i] && (
        <Tip x={hover.x} y={hover.y} width={width}>
          <div className="mb-1 text-xs font-medium text-ink">{tipTitle ? tipTitle(data[hover.i]) : xFormat(data[hover.i][xKey])}</div>
          {series
            .slice()
            .reverse()
            .map((s) => (
              <TipRow key={s.key} color={s.color} label={s.label} value={compact(Number(data[hover.i][s.key]) || 0)} />
            ))}
          <div className="mt-1 border-t border-line pt-1">
            <TipRow label="Total" value={compact(totals[hover.i])} />
          </div>
        </Tip>
      )}
    </div>
  )
}

/* ---------------------------------------------------------------------------------------------- */

export function HBars({
  rows,
  format = (v) => compact(v),
  max,
  color = 'var(--s1)',
}: {
  rows: { label: string; value: number; color?: string; sub?: string }[]
  format?: (v: number) => string
  max?: number
  color?: string
}) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const labelW = Math.min(170, Math.max(90, width * 0.32))
  const valueW = 52
  const m = max ?? Math.max(1e-9, ...rows.map((r) => r.value))
  const barMax = Math.max(0, width - labelW - valueW - 8)
  const rowH = 26
  const [hover, setHover] = useState<number | null>(null)
  return (
    <div ref={ref} className="w-full">
      {width > 0 && (
        <svg width={width} height={rows.length * rowH} role="img" aria-label="Bar chart">
          <line x1={labelW} x2={labelW} y1={0} y2={rows.length * rowH} stroke="var(--axis)" />
          {rows.map((r, i) => {
            const w = (r.value / m) * barMax
            return (
              <g key={r.label} onPointerEnter={() => setHover(i)} onPointerLeave={() => setHover(null)}>
                <rect x={0} y={i * rowH} width={width} height={rowH} fill={hover === i ? 'var(--raised)' : 'transparent'} />
                <text x={labelW - 10} y={i * rowH + rowH / 2 + 4} textAnchor="end" className="fill-[var(--ink-2)] text-[11.5px]">
                  {r.label.length > 26 ? r.label.slice(0, 25) + '…' : r.label}
                </text>
                <path d={hbarPath(labelW, i * rowH + (rowH - 12) / 2, Math.max(r.value > 0 ? 2 : 0, w), 12)} fill={r.color ?? color} />
                <text x={labelW + Math.max(2, w) + 8} y={i * rowH + rowH / 2 + 4} className="num fill-[var(--ink)] font-mono text-[11px]">
                  {format(r.value)}
                </text>
                <title>{`${r.label}: ${format(r.value)}${r.sub ? ` · ${r.sub}` : ''}`}</title>
              </g>
            )
          })}
        </svg>
      )}
    </div>
  )
}

/* ---------------------------------------------------------------------------------------------- */

/** Point estimate with a 95% interval on a 0-100% axis, one row per arm. */
export function IntervalChart({
  rows,
}: {
  rows: { label: string; mean: number | null; lo: number | null; hi: number | null; color: string; n?: number }[]
}) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const [hover, setHover] = useState<number | null>(null)
  const labelW = Math.min(210, Math.max(120, width * 0.34))
  const valueW = 58
  const plotW = Math.max(0, width - labelW - valueW)
  const rowH = 34
  const h = rows.length * rowH + 24
  const x = (v: number) => labelW + v * plotW
  return (
    <div ref={ref} className="w-full">
      {width > 0 && (
        <svg width={width} height={h} role="img" aria-label="Accuracy with 95% confidence intervals">
          {[0, 0.25, 0.5, 0.75, 1].map((t) => (
            <g key={t}>
              <line x1={x(t)} x2={x(t)} y1={0} y2={rows.length * rowH} stroke={t === 0 ? 'var(--axis)' : 'var(--grid)'} />
              <text x={x(t)} y={h - 6} textAnchor="middle" className="num fill-[var(--ink-3)] font-mono text-[10px]">
                {pct(t)}
              </text>
            </g>
          ))}
          {rows.map((r, i) => {
            const cy = i * rowH + rowH / 2
            const ok = r.mean !== null
            return (
              <g key={r.label} onPointerEnter={() => setHover(i)} onPointerLeave={() => setHover(null)}>
                <rect x={0} y={i * rowH} width={width} height={rowH} fill={hover === i ? 'var(--raised)' : 'transparent'} />
                <text x={labelW - 12} y={cy + 4} textAnchor="end" className="fill-[var(--ink)] text-[12px]">
                  {r.label.length > 30 ? r.label.slice(0, 29) + '…' : r.label}
                </text>
                {ok && r.lo !== null && r.hi !== null && (
                  <>
                    <line x1={x(r.lo)} x2={x(r.hi)} y1={cy} y2={cy} stroke={r.color} strokeWidth={2} strokeLinecap="round" />
                    <line x1={x(r.lo)} x2={x(r.lo)} y1={cy - 5} y2={cy + 5} stroke={r.color} strokeWidth={2} strokeLinecap="round" />
                    <line x1={x(r.hi)} x2={x(r.hi)} y1={cy - 5} y2={cy + 5} stroke={r.color} strokeWidth={2} strokeLinecap="round" />
                  </>
                )}
                {ok && <circle cx={x(r.mean!)} cy={cy} r={5} fill={r.color} stroke="var(--surface)" strokeWidth={2} />}
                <text x={width - 4} y={cy + 4} textAnchor="end" className="num fill-[var(--ink)] font-mono text-[11.5px] font-medium">
                  {ok ? pct(r.mean, 1) : '–'}
                </text>
                <title>{`${r.label}: ${ok ? pct(r.mean, 1) : '–'}  95% CI ${pct(r.lo, 1)}–${pct(r.hi, 1)}${r.n ? `, n=${r.n}` : ''}`}</title>
              </g>
            )
          })}
        </svg>
      )}
    </div>
  )
}

/* ---------------------------------------------------------------------------------------------- */

export function Scatter({
  points,
  xLabel,
  yLabel,
  xFormat = (v) => compact(v),
  yFormat = (v) => pct(v),
  height = 240,
  yMax = 1,
}: {
  points: { label: string; x: number; y: number; color: string }[]
  xLabel: string
  yLabel: string
  xFormat?: (v: number) => string
  yFormat?: (v: number) => string
  height?: number
  yMax?: number
}) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const [hover, setHover] = useState<number | null>(null)
  const padL = 44
  const padB = 34
  const padR = 16
  const padT = 10
  const xMax = niceMax(Math.max(1, ...points.map((p) => p.x)) * 1.1)
  const plotW = Math.max(0, width - padL - padR)
  const plotH = height - padT - padB
  const sx = (v: number) => padL + (v / xMax) * plotW
  const sy = (v: number) => padT + plotH - (v / yMax) * plotH
  return (
    <div ref={ref} className="relative w-full" style={{ height }}>
      {width > 0 && (
        <svg width={width} height={height} role="img" aria-label={`${yLabel} against ${xLabel}`}>
          {ticks(yMax).map((t) => (
            <g key={`y${t}`}>
              <line x1={padL} x2={width - padR} y1={sy(t)} y2={sy(t)} stroke={t === 0 ? 'var(--axis)' : 'var(--grid)'} />
              <text x={padL - 8} y={sy(t) + 3.5} textAnchor="end" className="num fill-[var(--ink-3)] font-mono text-[10px]">
                {yFormat(t)}
              </text>
            </g>
          ))}
          {ticks(xMax).map((t) => (
            <text key={`x${t}`} x={sx(t)} y={padT + plotH + 14} textAnchor="middle" className="num fill-[var(--ink-3)] font-mono text-[10px]">
              {xFormat(t)}
            </text>
          ))}
          <text x={padL + plotW / 2} y={height - 4} textAnchor="middle" className="fill-[var(--ink-3)] text-[11px]">
            {xLabel}
          </text>
          {points.map((p, i) => (
            <g key={p.label} onPointerEnter={() => setHover(i)} onPointerLeave={() => setHover(null)}>
              <circle cx={sx(p.x)} cy={sy(p.y)} r={14} fill="transparent" />
              <circle cx={sx(p.x)} cy={sy(p.y)} r={hover === i ? 6 : 5} fill={p.color} stroke="var(--surface)" strokeWidth={2} />
              <text
                x={sx(p.x) + (sx(p.x) > width - 140 ? -10 : 10)}
                y={sy(p.y) - 8}
                textAnchor={sx(p.x) > width - 140 ? 'end' : 'start'}
                className="fill-[var(--ink-2)] text-[11px]"
              >
                {p.label}
              </text>
            </g>
          ))}
        </svg>
      )}
      {hover !== null && points[hover] && (
        <Tip x={sx(points[hover].x)} y={sy(points[hover].y)} width={width}>
          <div className="mb-1 text-xs font-medium text-ink">{points[hover].label}</div>
          <TipRow label={yLabel} value={yFormat(points[hover].y)} />
          <TipRow label={xLabel} value={xFormat(points[hover].x)} />
        </Tip>
      )}
    </div>
  )
}

/* ---------------------------------------------------------------------------------------------- */

/** Confusion matrix as a single-hue sequential heat table (rows = truth, columns = prediction). */
export function Confusion({ matrix, labels, names }: { matrix: Record<string, Record<string, number>>; labels: string[]; names: Record<string, string> }) {
  const max = Math.max(1, ...labels.flatMap((t) => labels.map((p) => matrix[t]?.[p] ?? 0)))
  return (
    <table className="w-full table-fixed border-separate" style={{ borderSpacing: 2 }}>
      <thead>
        <tr>
          <th className="w-[38%]" />
          {labels.map((p) => (
            <th key={p} className="pb-1 text-center text-2xs font-normal text-ink-3">
              {names[p]}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {labels.map((t) => (
          <tr key={t}>
            <td className="pr-2 text-right text-xs text-ink-2">{names[t]}</td>
            {labels.map((p) => {
              const v = matrix[t]?.[p] ?? 0
              const k = v / max
              return (
                <td
                  key={p}
                  title={`Truth ${names[t]}, predicted ${names[p]}: ${v}`}
                  className="num h-9 rounded-[4px] text-center font-mono text-sm"
                  style={{
                    background: v ? `color-mix(in oklab, var(--s1) ${Math.round(18 + k * 72)}%, var(--surface))` : 'var(--raised)',
                    color: k > 0.55 ? '#ffffff' : 'var(--ink)',
                    boxShadow: t === p ? 'inset 0 0 0 1px var(--line-strong)' : undefined,
                  }}
                >
                  {v}
                </td>
              )
            })}
          </tr>
        ))}
      </tbody>
    </table>
  )
}

/* ---------------------------------------------------------------------------------------------- */

export function Reliability({ bins, color = 'var(--s1)', height = 200 }: { bins: { lo: number; hi: number; n: number; confidence: number | null; accuracy: number | null }[]; color?: string; height?: number }) {
  const [ref, width] = useWidth<HTMLDivElement>()
  const pad = 34
  const size = Math.max(0, Math.min(width, height) - pad - 8)
  const s = (v: number) => v * size
  const pts = bins.filter((b) => b.n > 0 && b.confidence !== null && b.accuracy !== null)
  return (
    <div ref={ref} className="w-full" style={{ height }}>
      {width > 0 && (
        <svg width={width} height={height} role="img" aria-label="Reliability diagram">
          <g transform={`translate(${pad},8)`}>
            {[0, 0.5, 1].map((t) => (
              <g key={t}>
                <line x1={0} x2={size} y1={size - s(t)} y2={size - s(t)} stroke={t === 0 ? 'var(--axis)' : 'var(--grid)'} />
                <text x={-6} y={size - s(t) + 3.5} textAnchor="end" className="fill-[var(--ink-3)] font-mono text-[10px]">
                  {pct(t)}
                </text>
                <text x={s(t)} y={size + 14} textAnchor="middle" className="fill-[var(--ink-3)] font-mono text-[10px]">
                  {pct(t)}
                </text>
              </g>
            ))}
            <line x1={0} y1={size} x2={size} y2={0} stroke="var(--axis)" />
            {pts.length > 1 && (
              <polyline
                points={pts.map((b) => `${s(b.confidence!)},${size - s(b.accuracy!)}`).join(' ')}
                fill="none"
                stroke={color}
                strokeWidth={2}
                strokeLinejoin="round"
              />
            )}
            {pts.map((b) => (
              <circle key={b.lo} cx={s(b.confidence!)} cy={size - s(b.accuracy!)} r={4 + Math.min(4, b.n / 4)} fill={color} stroke="var(--surface)" strokeWidth={2}>
                <title>{`Confidence ${pct(b.confidence)}, accuracy ${pct(b.accuracy)}, n=${b.n}`}</title>
              </circle>
            ))}
          </g>
          <text x={pad + size + 12} y={20} className="fill-[var(--ink-3)] text-[11px]">
            Diagonal = perfectly calibrated
          </text>
          <text x={pad + size + 12} y={36} className="fill-[var(--ink-3)] text-[11px]">
            x: stated confidence · y: accuracy
          </text>
        </svg>
      )}
    </div>
  )
}
