import { ArrowRight } from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Confidence, ModelTag, Severity, StatusBadge, VerdictBadge } from '../components/badges'
import { HBars, Legend, StackedColumns } from '../components/charts'
import { Loading, PageHeader, Panel } from '../components/ui'
import { api } from '../lib/api'
import { VERDICT_LABEL, compact, duration, fmtTs, label, pct, relTime, shortModel } from '../lib/format'
import type { AlertRow } from '../lib/types'

const SEV_SERIES = [
  { key: 'low', label: 'Low', color: 'var(--sev-low)' },
  { key: 'medium', label: 'Medium', color: 'var(--sev-medium)' },
  { key: 'high', label: 'High', color: 'var(--sev-high)' },
  { key: 'critical', label: 'Critical', color: 'var(--sev-critical)' },
]
const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 }

export function OverviewPage() {
  const nav = useNavigate()
  const ov = useQuery({ queryKey: ['overview'], queryFn: () => api.get('/api/overview'), refetchInterval: 10000 })
  const alerts = useQuery({ queryKey: ['alerts', {}], queryFn: () => api.get('/api/alerts') })
  if (!ov.data) return <Loading />
  const o = ov.data
  const open: AlertRow[] = (alerts.data?.alerts ?? [])
    .filter((a: AlertRow) => a.status === 'new' || a.status === 'awaiting_approval')
    .sort((a: AlertRow, b: AlertRow) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || b.first_seen.localeCompare(a.first_seen))
  const newCount = o.alerts.by_status?.new ?? 0
  const verdicts = o.investigations.verdicts ?? {}

  return (
    <div>
      <PageHeader
        eyebrow="Security operations · telemetry week 30 Nov – 6 Dec 2026"
        title="Overview"
        description="Sigma rules turn raw telemetry into alerts; the agent team investigates each one, verifies its own citations and asks an analyst before anything disruptive happens."
      />

      <div className="panel mb-4 grid grid-cols-1 divide-y divide-line md:grid-cols-[1.3fr_repeat(4,1fr)] md:divide-x md:divide-y-0">
        <div className="px-5 py-4">
          <div className="eyebrow">Alerts awaiting triage</div>
          <div className="mt-1 flex items-baseline gap-3">
            <span className="text-hero font-semibold tracking-[-0.03em] text-ink">{newCount}</span>
            <span className="text-sm text-ink-3">of {o.alerts.total} raised this week</span>
          </div>
          <Link to="/alerts" className="mt-1 inline-flex items-center gap-1 text-xs text-accent hover:underline">
            Open the queue <ArrowRight size={12} />
          </Link>
        </div>
        <Kpi label="Needs approval" value={o.investigations.awaiting_approval} sub="paused at the HITL interrupt" link="/approvals" />
        <Kpi label="Investigations" value={o.investigations.completed} sub={`${o.investigations.running} running · ${o.investigations.failed} failed`} />
        <Kpi label="Mean time to verdict" value={o.investigations.mean_duration_s ? duration(o.investigations.mean_duration_s * 1000) : '–'} sub="alert to verified report" />
        <Kpi label="LLM tokens" value={compact(o.investigations.tokens)} sub={`${compact(o.investigations.tool_calls)} tool calls`} />
      </div>

      <div className="mb-4 grid gap-4 lg:grid-cols-[2fr_1fr]">
        <Panel title="Alerts by day" eyebrow="Detections grouped into alerts, by severity" actions={<Legend items={SEV_SERIES.slice().reverse()} />}>
          <StackedColumns
            data={o.alerts.per_day}
            series={SEV_SERIES}
            xKey="day"
            xFormat={(d: string) => {
              const dt = new Date(d + 'T00:00:00Z')
              return dt.toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', timeZone: 'UTC' })
            }}
            height={200}
          />
        </Panel>
        <Panel title="Agent verdicts" eyebrow="Completed investigations">
          {o.investigations.completed ? (
            <HBars
              rows={['confirmed_incident', 'suspicious', 'false_positive'].map((v) => ({
                label: label(VERDICT_LABEL, v),
                value: verdicts[v] ?? 0,
                color: v === 'confirmed_incident' ? 'var(--sev-critical)' : v === 'suspicious' ? 'var(--sev-medium)' : 'var(--ink-3)',
              }))}
            />
          ) : (
            <div className="py-6 text-sm text-ink-3">No investigations yet. Open an alert and start one.</div>
          )}
          {o.by_model.length > 0 && (
            <div className="mt-4 border-t border-line pt-3">
              <div className="eyebrow mb-2">Tokens by model</div>
              <HBars rows={o.by_model.slice(0, 5).map((m: any) => ({ label: shortModel(m.model), value: m.tokens, sub: `${m.investigations} investigations` }))} color="var(--s1)" />
            </div>
          )}
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
        <Panel title="Triage queue" eyebrow="Open alerts, most severe first" flush actions={<Link to="/alerts" className="text-xs text-ink-3 hover:text-ink">All alerts →</Link>}>
          <table className="w-full table-fixed">
            <thead className="table-head">
              <tr>
                <th className="w-[96px]">Severity</th>
                <th>Alert</th>
                <th className="w-[124px]">First seen</th>
                <th className="w-[130px]">Status</th>
              </tr>
            </thead>
            <tbody>
              {open.slice(0, 9).map((a) => (
                <tr key={a.id} className="row cursor-pointer" onClick={() => nav(`/alerts/${a.id}`)}>
                  <td className="px-3 py-2">
                    <Severity severity={a.severity} />
                  </td>
                  <td className="truncate px-3 py-2">
                    <span className="mr-2 font-mono text-2xs text-ink-3">{a.id}</span>
                    <span className="text-sm text-ink">{a.title}</span>
                  </td>
                  <td className="num px-3 py-2 font-mono text-xs text-ink-2">{fmtTs(a.first_seen)}</td>
                  <td className="px-3 py-2">
                    <StatusBadge status={a.status} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
        <Panel title="Recent agent activity" flush>
          {o.recent.length === 0 && <div className="px-4 py-6 text-sm text-ink-3">Nothing yet.</div>}
          <ul className="divide-y divide-line">
            {o.recent.map((i: any) => (
              <li key={i.id}>
                <Link to={`/investigations/${i.id}`} className="block px-4 py-2.5 hover:bg-raised">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-sm text-ink">{i.alert_title}</span>
                    <span className="shrink-0 text-2xs text-ink-3">{relTime(i.created_at)}</span>
                  </div>
                  <div className="mt-1 flex items-center gap-2">
                    {i.verdict ? <VerdictBadge verdict={i.verdict} size="sm" /> : <StatusBadge status={i.status} />}
                    <Confidence value={i.confidence} />
                    <ModelTag spec={i.primary_model} className="ml-auto" />
                  </div>
                </Link>
              </li>
            ))}
          </ul>
          {o.investigations.mean_confidence !== null && (
            <div className="border-t border-line px-4 py-2 text-2xs text-ink-3">Mean hybrid confidence {pct(o.investigations.mean_confidence)}</div>
          )}
        </Panel>
      </div>
    </div>
  )
}

function Kpi({ label, value, sub, link }: { label: string; value: React.ReactNode; sub?: string; link?: string }) {
  const body = (
    <>
      <div className="eyebrow">{label}</div>
      <div className="mt-1.5 text-2xl font-semibold tracking-[-0.015em] text-ink">{value}</div>
      {sub && <div className="mt-0.5 text-xs text-ink-3">{sub}</div>}
    </>
  )
  return link ? (
    <Link to={link} className="block px-5 py-4 hover:bg-raised">
      {body}
    </Link>
  ) : (
    <div className="px-5 py-4">{body}</div>
  )
}
