import { Play } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Confidence, ModelTag, PipelineTag, Severity, StatusBadge, Tag, VerdictBadge } from '../components/badges'
import { EventTable, Swimlanes } from '../components/Events'
import { Cite } from '../components/Evidence'
import { Button, ErrorNote, Loading, Panel, Segmented, Select } from '../components/ui'
import { api } from '../lib/api'
import { CATEGORY_LABEL, PIPELINE_LABEL, fmtTs, label, relTime, shortModel } from '../lib/format'
import type { AlertDetail, EventRec } from '../lib/types'

export function AlertDetailPage() {
  const { id } = useParams()
  const alert = useQuery({ queryKey: ['alert', id], queryFn: () => api.get<AlertDetail>(`/api/alerts/${id}`), refetchInterval: 10000 })
  const events = useQuery({ queryKey: ['alert-events', id], queryFn: () => api.get<EventRec[]>(`/api/alerts/${id}/events`) })
  if (alert.isError) return <ErrorNote error={alert.error} />
  if (!alert.data) return <Loading />
  const a = alert.data
  const trig = a.triggering_events.map((e) => e.event_id)
  return (
    <div>
      <div className="mb-1 text-xs text-ink-3">
        <Link to="/alerts" className="hover:text-ink">
          Alerts
        </Link>{' '}
        / <span className="font-mono">{a.id}</span>
      </div>
      <div className="mb-5 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-[-0.015em] text-ink">{a.title}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-sm">
            <Severity severity={a.severity} />
            <StatusBadge status={a.status} />
            <span className="text-ink-3">{label(CATEGORY_LABEL, a.category)}</span>
            <span className="num font-mono text-xs text-ink-2">
              {fmtTs(a.first_seen, true)} → {fmtTs(a.last_seen, true)} UTC
            </span>
          </div>
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_360px]">
        <div className="min-w-0 space-y-4">
          <Panel title={`Detections (${a.detections.length})`} eyebrow="Sigma rules that fired" flush>
            <div className="divide-y divide-line">
              {a.detections.map((d) => (
                <div key={d.rule_id + d.first} className="grid gap-3 px-4 py-3 md:grid-cols-[1fr_auto]">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-ink">{d.title}</span>
                      <Tag>{d.level}</Tag>
                      {d.attack_ids.map((t) => (
                        <Cite key={t} id={t} />
                      ))}
                    </div>
                    <div className="mt-1 text-sm text-ink-2">{d.summary}</div>
                  </div>
                  <div className="text-right text-xs text-ink-3">
                    <div className="num font-mono">{d.event_ids.length} events</div>
                    <div className="num font-mono">
                      {fmtTs(d.first)}–{fmtTs(d.last).split(' ').pop()}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </Panel>

          <Panel title="Timeline" eyebrow="All events behind this alert, by telemetry source · triggering events highlighted">
            {events.data ? <Swimlanes events={events.data} highlight={trig} /> : <Loading />}
          </Panel>

          <Panel title="Triggering events" eyebrow="What the agents receive with the alert" flush>
            <EventTable events={a.triggering_events} compact />
          </Panel>
        </div>

        <div className="space-y-4">
          <Launcher alertId={a.id} />
          <Panel title="Entities">
            {(['users', 'hosts', 'ips'] as const).map((k) =>
              (a.entities[k] ?? []).length ? (
                <div key={k} className="mb-3 last:mb-0">
                  <div className="eyebrow mb-1">{k}</div>
                  <div className="flex flex-wrap gap-1">
                    {(a.entities[k] ?? []).map((v) => (
                      <Link key={v} to={`/hunt?q=${encodeURIComponent(`"${v}"`)}`} className="rounded border border-line px-1.5 py-0.5 font-mono text-xs text-ink-2 hover:border-line-strong hover:text-ink">
                        {v}
                      </Link>
                    ))}
                  </div>
                </div>
              ) : null,
            )}
          </Panel>
          <Panel title="Investigations" flush>
            {a.investigations.length === 0 && <div className="px-4 py-4 text-sm text-ink-3">Not investigated yet.</div>}
            <ul className="divide-y divide-line">
              {a.investigations.map((i) => (
                <li key={i.id}>
                  <Link to={`/investigations/${i.id}`} className="block px-4 py-2.5 hover:bg-raised">
                    <div className="flex items-center justify-between">
                      {i.verdict ? <VerdictBadge verdict={i.verdict} size="sm" /> : <StatusBadge status={i.status} />}
                      <span className="text-2xs text-ink-3">{relTime(i.created_at)}</span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5">
                      <PipelineTag pipeline={i.pipeline} />
                      <ModelTag spec={i.primary_model} />
                      <Confidence value={i.confidence} />
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          </Panel>
        </div>
      </div>
    </div>
  )
}

function Launcher({ alertId }: { alertId: string }) {
  const nav = useNavigate()
  const status = useQuery({ queryKey: ['status'], queryFn: () => api.get('/api/system/status'), staleTime: 30000 })
  const [pipeline, setPipeline] = useState('multi_agent')
  const [model, setModel] = useState('')
  const [interactive, setInteractive] = useState(true)
  const models = (status.data?.models ?? []) as any[]
  const m = useMutation({
    mutationFn: () => api.post('/api/investigations', { alert_id: alertId, pipeline, model: model || undefined, interactive }),
    onSuccess: (inv: any) => nav(`/investigations/${inv.id}`),
  })
  return (
    <Panel title="Investigate with agents" eyebrow="LangGraph run">
      <div className="space-y-3">
        <div>
          <div className="eyebrow mb-1.5">Architecture</div>
          <Select
            value={pipeline}
            onChange={setPipeline}
            options={Object.entries(PIPELINE_LABEL)
              .reverse()
              .map(([value, l]) => ({ value, label: l }))}
          />
        </div>
        <div>
          <div className="eyebrow mb-1.5">Model (all agents)</div>
          <Select
            value={model}
            onChange={setModel}
            options={[
              { value: '', label: `Per-agent settings (${shortModel(status.data?.settings?.default_model ?? 'default')})` },
              ...models.map((x) => ({ value: x.spec, label: `${x.spec}${x.ready ? '' : '  (not configured)'}`, disabled: !x.ready })),
            ]}
          />
        </div>
        <div>
          <div className="eyebrow mb-1.5">Human in the loop</div>
          <Segmented
            size="sm"
            value={interactive ? 'on' : 'off'}
            onChange={(v) => setInteractive(v === 'on')}
            items={[
              { id: 'on', label: 'Pause for approval' },
              { id: 'off', label: 'Batch (no pause)' },
            ]}
          />
        </div>
        <Button variant="primary" className="w-full" icon={<Play size={14} />} loading={m.isPending} onClick={() => m.mutate()}>
          Start investigation
        </Button>
        {m.isError && <ErrorNote error={m.error} />}
      </div>
    </Panel>
  )
}
