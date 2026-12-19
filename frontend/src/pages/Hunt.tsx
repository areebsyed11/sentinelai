import { Play } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { HBars, Legend, StackedColumns } from '../components/charts'
import { EventTable, SOURCE_LABEL } from '../components/Events'
import { Button, ErrorNote, Loading, PageHeader, Panel, Segmented } from '../components/ui'
import { api, qs } from '../lib/api'
import { SERIES } from '../lib/format'

const SOURCES = ['auth', 'idp', 'cloud', 'email', 'endpoint', 'network']
const SOURCE_SERIES = SOURCES.map((s, i) => ({ key: s, label: SOURCE_LABEL[s], color: SERIES[i] }))

const EXAMPLES = [
  { q: 'source:auth AND outcome:failure', label: 'Failed logons' },
  { q: 'event_action:process-start AND parent_process:winword.exe', label: 'Office spawning processes' },
  { q: 'cmd:*-enc* OR cmd:*encodedcommand*', label: 'Encoded PowerShell' },
  { q: 'source:network AND bytes_out:>100000000', label: 'Large uploads' },
  { q: 'source:idp AND risk_level:*', label: 'Risky sign-ins' },
  { q: 'source:cloud AND event_action:New-InboxRule', label: 'Inbox rules' },
]

const WINDOWS = [
  { id: 'week', label: 'Whole week', start: '', end: '' },
  { id: 'd1', label: '30 Nov', start: '2026-11-30T00:00:00Z', end: '2026-12-01T00:00:00Z' },
  { id: 'd3', label: '2 Dec', start: '2026-12-02T00:00:00Z', end: '2026-12-03T00:00:00Z' },
  { id: 'd5', label: '4 Dec', start: '2026-12-04T00:00:00Z', end: '2026-12-05T00:00:00Z' },
  { id: 'd7', label: '6 Dec', start: '2026-12-06T00:00:00Z', end: '2026-12-07T00:00:00Z' },
]

export function HuntPage() {
  const [params, setParams] = useSearchParams()
  const [draft, setDraft] = useState(params.get('q') ?? 'source:auth AND outcome:failure')
  const query = params.get('q') ?? draft
  const [win, setWin] = useState('week')
  const [mode, setMode] = useState<'events' | 'aggregate'>('events')
  const [groupBy, setGroupBy] = useState('user,src_ip')
  const w = WINDOWS.find((x) => x.id === win)!
  const fields = useQuery({ queryKey: ['fields'], queryFn: () => api.get('/api/telemetry/fields'), staleTime: Infinity })
  const bucket = win === 'week' ? 360 : 30
  const hist = useQuery({ queryKey: ['hist', query, win], queryFn: () => api.get(`/api/telemetry/histogram${qs({ q: query, start: w.start, end: w.end, bucket_minutes: bucket })}`) })
  const search = useQuery({
    queryKey: ['search', query, win],
    queryFn: () => api.get(`/api/telemetry/search${qs({ q: query, start: w.start, end: w.end, limit: 200 })}`),
    enabled: mode === 'events',
  })
  const agg = useQuery({
    queryKey: ['agg', query, win, groupBy],
    queryFn: () => api.get(`/api/telemetry/aggregate${qs({ q: query, start: w.start, end: w.end, group_by: groupBy, top: 25 })}`),
    enabled: mode === 'aggregate',
  })
  useEffect(() => {
    const p = params.get('q')
    if (p) setDraft(p)
  }, [params])
  const run = (q = draft) => setParams({ q })

  const buckets = (hist.data?.buckets ?? []).map((b: any) => ({ ...b, t: b.t * 1000 }))
  const error = hist.error ?? search.error ?? agg.error
  return (
    <div>
      <PageHeader
        eyebrow="Detect"
        title="Threat hunting"
        description="Query the telemetry lake with HQL, the same query language the agents write. Field:value terms, wildcards, numeric and time comparisons, AND / OR / NOT and parentheses."
      />
      <div className="panel mb-4 p-3">
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            run()
          }}
        >
          <div className="relative flex-1">
            <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 font-mono text-xs text-accent">HQL</span>
            <input value={draft} onChange={(e) => setDraft(e.target.value)} spellCheck={false} className="input h-10 pl-12 font-mono text-sm" />
          </div>
          <Button variant="primary" className="h-10" icon={<Play size={14} />} type="submit">
            Run
          </Button>
        </form>
        <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-2xs text-ink-3">Try</span>
          {EXAMPLES.map((ex) => (
            <button
              key={ex.q}
              onClick={() => {
                setDraft(ex.q)
                run(ex.q)
              }}
              className="rounded border border-line px-2 py-0.5 text-xs text-ink-2 hover:border-line-strong hover:text-ink"
            >
              {ex.label}
            </button>
          ))}
        </div>
        {fields.data && (
          <details className="mt-2.5">
            <summary className="cursor-pointer text-xs text-ink-3 hover:text-ink-2">Fields ({fields.data.fields.length}) and syntax</summary>
            <div className="mt-2 flex flex-wrap gap-1">
              {fields.data.fields.map((f: string) => (
                <button key={f} onClick={() => setDraft((d) => `${d} AND ${f}:`)} className="rounded bg-raised px-1.5 py-0.5 font-mono text-2xs text-ink-2 hover:text-ink">
                  {f}
                </button>
              ))}
            </div>
            <pre className="code mt-2">{fields.data.help}</pre>
          </details>
        )}
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Segmented value={win} onChange={setWin} items={WINDOWS.map((x) => ({ id: x.id, label: x.label }))} />
        <Segmented
          value={mode}
          onChange={setMode}
          items={[
            { id: 'events', label: 'Events' },
            { id: 'aggregate', label: 'Aggregate' },
          ]}
        />
        {mode === 'aggregate' && <input className="input w-[220px] font-mono text-xs" value={groupBy} onChange={(e) => setGroupBy(e.target.value)} placeholder="group by: user,src_ip" />}
      </div>

      {error ? (
        <ErrorNote error={error} />
      ) : (
        <>
          <Panel
            className="mb-4"
            title={hist.data ? `${hist.data.total.toLocaleString()} matching events` : 'Searching…'}
            eyebrow={`Per ${bucket >= 60 ? `${bucket / 60} hours` : `${bucket} minutes`}, by source`}
            actions={<Legend items={SOURCE_SERIES.filter((s) => hist.data?.sources?.includes(s.key))} />}
          >
            <StackedColumns
              data={buckets}
              series={SOURCE_SERIES.filter((s) => hist.data?.sources?.includes(s.key))}
              xKey="t"
              height={150}
              xTickEvery={Math.max(1, Math.ceil(buckets.length / 10))}
              xFormat={(t: number) => {
                const d = new Date(t)
                return win === 'week' ? `${d.getUTCDate()}/${d.getUTCMonth() + 1} ${String(d.getUTCHours()).padStart(2, '0')}h` : d.toISOString().slice(11, 16)
              }}
              tipTitle={(d) => `${new Date(d.t).toISOString().slice(0, 16).replace('T', ' ')} UTC`}
            />
          </Panel>
          {mode === 'events' ? (
            <Panel title="Events" eyebrow={search.data ? `Newest first · showing ${search.data.events.length} of ${search.data.total}` : ''} flush>
              {search.data ? <EventTable events={search.data.events} dense /> : <Loading />}
            </Panel>
          ) : (
            <Panel title="Groups" eyebrow={agg.data ? `${agg.data.distinct_groups} distinct groups · top 25` : ''}>
              {agg.data ? (
                <div className="grid gap-6 lg:grid-cols-2">
                  <HBars rows={agg.data.buckets.slice(0, 15).map((b: any) => ({ label: groupBy.split(',').map((f) => b[f.trim()]).join(' · '), value: b.count }))} />
                  <table className="w-full table-fixed">
                    <thead className="table-head">
                      <tr>
                        {groupBy.split(',').map((f) => (
                          <th key={f}>{f.trim()}</th>
                        ))}
                        <th className="w-[70px] text-right">Count</th>
                        <th className="w-[110px]">First</th>
                      </tr>
                    </thead>
                    <tbody>
                      {agg.data.buckets.map((b: any, i: number) => (
                        <tr key={i} className="row">
                          {groupBy.split(',').map((f) => (
                            <td key={f} className="truncate px-3 py-1.5 font-mono text-xs text-ink">
                              {b[f.trim()]}
                            </td>
                          ))}
                          <td className="num px-3 py-1.5 text-right font-mono text-xs text-ink">{b.count}</td>
                          <td className="px-3 py-1.5 font-mono text-2xs text-ink-3">{b.first_seen.slice(5, 16).replace('T', ' ')}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Loading />
              )}
            </Panel>
          )}
        </>
      )}
    </div>
  )
}
