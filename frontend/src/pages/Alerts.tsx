import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Confidence, Severity, StatusBadge, Tag, VerdictBadge } from '../components/badges'
import { Kbd, Loading, PageHeader, Segmented, Select } from '../components/ui'
import { api } from '../lib/api'
import { CATEGORY_LABEL, fmtTs, label } from '../lib/format'
import { useHotkeys, useLocalStorage } from '../lib/hooks'
import type { AlertRow } from '../lib/types'

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 }

export function AlertsPage() {
  const nav = useNavigate()
  const [q, setQ] = useState('')
  const [status, setStatus] = useLocalStorage('alerts.status', 'open')
  const [severity, setSeverity] = useState('all')
  const [category, setCategory] = useState('')
  const [sort, setSort] = useState<'time' | 'severity'>('severity')
  const [cursor, setCursor] = useState(0)
  const data = useQuery({ queryKey: ['alerts', {}], queryFn: () => api.get('/api/alerts'), refetchInterval: 10000 })

  const rows: AlertRow[] = useMemo(() => {
    let r: AlertRow[] = data.data?.alerts ?? []
    if (status === 'open') r = r.filter((a) => a.status !== 'closed')
    else if (status !== 'all') r = r.filter((a) => a.status === status)
    if (severity !== 'all') r = r.filter((a) => a.severity === severity)
    if (category) r = r.filter((a) => a.category === category)
    if (q.trim()) {
      const s = q.toLowerCase()
      r = r.filter((a) => `${a.id} ${a.title} ${JSON.stringify(a.entities)} ${a.attack_ids.join(' ')} ${a.rules.join(' ')}`.toLowerCase().includes(s))
    }
    return r
      .slice()
      .sort((a, b) => (sort === 'severity' ? SEV_ORDER[a.severity] - SEV_ORDER[b.severity] : 0) || b.first_seen.localeCompare(a.first_seen))
  }, [data.data, status, severity, category, q, sort])

  useHotkeys(
    {
      j: () => setCursor((c) => Math.min(rows.length - 1, c + 1)),
      k: () => setCursor((c) => Math.max(0, c - 1)),
      enter: () => rows[cursor] && nav(`/alerts/${rows[cursor].id}`),
      o: () => rows[cursor] && nav(`/alerts/${rows[cursor].id}`),
    },
    [rows, cursor],
  )

  const facets = data.data?.facets ?? {}
  return (
    <div>
      <PageHeader
        eyebrow="Operate"
        title="Alert queue"
        description="Alerts raised by 27 Sigma rules over the telemetry lake. Related detections on shared users, hosts or IPs within 90 minutes are grouped into one alert."
        actions={
          <div className="flex items-center gap-4">
            <span className="hidden items-center gap-1.5 text-xs text-ink-3 lg:inline-flex">
              <Kbd>j</Kbd>
              <Kbd>k</Kbd> move · <Kbd>↵</Kbd> open
            </span>
            <Segmented size="sm" value={sort} onChange={setSort} items={[{ id: 'severity', label: 'Most severe' }, { id: 'time', label: 'Newest' }]} />
          </div>
        }
      />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by ID, user, host, IP, technique…" className="input w-[280px]" />
        <Segmented
          value={status}
          onChange={setStatus}
          items={[
            { id: 'open', label: 'Open' },
            { id: 'new', label: `New ${facets.status?.new ?? ''}` },
            { id: 'awaiting_approval', label: 'Needs approval' },
            { id: 'closed', label: 'Closed' },
            { id: 'all', label: 'All' },
          ]}
        />
        <Segmented
          value={severity}
          onChange={setSeverity}
          items={[{ id: 'all', label: 'Any severity' }, ...['critical', 'high', 'medium', 'low'].map((s) => ({ id: s, label: s[0].toUpperCase() + s.slice(1) }))]}
        />
        <Select
          className="!w-[190px]"
          value={category}
          onChange={setCategory}
          options={[{ value: '', label: 'All categories' }, ...Object.keys(facets.category ?? {}).map((c) => ({ value: c, label: `${label(CATEGORY_LABEL, c)} (${facets.category[c]})` }))]}
        />
      </div>
      <div className="panel overflow-hidden">
        {!data.data ? (
          <Loading />
        ) : (
          <table className="w-full table-fixed">
            <thead className="table-head">
              <tr>
                <th className="w-[100px]">Severity</th>
                <th>Alert</th>
                <th className="w-[230px]">Entities</th>
                <th className="w-[150px]">ATT&CK</th>
                <th className="w-[112px]">First seen</th>
                <th className="w-[128px]">Status</th>
                <th className="w-[170px]">Agent verdict</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a, i) => (
                <tr key={a.id} data-active={i === cursor} className="row cursor-pointer" onClick={() => nav(`/alerts/${a.id}`)} onMouseEnter={() => setCursor(i)}>
                  <td className="px-3 py-2.5 align-top">
                    <Severity severity={a.severity} />
                  </td>
                  <td className="min-w-0 px-3 py-2.5 align-top">
                    <div className="truncate text-sm text-ink">
                      <span className="mr-2 font-mono text-2xs text-ink-3">{a.id}</span>
                      {a.title}
                    </div>
                    <div className="mt-0.5 truncate text-xs text-ink-3">
                      {a.rules.length} rule{a.rules.length > 1 ? 's' : ''} · {a.event_count} events · {label(CATEGORY_LABEL, a.category)}
                    </div>
                  </td>
                  <td className="px-3 py-2.5 align-top">
                    <div className="truncate font-mono text-xs text-ink-2">{[...(a.entities.users ?? []), ...(a.entities.hosts ?? [])].slice(0, 3).join(', ')}</div>
                    <div className="truncate font-mono text-2xs text-ink-3">{(a.entities.ips ?? []).slice(0, 2).join(', ')}</div>
                  </td>
                  <td className="px-3 py-2.5 align-top">
                    <div className="flex items-center gap-1 whitespace-nowrap" title={a.attack_ids.join(', ')}>
                      {a.attack_ids.slice(0, 1).map((t) => (
                        <Tag key={t}>{t}</Tag>
                      ))}
                      {a.attack_ids.length > 1 && <span className="font-mono text-2xs text-ink-3">+{a.attack_ids.length - 1}</span>}
                    </div>
                  </td>
                  <td className="num px-3 py-2.5 align-top font-mono text-xs text-ink-2">{fmtTs(a.first_seen)}</td>
                  <td className="px-3 py-2.5 align-top">
                    <StatusBadge status={a.status} />
                  </td>
                  <td className="px-3 py-2.5 align-top">
                    {a.latest_investigation?.verdict ? (
                      <div className="flex items-center gap-2">
                        <VerdictBadge verdict={a.analyst_verdict ?? a.latest_investigation.verdict} size="sm" />
                        <Confidence value={a.latest_investigation.confidence} />
                      </div>
                    ) : (
                      <span className="text-xs text-ink-3">{a.latest_investigation ? a.latest_investigation.status : 'not investigated'}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {data.data && rows.length === 0 && <div className="px-4 py-10 text-center text-sm text-ink-3">No alerts match these filters.</div>}
      </div>
    </div>
  )
}
