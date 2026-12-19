import clsx from 'clsx'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Tag } from '../components/badges'
import { Cite } from '../components/Evidence'
import { Loading, PageHeader, Panel } from '../components/ui'
import { api } from '../lib/api'

export function RulesPage() {
  const rules = useQuery({ queryKey: ['rules'], queryFn: () => api.get<any[]>('/api/system/rules') })
  const [sel, setSel] = useState<string | null>(null)
  const current = sel ?? rules.data?.[0]?.id
  const src = useQuery({ queryKey: ['rule', current], queryFn: () => api.get(`/api/system/rules/${current}`), enabled: !!current })
  return (
    <div>
      <PageHeader
        eyebrow="Detect"
        title="Detection rules"
        description="Sigma rules evaluated by SentinelAI's own engine: field modifiers (contains, startswith, re, cidr, gt…), boolean conditions, and correlation rules (event_count, value_count) over time windows. The agents never see these labels, only the alerts they raise."
      />
      {!rules.data ? (
        <Loading />
      ) : (
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <div className="panel overflow-hidden">
            <table className="w-full table-fixed">
              <thead className="table-head">
                <tr>
                  <th>Rule</th>
                  <th className="w-[84px]">Level</th>
                  <th className="w-[150px]">ATT&CK</th>
                  <th className="w-[64px] text-right">Alerts</th>
                </tr>
              </thead>
              <tbody>
                {rules.data.map((r) => (
                  <tr key={r.id} data-active={r.id === current} className="row cursor-pointer" onClick={() => setSel(r.id)}>
                    <td className="px-3 py-2">
                      <div className="truncate text-sm text-ink">{r.title}</div>
                      <div className="truncate text-xs text-ink-3">
                        {r.logsource?.category ?? r.logsource?.product}
                        {r.correlation && ' · correlation'}
                      </div>
                    </td>
                    <td className="px-3 py-2">
                      <Tag>{r.level}</Tag>
                    </td>
                    <td className="px-3 py-2">
                      {r.attack_ids.slice(0, 2).map((t: string) => (
                        <Cite key={t} id={t} />
                      ))}
                    </td>
                    <td className={clsx('num px-3 py-2 text-right font-mono text-xs', r.alerts ? 'text-ink' : 'text-ink-3')}>{r.alerts}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Panel title={src.data?.title ?? 'Rule'} eyebrow="Sigma YAML" className="lg:sticky lg:top-0 lg:self-start">
            {src.data ? <pre className="code max-h-[70vh] overflow-auto">{src.data.yaml}</pre> : <Loading />}
          </Panel>
        </div>
      )}
    </div>
  )
}
