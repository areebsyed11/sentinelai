import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Confidence, ModelTag, PipelineTag, StatusBadge, VerdictBadge } from '../components/badges'
import { Loading, PageHeader, Segmented } from '../components/ui'
import { api } from '../lib/api'
import { compact, duration, relTime } from '../lib/format'
import type { InvestigationLight } from '../lib/types'

export function InvestigationsPage() {
  const nav = useNavigate()
  const [scope, setScope] = useState('analyst')
  const q = useQuery({
    queryKey: ['investigations', scope],
    queryFn: () => api.get<InvestigationLight[]>(`/api/investigations?limit=300&include_experiments=${scope === 'all'}`),
    refetchInterval: 6000,
  })
  return (
    <div>
      <PageHeader
        eyebrow="Operate"
        title="Investigations"
        description="Every agent run with its verdict, cost and the model behind it."
        actions={
          <Segmented
            value={scope}
            onChange={setScope}
            items={[
              { id: 'analyst', label: 'Analyst runs' },
              { id: 'all', label: 'Include evaluation runs' },
            ]}
          />
        }
      />
      <div className="panel overflow-hidden">
        {!q.data ? (
          <Loading />
        ) : q.data.length === 0 ? (
          <div className="px-4 py-12 text-center text-sm text-ink-3">No investigations yet. Open an alert and start one.</div>
        ) : (
          <table className="w-full table-fixed">
            <thead className="table-head">
              <tr>
                <th className="w-[130px]">ID</th>
                <th>Alert</th>
                <th className="w-[180px]">Verdict</th>
                <th className="w-[200px]">Architecture · model</th>
                <th className="w-[92px] text-right">Duration</th>
                <th className="w-[92px] text-right">Tokens</th>
                <th className="w-[96px] text-right">Started</th>
              </tr>
            </thead>
            <tbody>
              {q.data.map((i) => (
                <tr key={i.id} className="row cursor-pointer" onClick={() => nav(`/investigations/${i.id}`)}>
                  <td className="px-3 py-2.5 font-mono text-xs text-ink-2">{i.id}</td>
                  <td className="truncate px-3 py-2.5 text-sm text-ink">{i.alert_title}</td>
                  <td className="px-3 py-2.5">
                    {i.verdict ? (
                      <span className="flex items-center gap-2">
                        <VerdictBadge verdict={i.verdict} size="sm" />
                        <Confidence value={i.confidence} />
                      </span>
                    ) : (
                      <StatusBadge status={i.status} />
                    )}
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      <PipelineTag pipeline={i.pipeline} />
                      <ModelTag spec={i.primary_model} />
                    </div>
                  </td>
                  <td className="num px-3 py-2.5 text-right font-mono text-xs text-ink-2">{duration(i.duration_ms)}</td>
                  <td className="num px-3 py-2.5 text-right font-mono text-xs text-ink-2">{compact(i.input_tokens + i.output_tokens)}</td>
                  <td className="px-3 py-2.5 text-right text-xs text-ink-3">{relTime(i.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
