import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Confidence, ModelTag, Severity, VerdictBadge } from '../components/badges'
import { Cited } from '../components/Evidence'
import { ApprovalPanel } from '../components/Report'
import { Empty, Loading, PageHeader } from '../components/ui'
import { api } from '../lib/api'
import { relTime } from '../lib/format'

export function ApprovalsPage() {
  const q = useQuery({ queryKey: ['approvals'], queryFn: () => api.get<any[]>('/api/approvals'), refetchInterval: 5000 })
  return (
    <div>
      <PageHeader
        eyebrow="Human in the loop"
        title="Approvals"
        description="Investigations paused at the LangGraph interrupt. Policy requires a person for high severity, low confidence, unverifiable citations, injection attempts or disruptive actions. Approving resumes the graph from its checkpoint."
      />
      {!q.data ? (
        <Loading />
      ) : q.data.length === 0 ? (
        <div className="panel">
          <Empty title="Nothing waiting">When an investigation needs a decision it appears here, and the agents stay paused until you answer.</Empty>
        </div>
      ) : (
        <div className="space-y-6">
          {q.data.map((a) => (
            <div key={a.investigation_id}>
              <div className="mb-2 flex flex-wrap items-center gap-3">
                <Link to={`/investigations/${a.investigation_id}`} className="text-lg font-semibold text-ink hover:underline">
                  {a.alert_title}
                </Link>
                <VerdictBadge verdict={a.verdict} />
                <Severity severity={a.severity} />
                <Confidence value={a.confidence} />
                <ModelTag spec={a.model} />
                <span className="text-xs text-ink-3">{relTime(a.created_at)}</span>
              </div>
              <p className="mb-3 max-w-[100ch] text-sm leading-6 text-ink-2">
                <Cited text={a.summary} />
              </p>
              <ApprovalPanel
                inv={{
                  investigation_id: a.investigation_id,
                  report: { hitl: { reasons: a.reasons }, recommended_actions: a.actions },
                }}
              />
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
