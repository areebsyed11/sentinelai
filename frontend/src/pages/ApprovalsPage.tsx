import React, { useEffect, useState } from 'react'
import { AlertTriangle, CheckCircle2, ExternalLink, ShieldCheck } from 'lucide-react'
import { api } from '../api/client'
import { SeverityBadge, VerdictBadge } from '../components/SeverityBadge'
import type { InvestigationDetail } from '../types'

interface Props {
  onOpenInvestigation: (id: string) => void
  onChanged: () => void
}

export const ApprovalsPage: React.FC<Props> = ({ onOpenInvestigation, onChanged }) => {
  const [filter, setFilter] = useState<'pending' | 'all'>('pending')
  const [items, setItems] = useState<InvestigationDetail[]>([])
  const [loading, setLoading] = useState(true)
  const [reviewer, setReviewer] = useState('SOC Lead Analyst')
  const [notesById, setNotesById] = useState<Record<string, string>>({})
  const [overrideVerdict, setOverrideVerdict] = useState<Record<string, string>>({})
  const [overrideSeverity, setOverrideSeverity] = useState<Record<string, string>>({})

  const load = () => {
    setLoading(true)
    api
      .listApprovals(filter)
      .then(setItems)
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    load()
  }, [filter])

  const decide = async (inv: InvestigationDetail, decision: 'approved' | 'modified' | 'rejected') => {
    await api.submitApproval(inv.id, {
      reviewer_name: reviewer || 'SOC Lead Analyst',
      decision,
      override_verdict: decision === 'modified' ? overrideVerdict[inv.id] || inv.verdict || undefined : undefined,
      override_severity: decision === 'modified' ? overrideSeverity[inv.id] || inv.severity || undefined : undefined,
      approved_actions: decision === 'rejected' ? [] : (inv.recommended_actions || []).map((a) => a.action),
      notes: notesById[inv.id] || `Analyst marked case as ${decision}.`,
    })
    load()
    onChanged()
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Human-in-the-Loop Approval Queue</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Mandatory analyst oversight for High/Critical severity or uncertain/low-confidence investigations.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setFilter('pending')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold ${
              filter === 'pending' ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40' : 'bg-soc-card text-slate-400 border border-soc-border'
            }`}
          >
            Pending Review
          </button>
          <button
            onClick={() => setFilter('all')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold ${
              filter === 'all' ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40' : 'bg-soc-card text-slate-400 border border-soc-border'
            }`}
          >
            All HITL Cases
          </button>
        </div>
      </div>

      {loading ? (
        <div className="p-8 text-slate-400 text-sm">Loading approval queue...</div>
      ) : items.length === 0 ? (
        <div className="bg-soc-card border border-soc-border rounded-xl p-12 text-center space-y-2">
          <ShieldCheck className="w-10 h-10 text-emerald-400 mx-auto" />
          <div className="text-base font-semibold text-slate-100">Approval Queue Clear</div>
          <p className="text-xs text-slate-400">
            No investigations are currently awaiting human analyst approval.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {items.map((inv) => (
            <div key={inv.id} className="bg-soc-card border border-soc-border rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2 mb-1">
                    <span className="font-mono text-xs text-cyan-400">{inv.id}</span>
                    <VerdictBadge verdict={inv.verdict} />
                    <SeverityBadge severity={inv.severity} />
                    <span className="text-xs font-mono text-slate-400">
                      Confidence: {Math.round((inv.confidence_score || 0) * 100)}%
                    </span>
                    <span className="text-xs uppercase px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                      {inv.approval_status}
                    </span>
                  </div>
                  <h3 className="text-base font-semibold text-slate-100">{inv.alert_title || inv.alert_id}</h3>
                </div>
                <button
                  onClick={() => onOpenInvestigation(inv.id)}
                  className="inline-flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300"
                >
                  Inspect Full Evidence <ExternalLink className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="p-3 rounded-lg bg-amber-500/5 border border-amber-500/25 text-xs text-amber-200 space-y-1">
                <div className="font-semibold flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5" /> Escalation Triggers
                </div>
                {(inv.approval_reasons || []).map((r, i) => (
                  <div key={i}>• {r}</div>
                ))}
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">{inv.executive_summary}</p>

              <div className="space-y-1.5">
                <div className="text-xs font-semibold text-slate-400 uppercase">Proposed Actions (Read-Only Advisory)</div>
                {(inv.recommended_actions || []).map((act, idx) => (
                  <div key={idx} className="text-xs text-slate-200 bg-soc-surface px-3 py-2 rounded border border-soc-border">
                    <span className="font-mono text-cyan-400 mr-2">[{act.priority}]</span>
                    {act.action}
                  </div>
                ))}
              </div>

              {inv.approval_status === 'pending' ? (
                <div className="pt-3 border-t border-soc-border space-y-3">
                  <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5 text-xs">
                    <input
                      value={reviewer}
                      onChange={(e) => setReviewer(e.target.value)}
                      placeholder="Reviewer name"
                      className="px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-100"
                    />
                    <select
                      value={overrideVerdict[inv.id] || inv.verdict || 'suspicious'}
                      onChange={(e) => setOverrideVerdict({ ...overrideVerdict, [inv.id]: e.target.value })}
                      className="px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-100"
                    >
                      <option value="confirmed_incident">Verdict: Confirmed Incident</option>
                      <option value="suspicious">Verdict: Suspicious</option>
                      <option value="false_positive">Verdict: False Positive</option>
                    </select>
                    <select
                      value={overrideSeverity[inv.id] || inv.severity || 'medium'}
                      onChange={(e) => setOverrideSeverity({ ...overrideSeverity, [inv.id]: e.target.value })}
                      className="px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-100"
                    >
                      <option value="critical">Severity: Critical</option>
                      <option value="high">Severity: High</option>
                      <option value="medium">Severity: Medium</option>
                      <option value="low">Severity: Low</option>
                    </select>
                    <input
                      value={notesById[inv.id] || ''}
                      onChange={(e) => setNotesById({ ...notesById, [inv.id]: e.target.value })}
                      placeholder="Analyst notes..."
                      className="px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-100"
                    />
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      onClick={() => decide(inv, 'approved')}
                      className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 inline-flex items-center gap-1.5"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" /> Approve As-Is
                    </button>
                    <button
                      onClick={() => decide(inv, 'modified')}
                      className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 border border-cyan-500/40"
                    >
                      Approve with Override
                    </button>
                    <button
                      onClick={() => decide(inv, 'rejected')}
                      className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 border border-rose-500/40"
                    >
                      Reject Recommendations
                    </button>
                  </div>
                </div>
              ) : (
                inv.approvals?.length > 0 && (
                  <div className="pt-3 border-t border-soc-border text-xs text-slate-400">
                    Reviewed by <span className="text-slate-200 font-medium">{inv.approvals[0].reviewer_name}</span> —{' '}
                    <span className="uppercase text-emerald-300">{inv.approvals[0].decision}</span>: {inv.approvals[0].notes}
                  </div>
                )
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
