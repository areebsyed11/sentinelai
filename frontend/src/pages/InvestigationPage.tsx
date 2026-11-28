import React, { useEffect, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Database,
  FileSearch,
  Scale,
  ShieldAlert,
  Wrench,
} from 'lucide-react'
import { api, subscribeInvestigationStream } from '../api/client'
import { AgentGraphVisualizer } from '../components/AgentGraphVisualizer'
import { ReportView } from '../components/ReportView'
import { TimelineView } from '../components/TimelineView'
import type { AgentTraceItem, InvestigationDetail } from '../types'

interface Props {
  investigationId: string | null
  onApprovalSubmitted: () => void
}

type TabKey = 'trace' | 'report' | 'timeline' | 'evidence' | 'critic'

export const InvestigationPage: React.FC<Props> = ({ investigationId, onApprovalSubmitted }) => {
  const [inv, setInv] = useState<InvestigationDetail | null>(null)
  const [liveTraces, setLiveTraces] = useState<AgentTraceItem[]>([])
  const [activeAgent, setActiveAgent] = useState<string | null>(null)
  const [tab, setTab] = useState<TabKey>('trace')
  const [error, setError] = useState<string | null>(null)

  // Inline human approval state
  const [reviewer, setReviewer] = useState('SOC Lead Analyst')
  const [notes, setNotes] = useState('')
  const [approving, setApproving] = useState(false)

  const loadFull = async (id: string) => {
    try {
      const data = await api.getInvestigation(id)
      setInv(data)
      setLiveTraces(data.traces || [])
      if (data.status === 'completed' || data.status === 'awaiting_approval') {
        setActiveAgent(null)
      }
    } catch (e: any) {
      setError(e.message)
    }
  }

  useEffect(() => {
    if (!investigationId) return
    setError(null)
    setLiveTraces([])
    setActiveAgent('Orchestrator Agent')
    loadFull(investigationId)

    const unsub = subscribeInvestigationStream(investigationId, {
      onEvent: (eventType, data) => {
        if (eventType === 'agent_active') {
          setActiveAgent(data.agent_name)
        } else if (eventType === 'agent_step') {
          setLiveTraces((prev) => {
            if (prev.some((t) => t.step_order === data.step_order)) return prev
            return [...prev, data]
          })
        } else if (eventType === 'investigation_completed') {
          setActiveAgent(null)
          loadFull(investigationId)
          setTab('report')
        } else if (eventType === 'investigation_failed') {
          setActiveAgent(null)
          setError(data.error || 'Investigation failed')
          loadFull(investigationId)
        }
      },
    })
    return () => unsub()
  }, [investigationId])

  const submitQuickDecision = async (decision: 'approved' | 'rejected') => {
    if (!inv) return
    setApproving(true)
    try {
      await api.submitApproval(inv.id, {
        reviewer_name: reviewer,
        decision,
        approved_actions:
          decision === 'approved' ? (inv.recommended_actions || []).map((a) => a.action) : [],
        notes: notes || (decision === 'approved' ? 'Verified evidence and approved recommendations.' : 'Rejected escalation.'),
      })
      await loadFull(inv.id)
      onApprovalSubmitted()
    } finally {
      setApproving(false)
    }
  }

  if (!investigationId) {
    return (
      <div className="bg-soc-card border border-soc-border rounded-xl p-12 text-center space-y-2">
        <Cpu className="w-10 h-10 text-cyan-400 mx-auto" />
        <h2 className="text-lg font-semibold text-slate-100">No Active Investigation Selected</h2>
        <p className="text-sm text-slate-400">
          Open the Alert Queue to launch a live 5-agent investigation, or pick a completed run from Report History.
        </p>
      </div>
    )
  }

  if (!inv && !error) {
    return <div className="p-8 text-slate-400 text-sm">Connecting to SentinelAI investigation stream...</div>
  }

  const tracesToShow = inv?.traces?.length ? inv.traces : liveTraces
  const audit = inv?.verification_audit || {}

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400">
            <span>{inv?.id || investigationId}</span>
            <span>•</span>
            <span>Alert {inv?.alert_id}</span>
            <span>•</span>
            <span className="uppercase">{inv?.status || 'running'}</span>
          </div>
          <h1 className="text-xl font-bold text-slate-100 mt-0.5">
            {inv?.alert_title || 'Live Multi-Agent Investigation Workbench'}
          </h1>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/40 text-sm text-rose-200 flex items-center gap-2.5">
          <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0" />
          <div>{error}</div>
        </div>
      )}

      {/* 5-Agent Pipeline Visualizer */}
      {inv && (
        <AgentGraphVisualizer
          architectureMode={inv.architecture_mode}
          status={inv.status}
          activeAgent={activeAgent}
          traces={tracesToShow}
          criticLoopsUsed={inv.critic_loops_used}
        />
      )}

      {/* Inline Human-in-the-Loop Approval Banner when required & pending */}
      {inv && inv.requires_human_approval && inv.approval_status === 'pending' && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/40 space-y-3">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <AlertTriangle className="w-5 h-5 text-amber-400 mt-0.5 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-amber-200">
                  Human-in-the-Loop Approval Required Before Action
                </div>
                <ul className="list-disc list-inside text-xs text-amber-200/80 mt-1 space-y-0.5">
                  {(inv.approval_reasons || []).map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
            <input
              value={reviewer}
              onChange={(e) => setReviewer(e.target.value)}
              placeholder="Analyst Name"
              className="px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-xs text-slate-100"
            />
            <input
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Analyst review notes..."
              className="md:col-span-2 px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-xs text-slate-100"
            />
          </div>

          <div className="flex items-center gap-2">
            <button
              disabled={approving}
              onClick={() => submitQuickDecision('approved')}
              className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950"
            >
              Approve Recommendations
            </button>
            <button
              disabled={approving}
              onClick={() => submitQuickDecision('rejected')}
              className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 border border-rose-500/40"
            >
              Reject / Dismiss Escalation
            </button>
          </div>
        </div>
      )}

      {/* Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-soc-border pb-2">
        {(
          [
            { id: 'trace', label: `Live Agent Trace (${tracesToShow.length})`, icon: Wrench },
            { id: 'report', label: 'Incident Report', icon: CheckCircle2 },
            { id: 'timeline', label: `Event Timeline (${inv?.timeline?.length || 0})`, icon: Clock },
            { id: 'evidence', label: `Evidence Locker (${inv?.observed_evidence?.length || 0})`, icon: Database },
            { id: 'critic', label: 'Critic Audit', icon: Scale },
          ] as { id: TabKey; label: string; icon: any }[]
        ).map((t) => {
          const Icon = t.icon
          return (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold transition-colors ${
                tab === t.id
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/35'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40 border border-transparent'
              }`}
            >
              <Icon className="w-3.5 h-3.5" /> {t.label}
            </button>
          )
        })}
      </div>

      {/* Tab 1: Live Agent & Tool Trace */}
      {tab === 'trace' && (
        <div className="space-y-3">
          {tracesToShow.length === 0 ? (
            <div className="bg-soc-card border border-soc-border rounded-xl p-8 text-center text-xs text-slate-400">
              Waiting for first agent step...
            </div>
          ) : (
            tracesToShow.map((tr) => (
              <div key={tr.step_order} className="bg-soc-card border border-soc-border rounded-xl p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
                      #{tr.step_order}
                    </span>
                    <span className="text-sm font-semibold text-slate-100">{tr.agent_name}</span>
                    <span className="text-[11px] uppercase px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/25">
                      {tr.action_type}
                    </span>
                    {tr.tool_name && (
                      <span className="font-mono text-xs text-amber-300 bg-amber-500/10 px-2 py-0.5 rounded border border-amber-500/25">
                        tool: {tr.tool_name}
                      </span>
                    )}
                  </div>
                  <span className="font-mono text-xs text-slate-400">{tr.duration_ms} ms</span>
                </div>

                <p className="text-sm text-slate-200 mt-2">{tr.summary}</p>

                {tr.evidence_ids && tr.evidence_ids.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 mt-2.5">
                    {tr.evidence_ids.map((eid) => (
                      <span
                        key={eid}
                        className="font-mono text-[11px] px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/25"
                      >
                        {eid}
                      </span>
                    ))}
                  </div>
                )}

                {tr.tool_output_preview && (
                  <details className="mt-2.5">
                    <summary className="text-xs text-cyan-400 cursor-pointer hover:text-cyan-300">
                      Inspect structured output payload
                    </summary>
                    <pre className="mt-2 p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-300 overflow-x-auto max-h-64">
                      {JSON.stringify(tr.tool_output_preview, null, 2)}
                    </pre>
                  </details>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {/* Tab 2: Structured Report */}
      {tab === 'report' && inv && <ReportView investigation={inv} />}

      {/* Tab 3: Timeline */}
      {tab === 'timeline' && inv && <TimelineView timeline={inv.timeline || []} />}

      {/* Tab 4: Evidence Locker & Citation Audit */}
      {tab === 'evidence' && inv && (
        <div className="space-y-4">
          <div className="bg-soc-card border border-soc-border rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-sm font-semibold text-slate-100">
                Deterministic Evidence Traceability Audit
              </div>
              <div className="text-xs text-slate-400">
                Every ID cited by the AI agents is programmatically verified against tool-retrieved records.
              </div>
            </div>
            <div className="flex items-center gap-3 font-mono text-xs">
              <span className="px-2.5 py-1 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                Verified: {audit.verified_citations?.length ?? 0}
              </span>
              <span
                className={`px-2.5 py-1 rounded border ${
                  (audit.hallucinated_count || 0) > 0
                    ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                    : 'bg-slate-800 text-slate-300 border-slate-700'
                }`}
              >
                Hallucinated: {audit.hallucinated_count ?? 0}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
            {(inv.observed_evidence || []).map((ev) => (
              <div key={ev.id} className="bg-soc-card border border-soc-border rounded-xl p-4 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-cyan-300">{ev.id}</span>
                  <span className="text-[10px] uppercase px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                    {ev.evidence_type}
                  </span>
                </div>
                <div className="text-sm font-medium text-slate-100">{ev.title}</div>
                <p className="text-xs text-slate-300">{ev.summary}</p>
                <div className="text-[11px] text-slate-500">Retrieved by {ev.source_agent}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Tab 5: Critic Agent Audit */}
      {tab === 'critic' && inv && (
        <div className="bg-soc-card border border-soc-border rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
            <Scale className="w-5 h-5 text-purple-400" /> Critic Agent Independent Verification Report
          </div>
          {inv.critic_review?.skipped ? (
            <p className="text-sm text-slate-400">{inv.critic_review.critique_summary}</p>
          ) : (
            <div className="space-y-4 text-sm">
              <div className="p-3.5 rounded-lg bg-soc-surface border border-soc-border">
                <div className="text-xs uppercase text-slate-400 mb-1">Critique Summary</div>
                <div className="text-slate-200">{inv.critic_review?.critique_summary || 'Pending...'}</div>
              </div>

              <div className="p-3.5 rounded-lg bg-emerald-500/5 border border-emerald-500/25">
                <div className="text-xs uppercase text-emerald-400 mb-1">
                  Benign Explanation / False-Positive Challenge
                </div>
                <div className="text-slate-200">
                  {inv.critic_review?.benign_explanation_assessment || 'Not evaluated.'}
                </div>
              </div>

              {inv.critic_review?.adjustment_gate?.recommended_verdict && (
                <div
                  className={`p-3.5 rounded-lg border ${
                    inv.critic_review.adjustment_gate.accepted
                      ? 'bg-cyan-500/5 border-cyan-500/25'
                      : 'bg-amber-500/5 border-amber-500/25'
                  }`}
                >
                  <div className="text-xs uppercase text-slate-400 mb-1">
                    Evidence Gate: Critic recommended{' '}
                    <span className="font-mono">{inv.critic_review.adjustment_gate.recommended_verdict}</span>{' '}
                    ({inv.critic_review.adjustment_gate.accepted ? 'accepted' : 'rejected'})
                  </div>
                  <div className="text-slate-200">{inv.critic_review.adjustment_gate.reason}</div>
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                <div className="p-3.5 rounded-lg bg-soc-surface border border-soc-border">
                  <div className="text-xs uppercase text-slate-400 mb-1.5">Missing Evidence Gaps Identified</div>
                  {(inv.critic_review?.missing_evidence_gaps || []).length > 0 ? (
                    <ul className="list-disc list-inside text-xs text-amber-200 space-y-1">
                      {inv.critic_review.missing_evidence_gaps.map((g: string, i: number) => (
                        <li key={i}>{g}</li>
                      ))}
                    </ul>
                  ) : (
                    <div className="text-xs text-emerald-400">No material evidence gaps detected.</div>
                  )}
                </div>

                <div className="p-3.5 rounded-lg bg-soc-surface border border-soc-border">
                  <div className="text-xs uppercase text-slate-400 mb-1.5">Unsupported / Challenged Claims</div>
                  {(inv.critic_review?.unsupported_claims || []).length > 0 ? (
                    <ul className="list-disc list-inside text-xs text-rose-300 space-y-1">
                      {inv.critic_review.unsupported_claims.map((c: string, i: number) => (
                        <li key={i}>{c}</li>
                      ))}
                    </ul>
                  ) : (
                    <div className="text-xs text-emerald-400">All specialist claims supported by evidence IDs.</div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
