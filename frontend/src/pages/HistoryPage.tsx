import React, { useEffect, useState } from 'react'
import { ExternalLink, FileText } from 'lucide-react'
import { api } from '../api/client'
import { ArchitectureBadge, SeverityBadge, VerdictBadge } from '../components/SeverityBadge'
import type { InvestigationSummary } from '../types'

interface Props {
  onOpenInvestigation: (id: string) => void
}

export const HistoryPage: React.FC<Props> = ({ onOpenInvestigation }) => {
  const [items, setItems] = useState<InvestigationSummary[]>([])
  const [modeFilter, setModeFilter] = useState('all')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    setLoading(true)
    api
      .listInvestigations({ architecture_mode: modeFilter })
      .then(setItems)
      .finally(() => setLoading(false))
  }, [modeFilter])

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Investigation History &amp; Reports</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Persistent SQLite archive of all past investigations, full agent traces, and exportable incident reports.
          </p>
        </div>
        <select
          value={modeFilter}
          onChange={(e) => setModeFilter(e.target.value)}
          className="px-3 py-1.5 rounded-lg bg-soc-card border border-soc-border text-xs text-slate-200"
        >
          <option value="all">All Architectures</option>
          <option value="multi_agent">5-Agent SentinelAI</option>
          <option value="multi_agent_no_critic">Multi-Agent (No Critic)</option>
          <option value="single_agent">Single Agent (Tools+RAG)</option>
          <option value="single_prompt">Single-Prompt LLM</option>
        </select>
      </div>

      <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-soc-border bg-soc-surface/70 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">Investigation</th>
                <th className="py-3 px-4">Architecture</th>
                <th className="py-3 px-4">Verdict &amp; Severity</th>
                <th className="py-3 px-4">Confidence / Quality</th>
                <th className="py-3 px-4">Telemetry</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border text-sm">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    Loading history...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    No investigations recorded yet.
                  </td>
                </tr>
              ) : (
                items.map((inv) => (
                  <tr key={inv.id} className="hover:bg-slate-800/30">
                    <td className="py-3.5 px-4 max-w-md">
                      <div className="font-mono text-xs text-cyan-400">{inv.id} • {inv.alert_id}</div>
                      <div className="font-medium text-slate-100 mt-0.5 truncate">
                        {inv.alert_title || inv.alert_id}
                      </div>
                      <div className="text-[11px] text-slate-500 font-mono">
                        {new Date(inv.started_at).toLocaleString()}
                      </div>
                    </td>
                    <td className="py-3.5 px-4">
                      <ArchitectureBadge mode={inv.architecture_mode} />
                      <div className="text-[11px] text-slate-400 font-mono mt-1">{inv.llm_model}</div>
                    </td>
                    <td className="py-3.5 px-4">
                      <div className="flex items-center gap-1.5">
                        <VerdictBadge verdict={inv.verdict} />
                        <SeverityBadge severity={inv.severity} />
                      </div>
                      <div className="text-[11px] text-slate-400 mt-1">
                        Status: <span className="uppercase">{inv.status}</span>
                      </div>
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs text-slate-300">
                      <div>Conf: {inv.confidence_score !== null && inv.confidence_score !== undefined ? `${Math.round(inv.confidence_score * 100)}%` : '—'}</div>
                      <div className="text-emerald-400">
                        Quality: {inv.evidence_quality_score ?? '—'}/100
                      </div>
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs text-slate-400">
                      <div>{inv.duration_seconds ?? '—'}s</div>
                      <div>{inv.tool_calls_count} tools</div>
                    </td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <a
                          href={api.exportMarkdownUrl(inv.id)}
                          target="_blank"
                          rel="noreferrer"
                          className="p-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-300 hover:border-cyan-500/40"
                          title="Export Markdown Report"
                        >
                          <FileText className="w-4 h-4" />
                        </a>
                        <button
                          onClick={() => onOpenInvestigation(inv.id)}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/35"
                        >
                          Open <ExternalLink className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
