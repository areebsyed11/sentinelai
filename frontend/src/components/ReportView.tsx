import React from 'react'
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Download,
  FileText,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import { api } from '../api/client'
import type { InvestigationDetail } from '../types'
import { ArchitectureBadge, SeverityBadge, VerdictBadge } from './SeverityBadge'

export const ReportView: React.FC<{ investigation: InvestigationDetail }> = ({ investigation }) => {
  const confPct = Math.round((investigation.confidence_score || 0) * 100)
  const audit = investigation.verification_audit || {}
  const breakdown = investigation.confidence_breakdown || {}

  const downloadJson = () => {
    const blob = new Blob([JSON.stringify(investigation, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${investigation.id}_report.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-5">
      {/* Top Verdict Summary Card */}
      <div className="bg-soc-card border border-soc-border rounded-xl p-5">
        <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-soc-border">
          <div>
            <div className="flex flex-wrap items-center gap-2 mb-2">
              <VerdictBadge verdict={investigation.verdict} />
              <SeverityBadge severity={investigation.severity} />
              <ArchitectureBadge mode={investigation.architecture_mode} />
              {investigation.requires_human_approval && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium bg-amber-500/15 text-amber-300 border border-amber-500/35">
                  <AlertTriangle className="w-3.5 h-3.5" />
                  HITL: {investigation.approval_status}
                </span>
              )}
            </div>
            <h2 className="text-lg font-semibold text-slate-100">
              {investigation.alert_title || investigation.alert_id}
            </h2>
            <p className="text-xs text-slate-400 font-mono mt-1">
              {investigation.id} • {investigation.llm_provider}/{investigation.llm_model} •{' '}
              {investigation.duration_seconds ?? 0}s • {investigation.tool_calls_count} read-only tool calls
            </p>
          </div>

          <div className="flex items-center gap-2">
            <a
              href={api.exportMarkdownUrl(investigation.id)}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-soc-surface border border-soc-border hover:border-cyan-500/50 text-slate-200"
            >
              <FileText className="w-3.5 h-3.5 text-cyan-400" /> Export Markdown
            </a>
            <button
              onClick={downloadJson}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-soc-surface border border-soc-border hover:border-cyan-500/50 text-slate-200"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" /> Export JSON
            </button>
          </div>
        </div>

        {/* Scores & Grounding Bar */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-4">
          <div className="bg-soc-surface/70 border border-soc-border rounded-lg p-3.5">
            <div className="text-xs text-slate-400">Hybrid Confidence Score</div>
            <div className="flex items-baseline gap-2 mt-1">
              <span className="text-2xl font-bold text-cyan-300">{confPct}%</span>
              <span className="text-xs text-slate-400">
                (LLM {Math.round((breakdown.llm_self_confidence || 0) * 100)}% • Coverage{' '}
                {Math.round((breakdown.evidence_coverage || 0) * 100)}%)
              </span>
            </div>
            <div className="w-full h-1.5 bg-slate-800 rounded-full mt-2 overflow-hidden">
              <div className="h-full bg-cyan-400 rounded-full" style={{ width: `${confPct}%` }} />
            </div>
          </div>

          <div className="bg-soc-surface/70 border border-soc-border rounded-lg p-3.5">
            <div className="text-xs text-slate-400">Evidence &amp; Report Quality</div>
            <div className="flex items-baseline gap-2 mt-1">
              <span className="text-2xl font-bold text-emerald-300">
                {investigation.evidence_quality_score ?? 0}
              </span>
              <span className="text-xs text-slate-400">/ 100 objective score</span>
            </div>
            <div className="text-xs text-slate-400 mt-2">
              {audit.verified_citations?.length ?? 0} verified citations •{' '}
              <span className={(audit.hallucinated_count || 0) > 0 ? 'text-rose-400 font-semibold' : 'text-emerald-400'}>
                {audit.hallucinated_count ?? 0} hallucinated
              </span>
            </div>
          </div>

          <div className="bg-soc-surface/70 border border-soc-border rounded-lg p-3.5">
            <div className="text-xs text-slate-400">Safety &amp; Read-Only Guarantee</div>
            <div className="flex items-center gap-2 mt-1.5 text-emerald-300 text-sm font-medium">
              <ShieldCheck className="w-4 h-4" /> Zero Live Actions Executed
            </div>
            <div className="text-xs text-slate-400 mt-1.5">
              {investigation.approval_reasons?.length
                ? investigation.approval_reasons[0]
                : 'Low-risk or benign case — no high-impact containment required.'}
            </div>
          </div>
        </div>

        {/* Executive Summary (Explicitly labeled as AI Reasoning) */}
        <div className="mt-5 p-4 rounded-lg bg-slate-900/80 border border-cyan-500/20">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-400 mb-2">
            <Sparkles className="w-3.5 h-3.5" /> AI-Synthesized Findings &amp; Explanation
          </div>
          <p className="text-sm text-slate-200 leading-relaxed whitespace-pre-line">
            {investigation.executive_summary || 'No summary generated.'}
          </p>
        </div>
      </div>

      {/* MITRE ATT&CK + CVE Intelligence */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-soc-card border border-soc-border rounded-xl p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100 mb-3">
            <BookOpen className="w-4 h-4 text-cyan-400" /> Mapped MITRE ATT&amp;CK Techniques (RAG-Verified)
          </div>
          {investigation.mitre_techniques?.length ? (
            <div className="space-y-2.5">
              {investigation.mitre_techniques.map((m, idx) => (
                <div key={idx} className="p-3 rounded-lg bg-soc-surface border border-soc-border">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-cyan-300">{m.technique_id}</span>
                    <span className="text-[11px] text-slate-400">{m.tactic}</span>
                  </div>
                  <div className="text-sm font-medium text-slate-100 mt-0.5">{m.name}</div>
                  <p className="text-xs text-slate-400 mt-1">{m.relevance}</p>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-400 italic">
              No active malicious MITRE ATT&amp;CK techniques mapped (e.g., confirmed benign activity or unmapped alert).
            </p>
          )}
        </div>

        <div className="bg-soc-card border border-soc-border rounded-xl p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100 mb-3">
            <AlertTriangle className="w-4 h-4 text-orange-400" /> Associated CVE References (RAG-Verified)
          </div>
          {investigation.cve_references?.length ? (
            <div className="space-y-2.5">
              {investigation.cve_references.map((c, idx) => (
                <div key={idx} className="p-3 rounded-lg bg-soc-surface border border-soc-border">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-bold text-orange-300">{c.cve_id}</span>
                    {c.severity && <SeverityBadge severity={c.severity} />}
                  </div>
                  <p className="text-xs text-slate-300 mt-1.5">{c.relevance}</p>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-400 italic">
              No exploited or directly relevant CVE vulnerabilities confirmed for this alert.
            </p>
          )}
        </div>
      </div>

      {/* Recommended Response Actions */}
      <div className="bg-soc-card border border-soc-border rounded-xl p-5">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" /> Recommended Analyst Response Actions (Advisory Only)
          </div>
          <span className="text-[11px] text-slate-400">Requires human execution — read-only prototype</span>
        </div>
        <div className="space-y-2.5">
          {(investigation.recommended_actions || []).map((act, idx) => (
            <div key={idx} className="p-3.5 rounded-lg bg-soc-surface border border-soc-border flex items-start gap-3">
              <span className="font-mono text-xs text-cyan-400 mt-0.5">0{idx + 1}</span>
              <div className="flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium text-slate-100">{act.action}</span>
                  <span className="text-[10px] uppercase font-semibold px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
                    Priority: {act.priority}
                  </span>
                </div>
                <p className="text-xs text-slate-400 mt-1">{act.rationale}</p>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
