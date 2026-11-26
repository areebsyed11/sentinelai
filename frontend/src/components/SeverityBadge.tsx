import React from 'react'

export const SeverityBadge: React.FC<{ severity?: string | null }> = ({ severity }) => {
  const s = (severity || 'unknown').toLowerCase()
  const styles: Record<string, string> = {
    critical: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
    high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    low: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    unknown: 'bg-slate-700/40 text-slate-300 border-slate-600/40',
  }
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-xs font-semibold uppercase tracking-wider rounded border ${
        styles[s] || styles.unknown
      }`}
    >
      {s}
    </span>
  )
}

export const VerdictBadge: React.FC<{ verdict?: string | null }> = ({ verdict }) => {
  if (!verdict) {
    return (
      <span className="inline-flex items-center px-2.5 py-0.5 text-xs font-medium rounded border bg-slate-800 text-slate-400 border-slate-700">
        Pending
      </span>
    )
  }
  const v = verdict.toLowerCase()
  const map: Record<string, { label: string; cls: string }> = {
    confirmed_incident: {
      label: 'Confirmed Incident',
      cls: 'bg-rose-500/20 text-rose-200 border-rose-500/40',
    },
    suspicious: {
      label: 'Suspicious',
      cls: 'bg-amber-500/20 text-amber-200 border-amber-500/40',
    },
    false_positive: {
      label: 'False Positive',
      cls: 'bg-emerald-500/20 text-emerald-200 border-emerald-500/40',
    },
  }
  const cfg = map[v] || { label: v, cls: 'bg-slate-700 text-slate-200 border-slate-600' }
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 text-xs font-semibold rounded border ${cfg.cls}`}>
      {cfg.label}
    </span>
  )
}

export const CategoryBadge: React.FC<{ category: string }> = ({ category }) => {
  const labels: Record<string, string> = {
    brute_force: 'Brute Force',
    suspicious_login: 'Suspicious Login',
    phishing: 'Phishing',
    suspicious_powershell: 'PowerShell',
    benign_lookalike: 'Benign Look-Alike',
    custom: 'Custom',
  }
  return (
    <span className="inline-flex items-center px-2 py-0.5 text-xs font-medium rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/25">
      {labels[category] || category}
    </span>
  )
}

export const ArchitectureBadge: React.FC<{ mode: string }> = ({ mode }) => {
  const labels: Record<string, { label: string; cls: string }> = {
    multi_agent: {
      label: '5-Agent SentinelAI',
      cls: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
    },
    multi_agent_no_critic: {
      label: 'Multi-Agent (No Critic)',
      cls: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/35',
    },
    single_agent: {
      label: 'Single Agent (Tools+RAG)',
      cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    },
    single_prompt: {
      label: 'Single-Prompt LLM',
      cls: 'bg-slate-700/50 text-slate-300 border-slate-600/50',
    },
  }
  const cfg = labels[mode] || { label: mode, cls: 'bg-slate-800 text-slate-300 border-slate-700' }
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-xs font-medium rounded border ${cfg.cls}`}>
      {cfg.label}
    </span>
  )
}
