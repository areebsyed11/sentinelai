import React from 'react'
import {
  Brain,
  CheckCircle2,
  Database,
  FileSearch,
  Loader2,
  RefreshCw,
  Scale,
  ShieldAlert,
} from 'lucide-react'
import type { AgentTraceItem } from '../types'

interface Props {
  architectureMode: string
  status: string
  activeAgent?: string | null
  traces: AgentTraceItem[]
  criticLoopsUsed: number
}

const AGENTS = [
  { key: 'Orchestrator Agent', short: 'Orchestrator', role: 'Plan, Delegate & Report', icon: Brain },
  { key: 'Log Analyst Agent', short: 'Log Analyst', role: 'Auth / Net / Endpoint Logs', icon: FileSearch },
  { key: 'Context Agent', short: 'Context Agent', role: 'User, Asset & History', icon: Database },
  { key: 'Threat Intelligence Agent', short: 'Threat Intel', role: 'MITRE & CVE RAG + IOCs', icon: ShieldAlert },
  { key: 'Critic Agent', short: 'Critic Agent', role: 'Verify & Benign Challenge', icon: Scale },
]

export const AgentGraphVisualizer: React.FC<Props> = ({
  architectureMode,
  status,
  activeAgent,
  traces,
  criticLoopsUsed,
}) => {
  if (architectureMode === 'single_prompt' || architectureMode === 'single_agent') {
    return (
      <div className="bg-soc-card border border-soc-border rounded-xl p-4 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-amber-500/15 border border-amber-500/30 flex items-center justify-center text-amber-300">
            <Brain className="w-5 h-5" />
          </div>
          <div>
            <div className="text-sm font-semibold text-slate-100">
              Baseline Mode:{' '}
              {architectureMode === 'single_prompt'
                ? 'Single-Prompt LLM (No Tools / No RAG)'
                : 'Single Generalist Agent (Tools + RAG, No Critic)'}
            </div>
            <div className="text-xs text-slate-400">
              Running baseline architecture for comparison against SentinelAI&apos;s 5-agent workflow.
            </div>
          </div>
        </div>
        <span className="text-xs font-mono text-slate-400">{traces.length} step(s)</span>
      </div>
    )
  }

  const completedAgents = new Set(traces.map((t) => t.agent_name))

  return (
    <div className="bg-soc-card border border-soc-border rounded-xl p-4">
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
            LangGraph Multi-Agent Pipeline
          </span>
          {criticLoopsUsed > 0 && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30 text-xs">
              <RefreshCw className="w-3 h-3" /> Critic Re-investigation Loop x{criticLoopsUsed}
            </span>
          )}
        </div>
        <span className="text-xs text-slate-400 font-mono">
          {status === 'running' ? 'Live Streaming...' : `${traces.length} trace steps recorded`}
        </span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-5 gap-3">
        {AGENTS.map((ag, idx) => {
          const Icon = ag.icon
          const isSkipped = architectureMode === 'multi_agent_no_critic' && ag.key === 'Critic Agent'
          const isActive = status === 'running' && activeAgent === ag.key
          const isDone = !isSkipped && completedAgents.has(ag.key) && !isActive
          const stepCount = traces.filter((t) => t.agent_name === ag.key).length

          let borderCls = 'border-soc-border bg-soc-surface/60'
          if (isSkipped) borderCls = 'border-slate-800 bg-slate-900/40 opacity-50'
          else if (isActive) borderCls = 'border-cyan-400 bg-cyan-500/10 shadow-[0_0_15px_rgba(6,182,212,0.18)]'
          else if (isDone) borderCls = 'border-emerald-500/40 bg-emerald-500/5'

          return (
            <div key={ag.key} className={`rounded-lg border p-3 transition-all ${borderCls}`}>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[10px] font-mono text-slate-400">0{idx + 1}</span>
                {isSkipped ? (
                  <span className="text-[10px] text-slate-500 uppercase">Disabled</span>
                ) : isActive ? (
                  <Loader2 className="w-4 h-4 text-cyan-400 animate-spin" />
                ) : isDone ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                ) : (
                  <span className="w-2 h-2 rounded-full bg-slate-600" />
                )}
              </div>
              <div className="flex items-center gap-2">
                <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-cyan-300' : isDone ? 'text-emerald-300' : 'text-slate-400'}`} />
                <span className="text-xs font-semibold text-slate-100 truncate">{ag.short}</span>
              </div>
              <div className="text-[11px] text-slate-400 mt-1 leading-tight">{ag.role}</div>
              {stepCount > 0 && (
                <div className="mt-2 text-[10px] font-mono text-cyan-300/80">
                  {stepCount} action{stepCount > 1 ? 's' : ''}
                </div>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}
