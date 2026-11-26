import React from 'react'
import {
  Activity,
  AlertOctagon,
  BarChart3,
  CheckSquare,
  History,
  LayoutDashboard,
  Lock,
  Settings,
  Shield,
} from 'lucide-react'
import type { LLMStatus } from '../types'

export type NavPage =
  | 'overview'
  | 'alerts'
  | 'investigation'
  | 'approvals'
  | 'history'
  | 'evaluation'
  | 'settings'

interface SidebarProps {
  currentPage: NavPage
  onNavigate: (page: NavPage) => void
  pendingApprovals: number
  llm?: LLMStatus
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentPage,
  onNavigate,
  pendingApprovals,
  llm,
}) => {
  const navItems: { id: NavPage; label: string; icon: any; badge?: number }[] = [
    { id: 'overview', label: 'SOC Overview', icon: LayoutDashboard },
    { id: 'alerts', label: 'Alert Queue', icon: AlertOctagon },
    { id: 'investigation', label: 'Live Workbench', icon: Activity },
    { id: 'approvals', label: 'Human Approvals', icon: CheckSquare, badge: pendingApprovals },
    { id: 'history', label: 'Report History', icon: History },
    { id: 'evaluation', label: 'Evaluation Lab', icon: BarChart3 },
    { id: 'settings', label: 'LLM & RAG KB', icon: Settings },
  ]

  return (
    <aside className="w-64 shrink-0 bg-soc-surface border-r border-soc-border flex flex-col min-h-screen">
      <div className="p-5 border-b border-soc-border">
        <div className="flex items-center gap-2.5">
          <div className="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center text-cyan-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <div className="text-base font-bold tracking-tight text-slate-100">SentinelAI</div>
            <div className="text-[11px] text-cyan-400 font-mono">Multi-Agent SOC</div>
          </div>
        </div>
      </div>

      <nav className="flex-1 p-3 space-y-1">
        {navItems.map((item) => {
          const Icon = item.icon
          const active = currentPage === item.id
          return (
            <button
              key={item.id}
              onClick={() => onNavigate(item.id)}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                active
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
              }`}
            >
              <span className="flex items-center gap-2.5">
                <Icon className="w-4 h-4" />
                {item.label}
              </span>
              {item.badge !== undefined && item.badge > 0 && (
                <span className="px-2 py-0.5 text-[11px] font-bold rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/40">
                  {item.badge}
                </span>
              )}
            </button>
          )
        })}
      </nav>

      {/* Bottom status panel */}
      <div className="p-3 border-t border-soc-border space-y-2">
        <div className="p-2.5 rounded-lg bg-soc-card border border-soc-border text-xs">
          <div className="flex items-center justify-between">
            <span className="text-slate-400">LLM Engine</span>
            <span
              className={`inline-flex items-center gap-1 font-mono text-[11px] ${
                llm?.key_configured ? 'text-emerald-400' : 'text-amber-400'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  llm?.key_configured ? 'bg-emerald-400' : 'bg-amber-400 animate-pulse'
                }`}
              />
              {llm?.key_configured ? 'Ready' : 'Key Needed'}
            </span>
          </div>
          <div className="font-mono text-[11px] text-slate-200 truncate mt-1">
            {llm ? `${llm.provider} / ${llm.model}` : 'Loading...'}
          </div>
        </div>

        <div className="px-2.5 py-2 rounded-lg bg-emerald-500/5 border border-emerald-500/20 flex items-center gap-2 text-[11px] text-emerald-300">
          <Lock className="w-3.5 h-3.5 shrink-0" />
          <span>Read-Only Sandbox Mode</span>
        </div>
      </div>
    </aside>
  )
}
