import React, { useEffect, useState } from 'react'
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  CheckSquare,
  Clock,
  Database,
  Play,
  ShieldAlert,
  Sparkles,
} from 'lucide-react'
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api } from '../api/client'
import { ArchitectureBadge, CategoryBadge, SeverityBadge, VerdictBadge } from '../components/SeverityBadge'
import type { NavPage } from '../components/Sidebar'
import type { AlertItem, InvestigationSummary, OverviewStats } from '../types'

interface Props {
  onNavigate: (page: NavPage) => void
  onOpenInvestigation: (id: string) => void
  onStartQuickInvestigation: (alertId: string) => void
}

export const OverviewPage: React.FC<Props> = ({
  onNavigate,
  onOpenInvestigation,
  onStartQuickInvestigation,
}) => {
  const [stats, setStats] = useState<OverviewStats | null>(null)
  const [recentInvs, setRecentInvs] = useState<InvestigationSummary[]>([])
  const [openAlerts, setOpenAlerts] = useState<AlertItem[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    Promise.all([
      api.getOverview(),
      api.listInvestigations(),
      api.listAlerts({ status: 'open' }),
    ])
      .then(([ov, invs, alerts]) => {
        setStats(ov)
        setRecentInvs(invs.slice(0, 6))
        setOpenAlerts(alerts.slice(0, 5))
      })
      .finally(() => setLoading(false))
  }, [])

  if (loading || !stats) {
    return <div className="p-8 text-slate-400 text-sm">Loading SOC telemetry...</div>
  }

  const verdictData = [
    { name: 'Confirmed', count: stats.verdict_distribution.confirmed_incident || 0, color: '#f43f5e' },
    { name: 'Suspicious', count: stats.verdict_distribution.suspicious || 0, color: '#f59e0b' },
    { name: 'False Positive', count: stats.verdict_distribution.false_positive || 0, color: '#10b981' },
  ]

  const categoryData = Object.entries(stats.alert_categories || {}).map(([k, v]) => ({
    name: k.replace(/_/g, ' '),
    count: v,
  }))

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">SOC Command Overview</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Autonomous multi-agent alert triage, MITRE/CVE RAG intelligence, and human-in-the-loop oversight.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={() => onNavigate('alerts')}
            className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition-colors inline-flex items-center gap-1.5"
          >
            <AlertOctagon className="w-4 h-4" /> Open Alert Queue
          </button>
          <button
            onClick={() => onNavigate('evaluation')}
            className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-soc-card border border-soc-border hover:border-cyan-500/50 text-slate-200 transition-colors inline-flex items-center gap-1.5"
          >
            <Sparkles className="w-4 h-4 text-cyan-400" /> Evaluation Lab
          </button>
        </div>
      </div>

      {/* Warning banner if API key not set yet */}
      {!stats.llm.key_configured && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/35 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <ShieldAlert className="w-5 h-5 text-amber-400 shrink-0" />
            <div>
              <div className="text-sm font-semibold text-amber-200">
                LLM API Key Not Configured ({stats.llm.provider} / {stats.llm.model})
              </div>
              <div className="text-xs text-amber-200/80">
                You can browse the labeled scenarios, inspect correlated logs, and search the ChromaDB RAG KB right now. Add
                your Groq / xAI Grok / Gemini API key (or switch to local Ollama) in Settings to run live AI investigations.
              </div>
            </div>
          </div>
          <button
            onClick={() => onNavigate('settings')}
            className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-amber-400 text-slate-950 hover:bg-amber-300"
          >
            Configure LLM
          </button>
        </div>
      )}

      {/* KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-soc-card border border-soc-border rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Total Security Alerts</span>
            <AlertOctagon className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-3xl font-bold text-slate-100 mt-2">{stats.total_alerts}</div>
          <div className="text-xs text-slate-400 mt-1">{stats.open_alerts} open awaiting triage</div>
        </div>

        <div className="bg-soc-card border border-soc-border rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Pending Human Approvals</span>
            <CheckSquare className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-3xl font-bold text-amber-300 mt-2">{stats.pending_approvals}</div>
          <div className="text-xs text-slate-400 mt-1">High-severity or low-confidence cases</div>
        </div>

        <div className="bg-soc-card border border-soc-border rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Avg Evidence Quality</span>
            <Database className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-3xl font-bold text-emerald-300 mt-2">
            {stats.completed_investigations ? `${stats.avg_evidence_quality}` : '—'}
            {stats.completed_investigations > 0 && <span className="text-base text-slate-400">/100</span>}
          </div>
          <div className="text-xs text-slate-400 mt-1">{stats.kb_documents} RAG MITRE/CVE docs indexed</div>
        </div>

        <div className="bg-soc-card border border-soc-border rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Avg Investigation Time</span>
            <Clock className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="text-3xl font-bold text-slate-100 mt-2">
            {stats.completed_investigations ? `${stats.avg_investigation_time_sec}s` : '—'}
          </div>
          <div className="text-xs text-slate-400 mt-1">{stats.completed_investigations} completed runs</div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-soc-card border border-soc-border rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-100 mb-1">Alert Scenarios by Category</h3>
          <p className="text-xs text-slate-400 mb-4">All 5 proposal categories represented with labeled ground truth</p>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={categoryData}>
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} tickLine={false} />
                <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} tickLine={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', border: '1px solid #1e2c45', borderRadius: 8 }}
                />
                <Bar dataKey="count" fill="#06b6d4" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-soc-card border border-soc-border rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-100 mb-1">Completed Investigation Verdicts</h3>
          <p className="text-xs text-slate-400 mb-4">Real verdicts persisted in SQLite across all runs</p>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={verdictData}>
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} tickLine={false} />
                <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} tickLine={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', border: '1px solid #1e2c45', borderRadius: 8 }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {verdictData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Bottom 2 columns: Quick-launch Open Alerts + Recent Investigations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-soc-card border border-soc-border rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-slate-100">Priority Open Alerts</h3>
            <button
              onClick={() => onNavigate('alerts')}
              className="text-xs text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
            >
              View all <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="space-y-2.5">
            {openAlerts.length === 0 ? (
              <p className="text-xs text-slate-400 py-4 text-center">All queued alerts have been triaged.</p>
            ) : (
              openAlerts.map((a) => (
                <div
                  key={a.id}
                  className="p-3 rounded-lg bg-soc-surface border border-soc-border flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="font-mono text-xs text-cyan-400">{a.id}</span>
                      <CategoryBadge category={a.category} />
                      <SeverityBadge severity={a.initial_severity} />
                    </div>
                    <div className="text-xs font-medium text-slate-200 truncate">{a.title}</div>
                  </div>
                  <button
                    onClick={() => onStartQuickInvestigation(a.id)}
                    className="shrink-0 inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/35"
                  >
                    <Play className="w-3 h-3" /> Triage
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="bg-soc-card border border-soc-border rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-slate-100">Recent Investigations</h3>
            <button
              onClick={() => onNavigate('history')}
              className="text-xs text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
            >
              Full archive <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="space-y-2.5">
            {recentInvs.length === 0 ? (
              <div className="text-center py-8 text-xs text-slate-400">
                <Activity className="w-6 h-6 mx-auto mb-2 text-slate-600" />
                No investigations executed yet. Pick any alert to launch the 5-agent team!
              </div>
            ) : (
              recentInvs.map((inv) => (
                <button
                  key={inv.id}
                  onClick={() => onOpenInvestigation(inv.id)}
                  className="w-full text-left p-3 rounded-lg bg-soc-surface border border-soc-border hover:border-cyan-500/40 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-cyan-400">{inv.id}</span>
                      <VerdictBadge verdict={inv.verdict} />
                      <SeverityBadge severity={inv.severity} />
                    </div>
                    <ArchitectureBadge mode={inv.architecture_mode} />
                  </div>
                  <div className="text-xs text-slate-200 truncate">{inv.alert_title || inv.alert_id}</div>
                </button>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
