import React, { useEffect, useState } from 'react'
import { Eye, Play, Plus, Search, X } from 'lucide-react'
import { api } from '../api/client'
import { CategoryBadge, SeverityBadge, VerdictBadge } from '../components/SeverityBadge'
import type { AlertCreatePayload, AlertItem, ArchitectureMode, KnownEntities, SeverityType } from '../types'

interface Props {
  onStartInvestigation: (alertId: string, mode: ArchitectureMode) => void
  onOpenInvestigation: (invId: string) => void
}

export const AlertsPage: React.FC<Props> = ({ onStartInvestigation, onOpenInvestigation }) => {
  const [alerts, setAlerts] = useState<AlertItem[]>([])
  const [category, setCategory] = useState('all')
  const [status, setStatus] = useState('all')
  const [search, setSearch] = useState('')
  const [selectedMode, setSelectedMode] = useState<ArchitectureMode>('multi_agent')
  const [loading, setLoading] = useState(true)

  const [previewAlert, setPreviewAlert] = useState<AlertItem | null>(null)
  const [previewLogs, setPreviewLogs] = useState<any>(null)
  const [showCreateModal, setShowCreateModal] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [entities, setEntities] = useState<KnownEntities | null>(null)
  const [form, setForm] = useState({
    title: '',
    category: 'suspicious_login',
    source_system: 'Custom SIEM Rule',
    initial_severity: 'medium' as SeverityType,
    description: '',
    affected_user: '',
    affected_host: '',
    source_ip: '',
    indicatorsText: '',
  })

  const fetchAlerts = () => {
    setLoading(true)
    api
      .listAlerts({ category, status, search })
      .then(setAlerts)
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    fetchAlerts()
  }, [category, status])

  // Load known users / hosts / IPs / indicators for the custom-alert dropdowns
  useEffect(() => {
    if (showCreateModal && !entities) {
      api.getKnownEntities().then(setEntities).catch(() => setEntities({ users: [], hosts: [], ips: [], indicators: [] }))
    }
  }, [showCreateModal, entities])

  const handleUserChange = (username: string) => {
    const user = entities?.users.find((u) => u.value === username)
    const assignedHost = user?.hosts?.[0] || ''
    setForm((f) => ({ ...f, affected_user: username, affected_host: assignedHost || f.affected_host }))
  }

  const addIndicator = (value: string) => {
    if (!value) return
    setForm((f) => {
      const current = f.indicatorsText.split(',').map((x) => x.trim()).filter(Boolean)
      if (current.includes(value)) return f
      return { ...f, indicatorsText: [...current, value].join(', ') }
    })
  }

  const openPreview = async (alert: AlertItem) => {
    setPreviewAlert(alert)
    setPreviewLogs(null)
    try {
      const logs = await api.getAlertRelatedLogs(alert.id)
      setPreviewLogs(logs)
    } catch {
      setPreviewLogs({ error: 'Unable to fetch correlated logs' })
    }
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    try {
      const payload: AlertCreatePayload = {
        title: form.title,
        category: form.category,
        source_system: form.source_system,
        initial_severity: form.initial_severity,
        description: form.description,
        affected_user: form.affected_user || undefined,
        affected_host: form.affected_host || undefined,
        source_ip: form.source_ip || undefined,
        indicators: form.indicatorsText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      }
      await api.createAlert(payload)
      setShowCreateModal(false)
      setForm({
        title: '',
        category: 'suspicious_login',
        source_system: 'Custom SIEM Rule',
        initial_severity: 'medium',
        description: '',
        affected_user: '',
        affected_host: '',
        source_ip: '',
        indicatorsText: '',
      })
      fetchAlerts()
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Security Alert Queue</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            One labeled scenario per category (brute force, suspicious login, phishing, PowerShell, benign look-alike), plus your own custom alerts.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2 bg-soc-card border border-soc-border rounded-lg px-3 py-1.5 text-xs">
            <span className="text-slate-400">Run Mode:</span>
            <select
              value={selectedMode}
              onChange={(e) => setSelectedMode(e.target.value as ArchitectureMode)}
              className="bg-transparent text-cyan-300 font-medium focus:outline-none"
            >
              <option value="multi_agent" className="bg-slate-900">5-Agent SentinelAI (Full)</option>
              <option value="multi_agent_no_critic" className="bg-slate-900">Multi-Agent (No Critic)</option>
              <option value="single_agent" className="bg-slate-900">Single Agent (Tools+RAG)</option>
              <option value="single_prompt" className="bg-slate-900">Single-Prompt LLM Baseline</option>
            </select>
          </div>
          <button
            onClick={() => setShowCreateModal(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950"
          >
            <Plus className="w-4 h-4" /> Submit Custom Alert
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="bg-soc-card border border-soc-border rounded-xl p-3.5 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && fetchAlerts()}
            placeholder="Search alert title, user, host, or IP..."
            className="w-full pl-9 pr-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <select
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-xs text-slate-200"
        >
          <option value="all">All Categories</option>
          <option value="brute_force">Brute Force</option>
          <option value="suspicious_login">Suspicious Login</option>
          <option value="phishing">Phishing Indicators</option>
          <option value="suspicious_powershell">Suspicious PowerShell</option>
          <option value="benign_lookalike">Benign Look-Alikes</option>
        </select>

        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-xs text-slate-200"
        >
          <option value="all">All Statuses</option>
          <option value="open">Open</option>
          <option value="investigating">Investigating</option>
          <option value="awaiting_approval">Awaiting Approval</option>
          <option value="triaged">Triaged</option>
          <option value="resolved">Resolved</option>
        </select>

        <button
          onClick={fetchAlerts}
          className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
        >
          Apply
        </button>
      </div>

      {/* Alert Table */}
      <div className="bg-soc-card border border-soc-border rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-soc-border bg-soc-surface/70 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">Alert / Scenario</th>
                <th className="py-3 px-4">Category</th>
                <th className="py-3 px-4">Entities</th>
                <th className="py-3 px-4">Initial Sev</th>
                <th className="py-3 px-4">Latest Triage</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border text-sm">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    Loading alerts...
                  </td>
                </tr>
              ) : alerts.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-400">
                    No alerts match current filters.
                  </td>
                </tr>
              ) : (
                alerts.map((a) => (
                  <tr key={a.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3.5 px-4 max-w-md">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs text-cyan-400">{a.id}</span>
                        {a.scenario_id && (
                          <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                            {a.scenario_id}
                          </span>
                        )}
                      </div>
                      <div className="font-medium text-slate-100 mt-0.5">{a.title}</div>
                      <div className="text-xs text-slate-400 line-clamp-1 mt-0.5">{a.description}</div>
                    </td>
                    <td className="py-3.5 px-4">
                      <CategoryBadge category={a.category} />
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs text-slate-300 space-y-0.5">
                      {a.affected_user && <div>u: {a.affected_user}</div>}
                      {a.affected_host && <div>h: {a.affected_host}</div>}
                      {a.source_ip && <div className="text-slate-400">ip: {a.source_ip}</div>}
                    </td>
                    <td className="py-3.5 px-4">
                      <SeverityBadge severity={a.initial_severity} />
                    </td>
                    <td className="py-3.5 px-4">
                      {a.latest_investigation_id ? (
                        <button
                          onClick={() => onOpenInvestigation(a.latest_investigation_id!)}
                          className="space-y-1 text-left hover:opacity-80"
                        >
                          <VerdictBadge verdict={a.latest_verdict} />
                          <div className="text-[11px] font-mono text-cyan-400">
                            {a.latest_investigation_id}
                            {a.latest_confidence !== null && a.latest_confidence !== undefined
                              ? ` (${Math.round(a.latest_confidence * 100)}%)`
                              : ''}
                          </div>
                        </button>
                      ) : (
                        <span className="text-xs text-slate-500">Not investigated</span>
                      )}
                    </td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          onClick={() => openPreview(a)}
                          className="p-1.5 rounded-lg bg-soc-surface border border-soc-border hover:border-slate-500 text-slate-300"
                          title="Preview raw correlated logs"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => onStartInvestigation(a.id, selectedMode)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/35"
                        >
                          <Play className="w-3.5 h-3.5" /> Investigate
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

      {/* Preview Logs Modal */}
      {previewAlert && (
        <div className="fixed inset-0 bg-black/70 z-50 flex items-center justify-center p-4">
          <div className="bg-soc-card border border-soc-border rounded-xl max-w-3xl w-full max-h-[85vh] overflow-hidden flex flex-col">
            <div className="p-4 border-b border-soc-border flex items-center justify-between">
              <div>
                <div className="text-xs font-mono text-cyan-400">{previewAlert.id} • Read-Only Log Preview</div>
                <div className="text-sm font-semibold text-slate-100">{previewAlert.title}</div>
              </div>
              <button onClick={() => setPreviewAlert(null)} className="text-slate-400 hover:text-slate-200">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-4 overflow-y-auto space-y-3 text-xs">
              <div className="p-3 rounded-lg bg-soc-surface border border-soc-border">
                <div className="text-slate-400 mb-1">Alert Description</div>
                <div className="text-slate-200">{previewAlert.description}</div>
              </div>
              <div className="text-slate-300 font-semibold">
                Deterministic Correlated Logs ({previewLogs?.correlated_count ?? '...'})
              </div>
              {previewLogs?.timeline ? (
                previewLogs.timeline.map((ev: any) => (
                  <div key={ev.event_id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                    <div className="flex items-center justify-between font-mono text-cyan-300">
                      <span>
                        {ev.event_id} [{ev.source}]
                      </span>
                      <span className="text-slate-400">{ev.timestamp}</span>
                    </div>
                    <div className="text-slate-200">{ev.summary}</div>
                  </div>
                ))
              ) : (
                <div className="text-slate-400">Loading correlated logs...</div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Submit Custom Alert Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 bg-black/70 z-50 flex items-center justify-center p-4">
          <form
            onSubmit={handleCreate}
            className="bg-soc-card border border-soc-border rounded-xl max-w-3xl w-full p-5 space-y-4 max-h-[90vh] overflow-y-auto"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-100">Submit Custom Security Alert</h3>
              <button type="button" onClick={() => setShowCreateModal(false)} className="text-slate-400">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Alert Title *</label>
                <input
                  required
                  value={form.title}
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                  placeholder="e.g., Suspicious PowerShell Script Detected on Finance Laptop"
                  className="w-full px-3 py-2 rounded-lg bg-soc-surface border border-soc-border text-slate-100"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Category</label>
                  <select
                    value={form.category}
                    onChange={(e) => setForm({ ...form, category: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-soc-surface border border-soc-border text-slate-100"
                  >
                    <option value="brute_force">Brute Force</option>
                    <option value="suspicious_login">Suspicious Login</option>
                    <option value="phishing">Phishing</option>
                    <option value="suspicious_powershell">Suspicious PowerShell</option>
                    <option value="benign_lookalike">Benign Look-Alike</option>
                    <option value="custom">Custom</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Initial Severity</label>
                  <select
                    value={form.initial_severity}
                    onChange={(e) => setForm({ ...form, initial_severity: e.target.value as SeverityType })}
                    className="w-full px-3 py-2 rounded-lg bg-soc-surface border border-soc-border text-slate-100"
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Description *</label>
                <textarea
                  required
                  rows={3}
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                  placeholder="Describe the observed alert telemetry, behavior, or suspicious indicator..."
                  className="w-full px-3 py-2 rounded-lg bg-soc-surface border border-soc-border text-slate-100"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                <div>
                  <label className="block text-slate-400 mb-1">Affected User</label>
                  <select
                    value={form.affected_user}
                    onChange={(e) => handleUserChange(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-100 font-mono"
                  >
                    <option value="">— none —</option>
                    {entities?.users.map((u) => (
                      <option key={u.value} value={u.value} title={u.label}>
                        {u.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Affected Host</label>
                  <select
                    value={form.affected_host}
                    onChange={(e) => setForm({ ...form, affected_host: e.target.value })}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-100 font-mono"
                  >
                    <option value="">— none —</option>
                    {entities?.hosts.map((h) => (
                      <option key={h.value} value={h.value} title={h.label}>
                        {h.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Source IP</label>
                  <select
                    value={form.source_ip}
                    onChange={(e) => setForm({ ...form, source_ip: e.target.value })}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-100 font-mono"
                  >
                    <option value="">— none —</option>
                    {entities?.ips.map((ip) => (
                      <option key={ip.value} value={ip.value} title={ip.label}>
                        {ip.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              {!entities && <div className="text-slate-500">Loading known users, hosts and IPs...</div>}

              <div>
                <label className="block text-slate-400 mb-1">Indicators (comma-separated)</label>
                <div className="flex gap-2">
                  <input
                    value={form.indicatorsText}
                    onChange={(e) => setForm({ ...form, indicatorsText: e.target.value })}
                    placeholder="185.220.101.47, powershell.exe, cdn-update-helper.top"
                    className="flex-1 px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-100 font-mono"
                  />
                  <select
                    value=""
                    onChange={(e) => addIndicator(e.target.value)}
                    className="w-48 px-2 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-200"
                  >
                    <option value="">+ Add known indicator</option>
                    {form.source_ip && <option value={form.source_ip}>Selected source IP ({form.source_ip})</option>}
                    {form.affected_host && <option value={form.affected_host}>Selected host ({form.affected_host})</option>}
                    {entities?.indicators.map((i) => (
                      <option key={i.value} value={i.value} title={i.label}>
                        {i.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                className="px-3.5 py-2 rounded-lg text-xs text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 disabled:opacity-50"
              >
                {submitting ? 'Submitting...' : 'Create Alert'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  )
}
