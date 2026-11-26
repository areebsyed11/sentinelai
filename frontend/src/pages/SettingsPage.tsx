import React, { useEffect, useState } from 'react'
import { CheckCircle2, Database, KeyRound, Loader2, Search, ShieldCheck, XCircle } from 'lucide-react'
import { api } from '../api/client'
import type { LLMStatus } from '../types'

interface Props {
  onConfigUpdated: () => void
}

export const SettingsPage: React.FC<Props> = ({ onConfigUpdated }) => {
  const [status, setStatus] = useState<LLMStatus | null>(null)
  const [provider, setProvider] = useState('groq')
  const [model, setModel] = useState('openai/gpt-oss-20b')
  const [apiKey, setApiKey] = useState('')
  const [ollamaUrl, setOllamaUrl] = useState('http://localhost:11434')
  const [maxLoops, setMaxLoops] = useState(1)
  const [hitlThresh, setHitlThresh] = useState(0.7)

  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<{ connected: boolean; message: string } | null>(null)

  // Live RAG KB Explorer
  const [kbStats, setKbStats] = useState<any>(null)
  const [kbQuery, setKbQuery] = useState('encoded PowerShell download cradle LSASS dump')
  const [kbSource, setKbSource] = useState('all')
  const [kbHits, setKbHits] = useState<any[]>([])

  useEffect(() => {
    api.getLLMConfig().then((cfg) => {
      setStatus(cfg)
      setProvider(cfg.provider)
      setModel(cfg.model)
      setOllamaUrl(cfg.ollama_base_url)
      setMaxLoops(cfg.max_critic_loops)
      setHitlThresh(cfg.hitl_confidence_threshold)
    })
    api.getKBStats().then(setKbStats)
  }, [])

  const onProviderChange = (p: string) => {
    setProvider(p)
    const def = status?.providers?.[p]?.default_model
    if (def) setModel(def)
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    setTestResult(null)
    try {
      const updated = await api.updateLLMConfig({
        llm_provider: provider,
        llm_model: model,
        api_key: apiKey || undefined,
        ollama_base_url: ollamaUrl,
        max_critic_loops: maxLoops,
        hitl_confidence_threshold: hitlThresh,
      })
      setStatus(updated)
      setApiKey('')
      onConfigUpdated()
    } finally {
      setSaving(false)
    }
  }

  const handleTest = async () => {
    setTesting(true)
    setTestResult(null)
    try {
      const res = await api.testLLM()
      setTestResult(res)
    } finally {
      setTesting(false)
    }
  }

  const runKbSearch = async (e?: React.FormEvent) => {
    e?.preventDefault()
    if (!kbQuery.trim()) return
    const res = await api.searchKB(kbQuery, kbSource)
    setKbHits(res.results || [])
  }

  const currentProviderMeta = status?.providers?.[provider]

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">LLM Engine &amp; RAG Knowledge Base</h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Pluggable LLM configuration (Groq, xAI Grok, Google Gemini, or local Ollama) and live ChromaDB MITRE/CVE search.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* LLM Settings Card */}
        <form onSubmit={handleSave} className="bg-soc-card border border-soc-border rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
              <KeyRound className="w-5 h-5 text-cyan-400" /> LLM Provider Configuration
            </div>
            <span
              className={`text-xs font-mono px-2.5 py-0.5 rounded border ${
                status?.key_configured
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                  : 'bg-amber-500/15 text-amber-300 border-amber-500/35'
              }`}
            >
              {status?.key_configured ? 'Key Configured' : 'API Key Needed'}
            </span>
          </div>

          <div className="space-y-3 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Provider</label>
              <select
                value={provider}
                onChange={(e) => onProviderChange(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-soc-surface border border-soc-border text-slate-100"
              >
                <option value="groq">Groq Cloud (Free Open-Source LLMs — console.groq.com)</option>
                <option value="xai">xAI Grok API (console.x.ai)</option>
                <option value="gemini">Google Gemini Free Tier (aistudio.google.com)</option>
                <option value="ollama">Ollama (100% Local Offline CPU/GPU)</option>
                <option value="openai_compatible">OpenAI-Compatible Endpoint</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-400 mb-1">Model Name</label>
              <input
                value={model}
                onChange={(e) => setModel(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-soc-surface border border-soc-border text-slate-100 font-mono"
              />
              {currentProviderMeta?.recommended_models?.length ? (
                <div className="flex flex-wrap gap-1.5 mt-1.5">
                  {currentProviderMeta.recommended_models.map((m) => (
                    <button
                      type="button"
                      key={m}
                      onClick={() => setModel(m)}
                      className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-[11px] font-mono text-cyan-300"
                    >
                      {m}
                    </button>
                  ))}
                </div>
              ) : null}
            </div>

            {provider !== 'ollama' ? (
              <div>
                <label className="block text-slate-400 mb-1">
                  API Key ({currentProviderMeta?.key_env_var || 'API_KEY'}) — saved locally to backend/.env
                </label>
                <input
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder={status?.key_configured ? '•••••••• (already configured — paste to replace)' : 'Paste your API key here...'}
                  className="w-full px-3 py-2 rounded-lg bg-soc-surface border border-soc-border text-slate-100 font-mono"
                />
              </div>
            ) : (
              <div>
                <label className="block text-slate-400 mb-1">Ollama Base URL</label>
                <input
                  value={ollamaUrl}
                  onChange={(e) => setOllamaUrl(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-soc-surface border border-soc-border text-slate-100 font-mono"
                />
              </div>
            )}

            <div className="grid grid-cols-2 gap-3 pt-1">
              <div>
                <label className="block text-slate-400 mb-1">Max Critic Re-investigation Loops</label>
                <input
                  type="number"
                  min={0}
                  max={2}
                  value={maxLoops}
                  onChange={(e) => setMaxLoops(Number(e.target.value))}
                  className="w-full px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-100 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">HITL Confidence Threshold</label>
                <input
                  type="number"
                  step={0.05}
                  min={0.3}
                  max={0.95}
                  value={hitlThresh}
                  onChange={(e) => setHitlThresh(Number(e.target.value))}
                  className="w-full px-3 py-1.5 rounded-lg bg-soc-surface border border-soc-border text-slate-100 font-mono"
                />
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 pt-2">
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 disabled:opacity-50"
            >
              {saving ? 'Saving...' : 'Save Settings'}
            </button>
            <button
              type="button"
              onClick={handleTest}
              disabled={testing}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-soc-surface border border-soc-border hover:border-cyan-500/50 text-slate-200 inline-flex items-center gap-1.5"
            >
              {testing && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              Test Live Connection
            </button>
          </div>

          {testResult && (
            <div
              className={`p-3 rounded-lg text-xs flex items-center gap-2 border ${
                testResult.connected
                  ? 'bg-emerald-500/10 border-emerald-500/35 text-emerald-300'
                  : 'bg-rose-500/10 border-rose-500/35 text-rose-200'
              }`}
            >
              {testResult.connected ? (
                <CheckCircle2 className="w-4 h-4 shrink-0" />
              ) : (
                <XCircle className="w-4 h-4 shrink-0" />
              )}
              <span>{testResult.message}</span>
            </div>
          )}

          <div className="p-3 rounded-lg bg-emerald-500/5 border border-emerald-500/20 text-xs text-emerald-300 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            Read-only enforcement active: Agents cannot modify hosts, block IPs, or execute live containment.
          </div>
        </form>

        {/* Interactive RAG Knowledge Base Explorer */}
        <div className="bg-soc-card border border-soc-border rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
              <Database className="w-5 h-5 text-cyan-400" /> ChromaDB RAG Knowledge Base
            </div>
            {kbStats && (
              <span className="font-mono text-[11px] text-cyan-300 bg-cyan-500/10 px-2 py-0.5 rounded border border-cyan-500/25">
                {kbStats.total_documents} docs ({kbStats.mitre_techniques_count} MITRE • {kbStats.cve_records_count} CVE)
              </span>
            )}
          </div>

          {kbStats && (
            <div className="text-xs font-mono text-slate-400">
              Vector Store: ChromaDB • Embeddings: <span className="text-slate-200">{kbStats.embedding_backend}</span>
            </div>
          )}

          <form onSubmit={runKbSearch} className="flex gap-2">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                value={kbQuery}
                onChange={(e) => setKbQuery(e.target.value)}
                placeholder="Query MITRE ATT&CK or CVEs..."
                className="w-full pl-9 pr-3 py-2 rounded-lg bg-soc-surface border border-soc-border text-xs text-slate-100"
              />
            </div>
            <select
              value={kbSource}
              onChange={(e) => setKbSource(e.target.value)}
              className="px-2.5 py-2 rounded-lg bg-soc-surface border border-soc-border text-xs text-slate-200"
            >
              <option value="all">All</option>
              <option value="mitre_attack">MITRE</option>
              <option value="cve">CVE</option>
            </select>
            <button
              type="submit"
              className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950"
            >
              Search
            </button>
          </form>

          <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
            {kbHits.length === 0 ? (
              <div className="text-xs text-slate-400 py-8 text-center">
                Click Search to test live vector retrieval from ChromaDB (works even without an LLM API key).
              </div>
            ) : (
              kbHits.map((h) => (
                <div key={h.doc_id} className="p-3 rounded-lg bg-soc-surface border border-soc-border space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-cyan-300">{h.doc_id}</span>
                    <span className="font-mono text-[11px] text-emerald-400">
                      sim: {h.similarity_score} • {h.source_type}
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-slate-100">{h.title}</div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">{h.snippet}</p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
