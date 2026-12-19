import clsx from 'clsx'
import { Check, ExternalLink, Zap } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AgentKey } from '../components/badges'
import { Button, ErrorNote, Field, Loading, PageHeader, Panel, Segmented, Select } from '../components/ui'
import { api } from '../lib/api'
import { duration } from '../lib/format'

const ROLES = ['orchestrator', 'log_analyst', 'context', 'threat_intel', 'critic']

export function SettingsPage() {
  const status = useQuery({ queryKey: ['status'], queryFn: () => api.get('/api/system/status') })
  if (!status.data) return <Loading />
  const s = status.data
  return (
    <div>
      <PageHeader
        eyebrow="System"
        title="Models & settings"
        description="SentinelAI is model-agnostic: every agent can run on a different provider and model, hosted or local. Keys are stored in backend/.env on this machine only."
      />
      <div className="space-y-4">
        <Providers providers={s.providers} ollama={s.ollama_models} />
        <Models models={s.models} />
        <Assignment s={s} />
        <Behaviour settings={s.settings} />
      </div>
    </div>
  )
}

function useSave() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (values: Record<string, any>) => api.put('/api/system/settings', { values }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['status'] })
      qc.invalidateQueries({ queryKey: ['agents'] })
    },
  })
}

function Providers({ providers, ollama }: { providers: any[]; ollama: string[] | null }) {
  const save = useSave()
  const [keys, setKeys] = useState<Record<string, string>>({})
  return (
    <Panel title="Providers" eyebrow="Credentials and rate limits" flush>
      <div className="divide-y divide-line">
        {providers.map((p) => (
          <div key={p.id} className="grid items-center gap-3 px-4 py-3 md:grid-cols-[220px_1fr_360px]">
            <div>
              <div className="flex items-center gap-2">
                <span className={clsx('h-2 w-2 rounded-full', p.ready ? 'bg-ok' : 'bg-line-strong')} />
                <span className="text-sm font-medium text-ink">{p.label}</span>
              </div>
              <div className="mt-0.5 font-mono text-2xs text-ink-3">
                {p.env_var}
                {p.rpm ? ` · ${p.rpm} req/min` : ''}
              </div>
            </div>
            <div className="text-xs text-ink-2">
              {p.notes}{' '}
              <a href={p.signup} target="_blank" rel="noreferrer" className="inline-flex items-center gap-0.5 text-accent hover:underline">
                {p.needs_key ? 'get a key' : 'download'} <ExternalLink size={11} />
              </a>
              {p.id === 'ollama' && (
                <div className="mt-1 text-ink-3">
                  {ollama ? (
                    <>Running with {ollama.length} model(s): <span className="font-mono">{ollama.join(', ') || 'none pulled yet'}</span></>
                  ) : (
                    <>
                      Not running. Install Ollama, then <span className="font-mono text-ink-2">ollama pull qwen2.5:3b</span> and{' '}
                      <span className="font-mono text-ink-2">ollama pull llama3.2:3b</span>.
                    </>
                  )}
                </div>
              )}
            </div>
            {p.needs_key ? (
              <div className="flex gap-2">
                <input
                  type="password"
                  autoComplete="off"
                  className="input font-mono text-xs"
                  placeholder={p.ready ? 'configured · paste to replace' : 'paste API key'}
                  value={keys[p.id] ?? ''}
                  onChange={(e) => setKeys({ ...keys, [p.id]: e.target.value })}
                />
                <Button
                  size="sm"
                  className="h-8"
                  disabled={!keys[p.id]}
                  loading={save.isPending && save.variables?.[p.env_var.toLowerCase()] !== undefined}
                  onClick={() => save.mutate({ [p.env_var.toLowerCase()]: keys[p.id] }, { onSuccess: () => setKeys({ ...keys, [p.id]: '' }) })}
                >
                  Save
                </Button>
              </div>
            ) : (
              <div className="text-xs text-ink-3">No key needed. Local inference, no data leaves the machine.</div>
            )}
          </div>
        ))}
      </div>
      {save.isError && (
        <div className="px-4 pb-3">
          <ErrorNote error={save.error} />
        </div>
      )}
    </Panel>
  )
}

function Models({ models }: { models: any[] }) {
  const [results, setResults] = useState<Record<string, any>>({})
  const test = useMutation({
    mutationFn: (spec: string) => api.post('/api/system/test-model', { spec }),
    onSuccess: (r: any) => setResults((x) => ({ ...x, [r.spec]: r })),
  })
  return (
    <Panel title="Model catalogue" eyebrow="Tested with the same agents, tools and prompts" flush>
      <table className="w-full table-fixed">
        <thead className="table-head">
          <tr>
            <th className="w-[280px]">Model</th>
            <th className="w-[160px]">Vendor</th>
            <th className="w-[110px] text-right">Parameters</th>
            <th className="w-[90px]">Weights</th>
            <th>Connection test</th>
          </tr>
        </thead>
        <tbody>
          {models.map((m) => {
            const r = results[m.spec]
            return (
              <tr key={m.spec} className="row">
                <td className="px-3 py-2">
                  <div className="flex items-center gap-2">
                    <span className={clsx('h-1.5 w-1.5 rounded-full', m.ready ? 'bg-ok' : 'bg-line-strong')} />
                    <span className="font-mono text-xs text-ink">{m.spec}</span>
                  </div>
                </td>
                <td className="px-3 py-2 text-xs text-ink-2">{m.vendor}</td>
                <td className="num px-3 py-2 text-right font-mono text-xs text-ink-2">
                  {m.params_b ? `${m.params_b}B` : '–'}
                  {m.active_b && m.active_b !== m.params_b ? <span className="text-ink-3"> ({m.active_b}B act.)</span> : ''}
                </td>
                <td className="px-3 py-2 text-xs text-ink-2">{m.open_weights ? 'open' : m.open_weights === false ? 'closed' : '–'}</td>
                <td className="px-3 py-2">
                  <div className="flex items-center gap-3">
                    <Button size="sm" icon={<Zap size={12} />} disabled={!m.ready} loading={test.isPending && test.variables === m.spec} onClick={() => test.mutate(m.spec)}>
                      Test
                    </Button>
                    {r && (
                      <span className={clsx('truncate text-xs', r.ok ? 'text-ok' : 'text-bad')} title={r.error ?? r.reply}>
                        {r.ok ? (
                          <>
                            <Check size={12} className="mr-1 inline" />
                            {duration(r.latency_ms)} · “{r.reply}”
                          </>
                        ) : (
                          r.error
                        )}
                      </span>
                    )}
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </Panel>
  )
}

function Assignment({ s }: { s: any }) {
  const save = useSave()
  const ready = (s.models as any[]).filter((m) => m.ready).map((m) => m.spec)
  const [vals, setVals] = useState<Record<string, string>>({})
  useEffect(() => {
    setVals({
      default_model: s.settings.default_model,
      judge_model: s.settings.judge_model,
      ...Object.fromEntries(ROLES.map((r) => [`model_${r}`, s.settings[`model_${r}`] ?? ''])),
    })
  }, [s.settings])
  const opts = (allowEmpty: boolean) => [
    ...(allowEmpty ? [{ value: '', label: 'Use default model' }] : []),
    ...Array.from(new Set([...ready, ...Object.values(vals).filter(Boolean)])).map((v) => ({ value: v, label: v })),
  ]
  return (
    <Panel
      title="Model per agent"
      eyebrow="Mix providers: e.g. a large model for the orchestrator and critic, a small fast one for specialists"
      actions={
        <Button size="sm" variant="primary" loading={save.isPending} onClick={() => save.mutate(vals)}>
          Save
        </Button>
      }
    >
      <div className="grid gap-4 md:grid-cols-3">
        <Field label="Default model">
          <Select value={vals.default_model ?? ''} onChange={(v) => setVals({ ...vals, default_model: v })} options={opts(false)} />
        </Field>
        {ROLES.map((r) => (
          <Field key={r} label={r.replace('_', ' ')}>
            <div className="flex items-center gap-2">
              <AgentKey agent={r} className="w-[110px] shrink-0 !text-xs" />
              <Select value={vals[`model_${r}`] ?? ''} onChange={(v) => setVals({ ...vals, [`model_${r}`]: v })} options={opts(true)} />
            </div>
          </Field>
        ))}
        <Field label="LLM judge" hint="Automatically replaced by a different family when it matches the model being graded.">
          <Select value={vals.judge_model ?? ''} onChange={(v) => setVals({ ...vals, judge_model: v })} options={opts(false)} />
        </Field>
      </div>
      {save.isError && (
        <div className="mt-3">
          <ErrorNote error={save.error} />
        </div>
      )}
    </Panel>
  )
}

function Behaviour({ settings }: { settings: any }) {
  const save = useSave()
  const [v, setV] = useState<Record<string, any>>({})
  useEffect(() => setV({ ...settings }), [settings])
  const num = (k: string, min: number, max: number, step = 1) => (
    <input type="number" min={min} max={max} step={step} className="input" value={v[k] ?? ''} onChange={(e) => setV({ ...v, [k]: e.target.value })} />
  )
  return (
    <Panel
      title="Agent behaviour"
      eyebrow="Autonomy budgets, oversight policy and guardrails"
      actions={
        <Button
          size="sm"
          variant="primary"
          loading={save.isPending}
          onClick={() =>
            save.mutate({
              max_specialist_steps: v.max_specialist_steps,
              max_supervisor_dispatches: v.max_supervisor_dispatches,
              max_critic_loops: v.max_critic_loops,
              max_critic_followups: v.max_critic_followups,
              critic_rereview: v.critic_rereview,
              hitl_confidence_threshold: v.hitl_confidence_threshold,
              guardrails: v.guardrails,
              case_memory: v.case_memory,
              llm_temperature: v.llm_temperature,
            })
          }
        >
          Save
        </Button>
      }
    >
      <div className="grid gap-4 md:grid-cols-4">
        <Field label="Specialist turns" hint="Tool-calling turns per task">
          {num('max_specialist_steps', 1, 12)}
        </Field>
        <Field label="Supervisor dispatches" hint="Specialist tasks per investigation">
          {num('max_supervisor_dispatches', 1, 10)}
        </Field>
        <Field label="Critic rounds" hint="Rounds that may request follow-ups">
          {num('max_critic_loops', 0, 3)}
        </Field>
        <Field label="Follow-ups per round">{num('max_critic_followups', 0, 2)}</Field>
        <Field label="HITL confidence threshold" hint="Below this, a person must approve">
          {num('hitl_confidence_threshold', 0, 1, 0.05)}
        </Field>
        <Field label="Temperature">{num('llm_temperature', 0, 1, 0.05)}</Field>
        <Field label="Prompt-injection guardrails">
          <Segmented
            size="sm"
            value={v.guardrails ?? 'full'}
            onChange={(x) => setV({ ...v, guardrails: x })}
            items={[
              { id: 'off', label: 'Off' },
              { id: 'heuristic', label: 'Heuristic' },
              { id: 'full', label: '+ Prompt Guard' },
            ]}
          />
        </Field>
        <div className="space-y-2 pt-5">
          <label className="flex items-center gap-2 text-sm text-ink">
            <input type="checkbox" className="accent-[var(--accent)]" checked={!!v.critic_rereview} onChange={(e) => setV({ ...v, critic_rereview: e.target.checked })} />
            Critic re-reviews after follow-ups
          </label>
          <label className="flex items-center gap-2 text-sm text-ink">
            <input type="checkbox" className="accent-[var(--accent)]" checked={!!v.case_memory} onChange={(e) => setV({ ...v, case_memory: e.target.checked })} />
            Long-term case memory
          </label>
        </div>
      </div>
      {save.isError && (
        <div className="mt-3">
          <ErrorNote error={save.error} />
        </div>
      )}
    </Panel>
  )
}
