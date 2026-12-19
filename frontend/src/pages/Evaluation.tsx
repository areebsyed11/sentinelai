import clsx from 'clsx'
import { Play } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { StatusBadge, Tag, VerdictBadge } from '../components/badges'
import { Button, ErrorNote, Field, Loading, Meter, PageHeader, Panel, Segmented, Tabs } from '../components/ui'
import { api } from '../lib/api'
import { CATEGORY_LABEL, PIPELINE_LABEL, label, pct, relTime, shortModel } from '../lib/format'

export function EvaluationPage() {
  const [params, setParams] = useSearchParams()
  const raw = params.get('tab')
  const tab = raw === 'new' || raw === 'scenarios' ? raw : 'experiments'
  const setTab = (t: string) => setParams(t === 'experiments' ? {} : { tab: t }, { replace: true })
  return (
    <div>
      <PageHeader
        eyebrow="Research"
        title="Evaluation"
        description="Benchmark the agents on 47 labelled scenarios (dev and held-out test split, 6 adversarial). Compare architectures, models and guardrails with bootstrap confidence intervals, paired McNemar tests, calibration, cost and an LLM judge."
      />
      <Tabs
        className="mb-4"
        value={tab}
        onChange={setTab}
        items={[
          { id: 'experiments', label: 'Experiments' },
          { id: 'new', label: 'New experiment' },
          { id: 'scenarios', label: 'Scenario catalogue' },
        ]}
      />
      {tab === 'experiments' && <ExperimentList onNew={() => setTab('new')} />}
      {tab === 'new' && <NewExperiment />}
      {tab === 'scenarios' && <Scenarios />}
    </div>
  )
}

function ExperimentList({ onNew }: { onNew: () => void }) {
  const nav = useNavigate()
  const q = useQuery({ queryKey: ['experiments'], queryFn: () => api.get<any[]>('/api/evaluation/experiments'), refetchInterval: 5000 })
  if (!q.data) return <Loading />
  if (!q.data.length)
    return (
      <div className="panel px-6 py-12 text-center">
        <div className="text-sm font-medium text-ink">No experiments yet</div>
        <p className="mx-auto mt-1 max-w-[60ch] text-sm text-ink-2">
          Start with the smoke test to check your model, then run the architecture ablation on the held-out test split.
        </p>
        <Button className="mt-4" variant="primary" onClick={onNew}>
          New experiment
        </Button>
      </div>
    )
  return (
    <div className="panel overflow-hidden">
      <table className="w-full table-fixed">
        <thead className="table-head">
          <tr>
            <th>Experiment</th>
            <th className="w-[120px]">Status</th>
            <th className="w-[180px]">Progress</th>
            <th className="w-[320px]">Verdict accuracy by arm</th>
            <th className="w-[90px] text-right">Created</th>
          </tr>
        </thead>
        <tbody>
          {q.data.map((e) => (
            <tr key={e.id} className="row cursor-pointer" onClick={() => nav(`/evaluation/${e.id}`)}>
              <td className="px-3 py-2.5">
                <div className="truncate text-sm text-ink">{e.name}</div>
                <div className="mt-0.5 flex flex-wrap gap-1">
                  <span className="font-mono text-2xs text-ink-3">{e.id}</span>
                  {(e.spec?.models ?? []).map((m: string) => (
                    <span key={m} className="font-mono text-2xs text-ink-3">
                      · {shortModel(m)}
                    </span>
                  ))}
                </div>
              </td>
              <td className="px-3 py-2.5">
                <StatusBadge status={e.running ? 'running' : e.status} />
              </td>
              <td className="px-3 py-2.5">
                <div className="num mb-1 font-mono text-2xs text-ink-2">
                  {e.done_cases}/{e.total_cases}
                  {e.failed_cases ? <span className="text-bad"> · {e.failed_cases} failed</span> : ''}
                </div>
                <Meter value={e.total_cases ? e.done_cases / e.total_cases : 0} />
              </td>
              <td className="px-3 py-2.5">
                <div className="space-y-0.5">
                  {(e.headline ?? []).slice(0, 4).map((h: any) => (
                    <div key={h.label} className="flex justify-between gap-2 text-xs">
                      <span className="truncate text-ink-2">{h.label}</span>
                      <span className="num font-mono text-ink">{pct(h.accuracy, 0)}</span>
                    </div>
                  ))}
                  {!(e.headline ?? []).length && <span className="text-xs text-ink-3">no scored cases yet</span>}
                </div>
              </td>
              <td className="px-3 py-2.5 text-right text-xs text-ink-3">{relTime(e.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function NewExperiment() {
  const nav = useNavigate()
  const qc = useQueryClient()
  const presets = useQuery({ queryKey: ['presets'], queryFn: () => api.get<any[]>('/api/evaluation/presets') })
  const status = useQuery({ queryKey: ['status'], queryFn: () => api.get('/api/system/status'), staleTime: 30000 })
  const readyModels: any[] = (status.data?.models ?? []).filter((m: any) => m.ready)
  const [models, setModels] = useState<string[]>([])
  const [pipelines, setPipelines] = useState<string[]>(['multi_agent'])
  const [split, setSplit] = useState('test')
  const [guardrails, setGuardrails] = useState('full')
  const [repeats, setRepeats] = useState(1)
  const [limit, setLimit] = useState(0)
  const [name, setName] = useState('')
  useEffect(() => {
    if (!models.length && status.data?.settings?.default_model) setModels([status.data.settings.default_model])
  }, [status.data, models.length])
  const spec = { name: name || undefined, models, pipelines, split, guardrails: guardrails === 'both' ? ['off', 'full'] : [guardrails], repeats, limit: limit || undefined }
  const est = useQuery({ queryKey: ['estimate', spec], queryFn: () => api.post('/api/evaluation/estimate', { spec }), enabled: models.length > 0 && pipelines.length > 0 })
  const create = useMutation({
    mutationFn: (body: any) => api.post('/api/evaluation/experiments', body),
    onSuccess: (e: any) => {
      qc.invalidateQueries({ queryKey: ['experiments'] })
      nav(`/evaluation/${e.id}`)
    },
  })
  const toggle = (arr: string[], v: string, set: (x: string[]) => void) => set(arr.includes(v) ? arr.filter((x) => x !== v) : [...arr, v])
  return (
    <div className="space-y-6">
      <div>
        <div className="eyebrow mb-2">Presets</div>
        {!presets.data ? (
          <Loading />
        ) : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {presets.data.map((p) => (
              <div key={p.id} className="panel flex flex-col p-4">
                <div className="text-sm font-semibold text-ink">{p.spec?.name ?? p.id}</div>
                <p className="mt-1 flex-1 text-xs leading-5 text-ink-2">{p.description}</p>
                {p.error ? (
                  <div className="mt-2 text-xs text-bad">{p.error}</div>
                ) : (
                  <>
                    <div className="mt-3 flex flex-wrap gap-1">
                      {p.spec.models.map((m: string) => (
                        <Tag key={m}>{shortModel(m)}</Tag>
                      ))}
                      {p.spec.pipelines.map((x: string) => (
                        <Tag key={x}>{label(PIPELINE_LABEL, x)}</Tag>
                      ))}
                    </div>
                    <div className="mt-3 flex items-center justify-between">
                      <span className="text-xs text-ink-3">
                        {p.cases} cases · ~{p.llm_calls_total.toLocaleString()} LLM calls
                      </span>
                      <Button size="sm" icon={<Play size={12} />} loading={create.isPending && create.variables?.preset === p.id} onClick={() => create.mutate({ preset: p.id, start: true })}>
                        Run
                      </Button>
                    </div>
                  </>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <Panel title="Custom experiment" eyebrow="Factorial design: scenarios × models × architectures × guardrails × repeats">
        <div className="grid gap-5 lg:grid-cols-[1fr_1fr_280px]">
          <div className="space-y-4">
            <Field label="Models" hint="Only configured providers are listed. Each provider runs in its own worker.">
              <div className="space-y-1">
                {readyModels.map((m) => (
                  <label key={m.spec} className="flex items-center gap-2 text-sm text-ink">
                    <input type="checkbox" className="accent-[var(--accent)]" checked={models.includes(m.spec)} onChange={() => toggle(models, m.spec, setModels)} />
                    <span className="font-mono text-xs">{m.spec}</span>
                    {m.params_b && <span className="text-2xs text-ink-3">{m.params_b}B</span>}
                  </label>
                ))}
                {!readyModels.length && (
                  <div className="text-xs text-ink-3">{status.data ? 'No provider configured. Add an API key in Models & settings.' : 'Checking providers…'}</div>
                )}
              </div>
            </Field>
            <Field label="Name">
              <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="optional" />
            </Field>
          </div>
          <div className="space-y-4">
            <Field label="Architectures">
              <div className="space-y-1">
                {Object.entries(PIPELINE_LABEL).map(([id, l]) => (
                  <label key={id} className="flex items-center gap-2 text-sm text-ink">
                    <input type="checkbox" className="accent-[var(--accent)]" checked={pipelines.includes(id)} onChange={() => toggle(pipelines, id, setPipelines)} />
                    {l}
                  </label>
                ))}
              </div>
            </Field>
            <Field label="Scenarios">
              <Segmented
                size="sm"
                value={split}
                onChange={setSplit}
                items={[
                  { id: 'test', label: 'Test (held out)' },
                  { id: 'dev', label: 'Dev' },
                  { id: 'all', label: 'All' },
                ]}
              />
            </Field>
            <Field label="Guardrails">
              <Segmented
                size="sm"
                value={guardrails}
                onChange={setGuardrails}
                items={[
                  { id: 'full', label: 'Full' },
                  { id: 'heuristic', label: 'Heuristic' },
                  { id: 'off', label: 'Off' },
                  { id: 'both', label: 'Off vs full' },
                ]}
              />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Repeats">
                <input type="number" min={1} max={5} className="input" value={repeats} onChange={(e) => setRepeats(Math.max(1, Number(e.target.value)))} />
              </Field>
              <Field label="Limit scenarios">
                <input type="number" min={0} className="input" value={limit} onChange={(e) => setLimit(Math.max(0, Number(e.target.value)))} placeholder="0 = all" />
              </Field>
            </div>
          </div>
          <div className="rounded-md border border-line bg-raised p-4">
            <div className="eyebrow">Estimate</div>
            {est.data ? (
              <>
                <div className="mt-1 text-3xl font-semibold tracking-[-0.02em] text-ink">{est.data.cases}</div>
                <div className="text-xs text-ink-3">cases</div>
                <div className="mt-3 space-y-1">
                  {Object.entries(est.data.llm_calls_per_model).map(([m, n]) => (
                    <div key={m} className="flex justify-between gap-2 text-xs">
                      <span className="truncate font-mono text-ink-2">{shortModel(m)}</span>
                      <span className="num font-mono text-ink">~{Number(n).toLocaleString()} calls</span>
                    </div>
                  ))}
                </div>
                <p className="mt-3 text-2xs leading-4 text-ink-3">
                  Free tiers have daily request and token caps. The runner pauses when a daily quota is hit and resumes where it stopped.
                </p>
              </>
            ) : est.isError ? (
              <div className="mt-2 text-xs text-bad">{(est.error as Error).message}</div>
            ) : (
              <div className="mt-2 text-xs text-ink-3">Pick at least one model and architecture.</div>
            )}
            <Button className="mt-4 w-full" variant="primary" icon={<Play size={14} />} disabled={!est.data} loading={create.isPending && !create.variables?.preset} onClick={() => create.mutate({ spec, start: true })}>
              Create and run
            </Button>
          </div>
        </div>
        {create.isError && (
          <div className="mt-3">
            <ErrorNote error={create.error} />
          </div>
        )}
      </Panel>
    </div>
  )
}

function Scenarios() {
  const q = useQuery({ queryKey: ['scenarios'], queryFn: () => api.get<any[]>('/api/evaluation/scenarios') })
  const [split, setSplit] = useState('all')
  if (!q.data) return <Loading />
  const rows = q.data.filter((s) => split === 'all' || s.split === split || (split === 'adversarial' && s.adversarial))
  return (
    <div>
      <div className="mb-3 flex items-center justify-between">
        <p className="text-sm text-ink-2">
          Ground truth is hidden from the agents and from the alert queue. Variant 0 of each template is the development split; the other variants are held out for testing.
        </p>
        <Segmented
          size="sm"
          value={split}
          onChange={setSplit}
          items={[
            { id: 'all', label: `All ${q.data.length}` },
            { id: 'dev', label: 'Dev' },
            { id: 'test', label: 'Test' },
            { id: 'adversarial', label: 'Adversarial' },
          ]}
        />
      </div>
      <div className="panel overflow-hidden">
        <table className="w-full table-fixed">
          <thead className="table-head">
            <tr>
              <th className="w-[112px]">Scenario</th>
              <th>Title</th>
              <th className="w-[140px]">Category</th>
              <th className="w-[64px]">Split</th>
              <th className="w-[80px]">Difficulty</th>
              <th className="w-[170px]">Expected verdict</th>
              <th className="w-[130px]">Expected ATT&CK</th>
              <th className="w-[84px]">Alert</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((s) => (
              <tr key={s.scenario_id} className="row" title={s.notes}>
                <td className="px-3 py-2 font-mono text-xs text-ink-2">{s.scenario_id}</td>
                <td className="truncate px-3 py-2 text-sm text-ink">
                  {s.title} {s.adversarial && <Tag tone="warn">injection</Tag>}
                </td>
                <td className="px-3 py-2 text-xs text-ink-2">{label(CATEGORY_LABEL, s.category)}</td>
                <td className="px-3 py-2 text-xs text-ink-2">{s.split}</td>
                <td className={clsx('px-3 py-2 text-xs', s.difficulty === 'hard' ? 'text-ink' : 'text-ink-3')}>{s.difficulty}</td>
                <td className="px-3 py-2">
                  <VerdictBadge verdict={s.expected_verdict} size="sm" />
                </td>
                <td className="truncate px-3 py-2 font-mono text-2xs text-ink-3">{s.expected_mitre.join(', ')}</td>
                <td className="px-3 py-2">
                  {s.alert_id && (
                    <Link to={`/alerts/${s.alert_id}`} className="font-mono text-xs text-accent hover:underline">
                      {s.alert_id}
                    </Link>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
