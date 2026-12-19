import { Check, Play, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Severity, Tag, VerdictBadge } from '../components/badges'
import { IntervalChart } from '../components/charts'
import { EventTable } from '../components/Events'
import { Cite, Cited } from '../components/Evidence'
import { Button, ErrorNote, Field, Loading, PageHeader, Panel, Segmented, Select, Stat } from '../components/ui'
import { api } from '../lib/api'
import { VERDICT_LABEL, label, pct } from '../lib/format'
import { useLocalStorage } from '../lib/hooks'

export function StudyPage() {
  const [sessionId, setSessionId] = useLocalStorage<string | null>('study.session', null)
  return (
    <div>
      <PageHeader
        eyebrow="Research"
        title="Analyst study"
        description="A within-subject experiment: each participant triages alerts, half with the agent's report and half without, in counterbalanced order. It measures whether the agents make analysts faster and more accurate, and whether people over-trust wrong AI verdicts."
      />
      {sessionId ? <Session id={sessionId} onExit={() => setSessionId(null)} /> : <Start onStart={setSessionId} />}
    </div>
  )
}

function Start({ onStart }: { onStart: (id: string) => void }) {
  const [name, setName] = useState('')
  const [exp, setExp] = useState('student')
  const [n, setN] = useState(6)
  const eligible = useQuery({ queryKey: ['study-eligible'], queryFn: () => api.get('/api/study/eligible') })
  const summary = useQuery({ queryKey: ['study-summary'], queryFn: () => api.get('/api/study/summary') })
  const m = useMutation({ mutationFn: () => api.post('/api/study/sessions', { participant: name, experience: exp, n_trials: n }), onSuccess: (s: any) => onStart(s.id) })
  const c = summary.data?.conditions ?? {}
  return (
    <div className="grid gap-4 lg:grid-cols-[380px_1fr]">
      <Panel title="New session">
        <div className="space-y-3">
          <Field label="Participant">
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Name or code" />
          </Field>
          <Field label="Security experience">
            <Select
              value={exp}
              onChange={setExp}
              options={[
                { value: 'none', label: 'None' },
                { value: 'student', label: 'Security student' },
                { value: 'junior', label: 'Junior analyst (< 2 years)' },
                { value: 'senior', label: 'Experienced analyst' },
              ]}
            />
          </Field>
          <Field label="Trials" hint={eligible.data ? `${eligible.data.count} alerts have a finished agent investigation to draw from.` : undefined}>
            <input type="number" min={2} max={12} className="input" value={n} onChange={(e) => setN(Number(e.target.value))} />
          </Field>
          <Button variant="primary" icon={<Play size={14} />} disabled={!name.trim()} loading={m.isPending} onClick={() => m.mutate()}>
            Begin
          </Button>
          {m.isError && <ErrorNote error={m.error} />}
        </div>
      </Panel>
      <Panel title="Results so far" eyebrow={summary.data ? `${summary.data.participants} participant(s), ${summary.data.paired_participants} with both conditions` : ''}>
        {!summary.data ? (
          <Loading />
        ) : !c.with_ai && !c.without_ai ? (
          <div className="text-sm text-ink-3">No trials submitted yet.</div>
        ) : (
          <div className="space-y-5">
            <IntervalChart
              rows={['without_ai', 'with_ai']
                .filter((k) => c[k])
                .map((k, i) => ({ label: k === 'with_ai' ? 'With agent report' : 'Without', mean: c[k].accuracy.mean, lo: c[k].accuracy.lo, hi: c[k].accuracy.hi, color: i ? 'var(--s1)' : 'var(--s2)', n: c[k].trials }))}
            />
            <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
              <Stat label="Time without" value={c.without_ai?.time_s?.mean ? `${c.without_ai.time_s.mean.toFixed(0)}s` : '–'} />
              <Stat label="Time with agent" value={c.with_ai?.time_s?.mean ? `${c.with_ai.time_s.mean.toFixed(0)}s` : '–'} />
              <Stat label="Followed the AI" value={pct(summary.data.ai_agreement_rate)} />
              <Stat label="Over-reliance" value={pct(summary.data.over_reliance_rate)} sub="followed a wrong AI verdict" />
            </div>
            <div className="text-xs text-ink-3">
              Wilcoxon signed-rank on per-participant mean time: p = {summary.data.time_wilcoxon?.p_value ?? '–'} (n = {summary.data.time_wilcoxon?.n ?? 0}).
            </div>
          </div>
        )}
      </Panel>
    </div>
  )
}

function Session({ id, onExit }: { id: string; onExit: () => void }) {
  const qc = useQueryClient()
  const session = useQuery({ queryKey: ['study-session', id], queryFn: () => api.get(`/api/study/sessions/${id}`), retry: false })
  const next = (session.data?.trials ?? []).find((t: any) => !t.submitted)
  if (session.isError)
    return (
      <div className="space-y-3">
        <ErrorNote error={session.error} />
        <Button onClick={onExit}>Start over</Button>
      </div>
    )
  if (!session.data) return <Loading />
  const done = session.data.trials.filter((t: any) => t.submitted).length
  return (
    <div>
      <div className="mb-4 flex items-center justify-between">
        <div className="text-sm text-ink-2">
          {session.data.participant} · trial {Math.min(done + 1, session.data.trials.length)} of {session.data.trials.length}
        </div>
        <Button size="sm" variant="ghost" onClick={onExit}>
          Leave session
        </Button>
      </div>
      {next ? (
        <Trial key={next.id} trialId={next.id} onDone={() => qc.invalidateQueries({ queryKey: ['study-session', id] })} />
      ) : (
        <Panel title="Session complete">
          <p className="text-sm text-ink-2">Thank you. Your answers are stored and included in the study results.</p>
          <Button className="mt-3" onClick={onExit}>
            Finish
          </Button>
        </Panel>
      )}
    </div>
  )
}

function Trial({ trialId, onDone }: { trialId: number; onDone: () => void }) {
  const t = useQuery({ queryKey: ['trial', trialId], queryFn: () => api.get(`/api/study/trials/${trialId}`) })
  const [started, setStarted] = useState(false)
  const [verdict, setVerdict] = useState('')
  const [severity, setSeverity] = useState('')
  const [conf, setConf] = useState('3')
  const [result, setResult] = useState<any>(null)
  const [now, setNow] = useState(Date.now())
  const [t0, setT0] = useState(0)
  useEffect(() => {
    if (!started || result) return
    const i = window.setInterval(() => setNow(Date.now()), 500)
    return () => window.clearInterval(i)
  }, [started, result])
  const start = useMutation({
    mutationFn: () => api.post(`/api/study/trials/${trialId}/start`),
    onSuccess: () => {
      setStarted(true)
      setT0(Date.now())
    },
  })
  const submit = useMutation({ mutationFn: () => api.post(`/api/study/trials/${trialId}/submit`, { verdict, severity, confidence: Number(conf) }), onSuccess: setResult })
  if (!t.data) return <Loading />
  const d = t.data
  const a = d.alert
  if (!started)
    return (
      <Panel title={`Trial ${d.position + 1}`}>
        <p className="text-sm text-ink-2">
          {d.condition === 'with_ai' ? 'For this alert you will see the agent team’s report next to the raw alert.' : 'For this alert you will see only the raw alert and its events. No AI help.'}{' '}
          The timer starts when you press Start.
        </p>
        <Button className="mt-3" variant="primary" icon={<Play size={14} />} loading={start.isPending} onClick={() => start.mutate()}>
          Start
        </Button>
      </Panel>
    )
  return (
    <div className="grid gap-4 xl:grid-cols-[1fr_420px]">
      <div className="min-w-0 space-y-4">
        <Panel title={a.title} eyebrow={`${a.alert_id} · ${a.detections.length} detection(s)`} actions={<Tag>{d.condition === 'with_ai' ? 'with agent' : 'unassisted'}</Tag>}>
          <div className="space-y-2">
            {a.detections.map((x: any, i: number) => (
              <div key={i} className="text-sm">
                <span className="font-medium text-ink">{x.rule}</span> <span className="text-ink-2">· {x.summary}</span>
              </div>
            ))}
          </div>
        </Panel>
        <Panel title="Triggering events" flush>
          <EventTable events={a.triggering_events} compact />
        </Panel>
        {d.ai_report && (
          <Panel title="Agent report" eyebrow="Produced by the multi-agent pipeline">
            <div className="flex items-center gap-3">
              <VerdictBadge verdict={d.ai_report.verdict} size="lg" />
              <Severity severity={d.ai_report.severity} />
              <span className="text-xs text-ink-3">confidence {pct(d.ai_report.confidence)}</span>
            </div>
            <p className="mt-2 text-sm leading-6 text-ink">
              <Cited text={d.ai_report.executive_summary} />
            </p>
            <ul className="mt-2 space-y-1">
              {d.ai_report.key_findings.map((f: any, i: number) => (
                <li key={i} className="text-sm text-ink-2">
                  {f.finding} {f.evidence_ids.map((x: string) => <Cite key={x} id={x} />)}
                </li>
              ))}
            </ul>
          </Panel>
        )}
      </div>
      <div className="xl:sticky xl:top-0 xl:self-start">
        <Panel title="Your decision" actions={<span className="num font-mono text-sm text-ink-2">{Math.round(((result ? 0 : now) - t0) / 1000) > 0 && !result ? `${Math.round((now - t0) / 1000)}s` : ''}</span>}>
          {result ? (
            <div className="space-y-3">
              <div className="flex items-center gap-2 text-lg font-semibold">
                {result.correct ? <Check className="text-ok" /> : <X className="text-bad" />}
                {result.correct ? 'Correct' : 'Not quite'}
              </div>
              <div className="text-sm text-ink-2">
                Ground truth: <span className="text-ink">{label(VERDICT_LABEL, result.expected_verdict)}</span>, {result.expected_severity} severity · {result.duration_s}s
              </div>
              <p className="text-sm leading-6 text-ink-2">{result.notes}</p>
              <Button variant="primary" onClick={onDone}>
                Next alert
              </Button>
            </div>
          ) : (
            <div className="space-y-4">
              <Field label="Verdict">
                <div className="flex flex-col gap-1.5">
                  {['confirmed_incident', 'suspicious', 'false_positive'].map((v) => (
                    <label key={v} className="flex items-center gap-2 text-sm text-ink">
                      <input type="radio" name="verdict" className="accent-[var(--accent)]" checked={verdict === v} onChange={() => setVerdict(v)} />
                      {label(VERDICT_LABEL, v)}
                    </label>
                  ))}
                </div>
              </Field>
              <Field label="Severity">
                <Segmented size="sm" value={severity} onChange={setSeverity} items={['low', 'medium', 'high', 'critical'].map((s) => ({ id: s, label: s }))} />
              </Field>
              <Field label="Confidence (1–5)">
                <Segmented size="sm" value={conf} onChange={setConf} items={['1', '2', '3', '4', '5'].map((s) => ({ id: s, label: s }))} />
              </Field>
              <Button variant="primary" disabled={!verdict || !severity} loading={submit.isPending} onClick={() => submit.mutate()}>
                Submit
              </Button>
              {submit.isError && <ErrorNote error={submit.error} />}
            </div>
          )}
        </Panel>
      </div>
    </div>
  )
}
