import clsx from 'clsx'
import { Check, Hand, ShieldAlert, X } from 'lucide-react'
import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { VERDICT_LABEL, fmtTs, label, pct } from '../lib/format'
import type { Investigation, Report } from '../lib/types'
import { Severity, Tag, VerdictBadge } from './badges'
import { Cite, Cited } from './Evidence'
import { Button, Meter, Segmented } from './ui'

function Section({ title, children, aside }: { title: string; children: React.ReactNode; aside?: React.ReactNode }) {
  return (
    <section className="border-t border-line px-5 py-4 first:border-t-0">
      <div className="mb-2.5 flex items-center justify-between">
        <h3 className="eyebrow">{title}</h3>
        {aside}
      </div>
      {children}
    </section>
  )
}

function ConfidenceBreakdown({ r }: { r: Report }) {
  const b = r.confidence_breakdown
  const rows = [
    { k: 'Model self-assessment', v: b.model, w: '45%' },
    { k: 'Citation precision', v: b.citation_precision, w: '35% × coverage' },
    { k: 'Evidence coverage', v: b.evidence_coverage, w: '' },
    { k: 'Critic review', v: b.critic, w: '20%' },
  ]
  return (
    <div className="space-y-2">
      {rows.map((row) => (
        <div key={row.k} className="grid grid-cols-[1fr_64px_38px] items-center gap-2.5">
          <span className="text-xs text-ink-2">
            {row.k} {row.w && <span className="text-ink-3">· {row.w}</span>}
          </span>
          <Meter value={row.v} color="var(--ink-2)" />
          <span className="num text-right font-mono text-xs text-ink">{pct(row.v)}</span>
        </div>
      ))}
    </div>
  )
}

const ACTION_STATUS: Record<string, { text: string; cls: string }> = {
  simulated_executed: { text: 'executed (simulated)', cls: 'text-ok' },
  approved_simulated: { text: 'approved · simulated', cls: 'text-ok' },
  rejected: { text: 'rejected', cls: 'text-bad' },
  pending_approval: { text: 'awaiting approval', cls: 'text-warn' },
}

export function ReportView({ inv }: { inv: Investigation }) {
  const r = inv.report!
  const invalid = r.citations?.invalid ?? []
  return (
    <div>
      <div className="grid gap-5 border-b border-line px-5 py-5 md:grid-cols-[1fr_260px]">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <VerdictBadge verdict={r.analyst_verdict ?? r.verdict} size="lg" />
            <Severity severity={r.severity} />
            {r.analyst_verdict && r.analyst_verdict !== r.verdict && (
              <Tag tone="warn">analyst override · AI said {label(VERDICT_LABEL, r.verdict)}</Tag>
            )}
          </div>
          <p className="mt-3 text-[15px] leading-[23px] text-ink">
            <Cited text={r.executive_summary} invalid={invalid} />
          </p>
          {r.verdict_rationale && (
            <p className="mt-2 text-sm leading-6 text-ink-2">
              <Cited text={r.verdict_rationale} invalid={invalid} />
            </p>
          )}
        </div>
        <div className="space-y-3">
          <div>
            <div className="eyebrow">Hybrid confidence</div>
            <div className="mt-1 text-3xl font-semibold tracking-[-0.02em] text-ink">{pct(r.confidence)}</div>
          </div>
          <ConfidenceBreakdown r={r} />
        </div>
      </div>

      {r.guardrail_flags?.length > 0 && (
        <div className="flex gap-3 border-b border-line bg-warn/5 px-5 py-3 text-sm">
          <ShieldAlert size={16} className="mt-0.5 shrink-0 text-warn" />
          <div className="text-ink-2">
            <span className="font-medium text-ink">{r.guardrail_flags.length} prompt-injection attempt(s)</span> found in attacker-controlled
            fields ({r.guardrail_flags.map((f: any) => f.record_id).filter(Boolean).slice(0, 4).join(', ')}). They were kept as evidence and
            marked untrusted before reaching the agents.
          </div>
        </div>
      )}

      <Section
        title="Key findings"
        aside={
          <span className="text-2xs text-ink-3">
            {r.citations.valid.length} verified · {invalid.length} rejected · precision {pct(r.citations.precision)}
          </span>
        }
      >
        <ol className="space-y-2.5">
          {r.key_findings.map((f, i) => (
            <li key={i} className="grid grid-cols-[18px_1fr] gap-2 text-sm leading-6">
              <span className="num pt-px font-mono text-2xs text-ink-3">{String(i + 1).padStart(2, '0')}</span>
              <span className="text-ink">
                <Cited text={f.finding} invalid={invalid} />{' '}
                {f.evidence_ids.map((id) => (
                  <Cite key={id} id={id} invalid={!f.verified_ids.includes(id)} />
                ))}
              </span>
            </li>
          ))}
        </ol>
      </Section>

      {r.attack_narrative && (
        <Section title="Attack narrative">
          <p className="text-sm leading-6 text-ink-2">
            <Cited text={r.attack_narrative} invalid={invalid} />
          </p>
        </Section>
      )}

      {(r.mitre_techniques.length > 0 || r.dropped_techniques.length > 0) && (
        <Section title="MITRE ATT&CK" aside={<span className="text-2xs text-ink-3">grounded in the knowledge base</span>}>
          <div className="divide-y divide-line rounded-md border border-line">
            {r.mitre_techniques.map((t) => (
              <div key={t.id} className="grid grid-cols-[86px_1fr] gap-3 px-3 py-2">
                <div>
                  <Cite id={t.id} />
                  <div className="mt-1 text-2xs text-ink-3">{t.tactic}</div>
                </div>
                <div className="min-w-0">
                  <div className="text-sm font-medium text-ink">{t.name}</div>
                  {t.reason && <div className="mt-0.5 text-xs leading-5 text-ink-2">{t.reason}</div>}
                  {t.evidence_ids.length > 0 && (
                    <div className="mt-1">
                      {t.evidence_ids.map((id) => (
                        <Cite key={id} id={id} />
                      ))}
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
          {r.dropped_techniques.length > 0 && (
            <div className="mt-2 text-xs text-ink-3">
              Dropped as not in the knowledge base: <span className="font-mono text-bad">{r.dropped_techniques.join(', ')}</span>
            </div>
          )}
        </Section>
      )}

      {r.benign_explanations_considered.length > 0 && (
        <Section title="Benign explanations tested">
          <ul className="space-y-1.5">
            {r.benign_explanations_considered.map((b, i) => (
              <li key={i} className="flex gap-2 text-sm leading-6 text-ink-2">
                <span className="mt-2.5 h-1 w-1 shrink-0 rounded-full bg-ink-3" />
                <span>
                  <Cited text={b} invalid={invalid} />
                </span>
              </li>
            ))}
          </ul>
        </Section>
      )}

      <Section title="Recommended response" aside={<span className="text-2xs text-ink-3">read-only sandbox · actions are simulated</span>}>
        {r.recommended_actions.length === 0 ? (
          <div className="text-sm text-ink-3">No response actions recommended.</div>
        ) : (
          <div className="divide-y divide-line rounded-md border border-line">
            {r.recommended_actions.map((a, i) => {
              const st = ACTION_STATUS[a.status ?? '']
              return (
                <div key={i} className="grid grid-cols-[1fr_auto] gap-3 px-3 py-2.5">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-sm text-ink">
                      {a.action}
                      {a.target && <span className="font-mono text-xs text-ink-2">{a.target}</span>}
                    </div>
                    {a.rationale && <div className="mt-0.5 text-xs text-ink-3">{a.rationale}</div>}
                  </div>
                  <div className="flex flex-col items-end gap-1">
                    <div className="flex gap-1">
                      <Tag>{a.priority}</Tag>
                      {a.requires_approval && <Tag tone="warn">needs approval</Tag>}
                    </div>
                    {st && <span className={clsx('font-mono text-2xs', st.cls)}>{st.text}</span>}
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </Section>

      {r.open_questions.length > 0 && (
        <Section title="Open questions">
          <ul className="list-disc space-y-1 pl-5 text-sm text-ink-2">
            {r.open_questions.map((q, i) => (
              <li key={i}>
                <Cited text={q} />
              </li>
            ))}
          </ul>
        </Section>
      )}

      {r.analyst_decision && (
        <Section title="Analyst decision">
          <div className="text-sm text-ink-2">
            <span className="font-medium text-ink">{r.analyst_decision.analyst ?? 'Analyst'}</span>{' '}
            {r.analyst_decision.decision === 'approve' ? 'approved' : r.analyst_decision.decision === 'reject' ? 'rejected' : r.analyst_decision.decision}
            {inv.finished_at && <span className="text-ink-3"> · {fmtTs(inv.finished_at)}</span>}
            {r.analyst_decision.notes && <p className="mt-1 text-ink-2">“{r.analyst_decision.notes}”</p>}
          </div>
        </Section>
      )}
    </div>
  )
}

/** Human-in-the-loop decision form for an investigation paused at the LangGraph interrupt. */
export function ApprovalPanel({ inv, compact = false }: { inv: Investigation | any; compact?: boolean }) {
  const r: Report = inv.report
  const qc = useQueryClient()
  const highIdx = r.recommended_actions.map((a, i) => (a.requires_approval ? i : -1)).filter((i) => i >= 0)
  const [selected, setSelected] = useState<number[]>(highIdx)
  const [override, setOverride] = useState<string>('')
  const [notes, setNotes] = useState('')
  const m = useMutation({
    mutationFn: (decision: 'approve' | 'reject') =>
      api.post(`/api/investigations/${inv.id ?? inv.investigation_id}/decision`, {
        decision,
        approved_actions: selected,
        verdict_override: override || null,
        notes,
        analyst: 'SOC analyst',
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['investigation'] })
      qc.invalidateQueries({ queryKey: ['approvals'] })
      qc.invalidateQueries({ queryKey: ['alerts'] })
    },
  })
  return (
    <div className="rounded-lg border border-warn/40 bg-surface">
      <div className="flex items-start gap-3 border-b border-line px-4 py-3">
        <Hand size={16} className="mt-0.5 text-warn" />
        <div className="min-w-0 flex-1">
          <div className="text-sm font-semibold text-ink">Analyst approval required</div>
          <ul className="mt-1 space-y-0.5 text-xs text-ink-2">
            {r.hitl.reasons.map((x, i) => (
              <li key={i}>{x}</li>
            ))}
          </ul>
        </div>
      </div>
      <div className={clsx('grid gap-4 px-4 py-3', !compact && 'md:grid-cols-[1fr_280px]')}>
        <div>
          <div className="eyebrow mb-2">Actions to authorise</div>
          <div className="space-y-1.5">
            {r.recommended_actions.map((a, i) => (
              <label key={i} className={clsx('flex items-start gap-2 text-sm', !a.requires_approval && 'opacity-60')}>
                <input
                  type="checkbox"
                  className="mt-1 accent-[var(--accent)]"
                  disabled={!a.requires_approval}
                  checked={!a.requires_approval || selected.includes(i)}
                  onChange={(e) => setSelected(e.target.checked ? [...selected, i] : selected.filter((x) => x !== i))}
                />
                <span className="text-ink">
                  {a.action} {a.target && <span className="font-mono text-xs text-ink-2">{a.target}</span>}
                  {!a.requires_approval && <span className="ml-1 text-xs text-ink-3">(low impact, runs automatically)</span>}
                </span>
              </label>
            ))}
          </div>
        </div>
        <div className="space-y-3">
          <div>
            <div className="eyebrow mb-1.5">Verdict</div>
            <Segmented
              size="sm"
              value={override || 'keep'}
              onChange={(v) => setOverride(v === 'keep' ? '' : v)}
              items={[
                { id: 'keep', label: 'Accept AI' },
                { id: 'confirmed_incident', label: 'Incident' },
                { id: 'suspicious', label: 'Suspicious' },
                { id: 'false_positive', label: 'FP' },
              ]}
            />
          </div>
          <textarea
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Notes for the case record (stored in long-term case memory)"
            className="input h-16 resize-none py-1.5"
          />
          <div className="flex gap-2">
            <Button variant="primary" icon={<Check size={14} />} loading={m.isPending && m.variables === 'approve'} onClick={() => m.mutate('approve')}>
              Approve
            </Button>
            <Button variant="danger" icon={<X size={14} />} loading={m.isPending && m.variables === 'reject'} onClick={() => m.mutate('reject')}>
              Reject
            </Button>
          </div>
          {m.isError && <div className="text-xs text-bad">{(m.error as Error).message}</div>}
        </div>
      </div>
    </div>
  )
}
