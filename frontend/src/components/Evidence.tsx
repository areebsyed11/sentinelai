import clsx from 'clsx'
import { X } from 'lucide-react'
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '../lib/api'
import { AGENT_LABEL, EVIDENCE_ID_RE, bytes, fmtTs, label } from '../lib/format'
import type { LedgerItem } from '../lib/types'
import { AgentKey } from './badges'
import { Kbd, Loading } from './ui'

interface Ctx {
  open: (id: string) => void
  ledger: Map<string, LedgerItem>
  setLedger: (items: LedgerItem[] | null | undefined) => void
}

const EvidenceCtx = createContext<Ctx>({ open: () => {}, ledger: new Map(), setLedger: () => {} })

export function useEvidence() {
  return useContext(EvidenceCtx)
}

export function EvidenceProvider({ children }: { children: ReactNode }) {
  const [id, setId] = useState<string | null>(null)
  const [ledger, setLedgerMap] = useState<Map<string, LedgerItem>>(new Map())
  const setLedger = useCallback((items: LedgerItem[] | null | undefined) => {
    setLedgerMap(new Map((items ?? []).map((i) => [i.id.toUpperCase(), i])))
  }, [])
  const value = useMemo(() => ({ open: (x: string) => setId(x.toUpperCase()), ledger, setLedger }), [ledger, setLedger])
  return (
    <EvidenceCtx.Provider value={value}>
      {children}
      <EvidenceDrawer id={id} onClose={() => setId(null)} provenance={id ? ledger.get(id) : undefined} />
    </EvidenceCtx.Provider>
  )
}

/** A citation chip. Unverified IDs (not in the evidence ledger) are struck through. */
export function Cite({ id, invalid }: { id: string; invalid?: boolean }) {
  const { open } = useEvidence()
  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation()
        if (!invalid) open(id)
      }}
      title={invalid ? 'Not found in retrieved evidence (possible hallucination)' : 'Open evidence'}
      className={clsx(
        'mx-[1px] inline-flex h-[18px] items-center rounded-[4px] px-1 align-[1px] font-mono text-[10.5px] leading-none transition-colors',
        invalid
          ? 'cursor-help bg-bad/10 text-bad line-through decoration-bad/60'
          : 'bg-accent-soft text-accent hover:bg-accent hover:text-primary-ink',
      )}
    >
      {id}
    </button>
  )
}

/** Render text with any evidence IDs turned into citation chips. */
export function Cited({ text, invalid = [] }: { text: string; invalid?: string[] }) {
  const parts: ReactNode[] = []
  let last = 0
  const bad = new Set(invalid.map((s) => s.toUpperCase()))
  for (const m of text.matchAll(EVIDENCE_ID_RE)) {
    const i = m.index ?? 0
    if (i > last) parts.push(text.slice(last, i))
    parts.push(<Cite key={`${i}-${m[0]}`} id={m[0]} invalid={bad.has(m[0].toUpperCase())} />)
    last = i + m[0].length
  }
  if (last < text.length) parts.push(text.slice(last))
  return <>{parts}</>
}

/** Model prose with light markdown (**bold**, `code`, list dashes); evidence IDs stay clickable. */
export function InlineMd({ text }: { text: string }) {
  const clean = text.replace(/^#{1,6}\s+/gm, '').replace(/^\s*[-*]\s+/gm, '• ')
  const tokens = clean.split(/(\*\*[^*]+\*\*|`[^`]+`)/g)
  return (
    <>
      {tokens.map((t, i) => {
        if (t.startsWith('**') && t.endsWith('**') && t.length > 4)
          return (
            <strong key={i} className="font-semibold not-italic text-ink-2">
              <Cited text={t.slice(2, -2)} />
            </strong>
          )
        if (t.startsWith('`') && t.endsWith('`') && t.length > 2)
          return (
            <code key={i} className="rounded bg-sunken px-1 font-mono text-[0.92em] not-italic text-ink-2">
              <Cited text={t.slice(1, -1)} />
            </code>
          )
        return <Cited key={i} text={t} />
      })}
    </>
  )
}

const HIDDEN = new Set(['event_id', 'message'])

function Fields({ data }: { data: Record<string, any> }) {
  const entries = Object.entries(data).filter(([k, v]) => !HIDDEN.has(k) && v !== null && v !== '' && v !== undefined)
  return (
    <dl className="divide-y divide-line rounded-md border border-line">
      {entries.map(([k, v]) => (
        <div key={k} className="grid grid-cols-[150px_1fr] gap-3 px-3 py-1.5">
          <dt className="truncate font-mono text-2xs leading-5 text-ink-3">{k}</dt>
          <dd className="min-w-0 break-words font-mono text-xs leading-5 text-ink">
            {typeof v === 'object' ? (
              <span className="text-ink-2">{JSON.stringify(v)}</span>
            ) : /bytes/.test(k) && typeof v === 'number' ? (
              <>
                {v.toLocaleString()} <span className="text-ink-3">({bytes(v)})</span>
              </>
            ) : (
              String(v)
            )}
          </dd>
        </div>
      ))}
    </dl>
  )
}

function EvidenceDrawer({ id, onClose, provenance }: { id: string | null; onClose: () => void; provenance?: LedgerItem }) {
  const q = useQuery({ queryKey: ['record', id], queryFn: () => api.get(`/api/telemetry/record/${id}`), enabled: !!id })
  useEffect(() => {
    if (!id) return
    const h = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [id, onClose])
  if (!id) return null
  const rec = q.data
  const data = rec?.data ?? {}
  return (
    <div className="fixed inset-0 z-50 flex justify-end" onClick={onClose}>
      <div className="absolute inset-0" style={{ background: 'var(--scrim)' }} />
      <aside
        className="enter relative flex h-full w-[min(560px,100vw)] flex-col border-l border-line bg-surface shadow-pop"
        onClick={(e) => e.stopPropagation()}
        aria-label={`Evidence ${id}`}
      >
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0">
            <div className="eyebrow">{rec?.kind ?? 'record'} · evidence</div>
            <div className="mt-1 font-mono text-lg text-ink">{id}</div>
            {rec?.kind === 'event' && (
              <div className="mt-0.5 text-xs text-ink-3">
                {fmtTs(data.timestamp, true)} UTC · {data.source} · {data.event_action}
              </div>
            )}
          </div>
          <div className="flex items-center gap-2">
            <Kbd>Esc</Kbd>
            <button onClick={onClose} className="rounded p-1 text-ink-3 hover:bg-raised hover:text-ink" aria-label="Close">
              <X size={16} />
            </button>
          </div>
        </header>
        <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
          {q.isLoading && <Loading />}
          {q.isError && <div className="text-sm text-bad">This record does not exist in the telemetry lake or knowledge base.</div>}
          {provenance && (
            <div className="rounded-md border border-line bg-raised px-3 py-2.5 text-xs text-ink-2">
              Retrieved by <AgentKey agent={provenance.agent} className="!text-xs" /> with{' '}
              <span className="font-mono text-ink">{provenance.tool}</span>
              {provenance.agent === 'siem' && ' (triggering event attached to the alert)'}
            </div>
          )}
          {rec && rec.kind === 'event' && data.message && (
            <p className="rounded-md border border-line bg-sunken px-3 py-2.5 font-mono text-xs leading-5 text-ink">{data.message}</p>
          )}
          {rec && (rec.kind === 'attack' || rec.kind === 'cve') && (
            <div>
              <div className="text-lg font-semibold text-ink">{data.title}</div>
              {data.tactic && <div className="mt-0.5 text-xs text-ink-3">Tactic: {data.tactic}</div>}
              <p className="mt-3 text-sm leading-6 text-ink-2">{data.text ?? data.description}</p>
            </div>
          )}
          {rec && rec.kind !== 'attack' && rec.kind !== 'cve' && <Fields data={data} />}
          {rec && (rec.kind === 'attack' || rec.kind === 'cve') && (
            <Fields
              data={Object.fromEntries(
                Object.entries(data.raw ?? {}).filter(([k]) => !['description', 'name', 'title'].includes(k)),
              )}
            />
          )}
          {provenance && provenance.agent && (
            <div className="text-2xs text-ink-3">Agent: {label(AGENT_LABEL, provenance.agent)}</div>
          )}
        </div>
      </aside>
    </div>
  )
}
