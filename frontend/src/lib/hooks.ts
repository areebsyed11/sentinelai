import { useCallback, useEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import type { TraceEvent } from './types'

export function useTheme(): [string, () => void] {
  const [theme, setTheme] = useState(() => document.documentElement.getAttribute('data-theme') || 'dark')
  const toggle = useCallback(() => {
    const next = theme === 'dark' ? 'light' : 'dark'
    document.documentElement.setAttribute('data-theme', next)
    localStorage.setItem('sentinel.theme', next)
    setTheme(next)
  }, [theme])
  return [theme, toggle]
}

function isTyping(e: KeyboardEvent): boolean {
  const t = e.target as HTMLElement | null
  return !!t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)
}

/** Keyboard shortcuts. Keys are single keys ("j"), chords ("mod+k") or sequences ("g a"). */
export function useHotkeys(map: Record<string, (e: KeyboardEvent) => void>, deps: unknown[] = []) {
  const seq = useRef<{ key: string; at: number } | null>(null)
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey
      const key = e.key.toLowerCase()
      if (mod && map[`mod+${key}`]) {
        e.preventDefault()
        map[`mod+${key}`](e)
        return
      }
      if (isTyping(e) || mod || e.altKey) return
      const prev = seq.current
      if (prev && Date.now() - prev.at < 900 && map[`${prev.key} ${key}`]) {
        e.preventDefault()
        seq.current = null
        map[`${prev.key} ${key}`](e)
        return
      }
      if (map[key] && !e.shiftKey) {
        e.preventDefault()
        map[key](e)
        seq.current = null
        return
      }
      if (e.shiftKey && map[`shift+${key}`]) {
        e.preventDefault()
        map[`shift+${key}`](e)
        return
      }
      seq.current = { key, at: Date.now() }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
}

/** Live trace of an investigation over Server-Sent Events, with resume after reconnects. */
export function useInvestigationStream(invId: string | undefined, active: boolean) {
  const [events, setEvents] = useState<TraceEvent[]>([])
  const [connected, setConnected] = useState(false)
  const last = useRef(0)
  const qc = useQueryClient()

  useEffect(() => {
    setEvents([])
    last.current = 0
  }, [invId])

  useEffect(() => {
    if (!invId) return
    let es: EventSource | null = null
    let closed = false
    // Load what already happened, then stream the rest.
    fetch(`/api/investigations/${invId}/events?after=${last.current}`)
      .then((r) => r.json())
      .then((rows: TraceEvent[]) => {
        if (closed) return
        if (rows.length) {
          last.current = rows[rows.length - 1].seq
          setEvents((prev) => mergeEvents(prev, rows))
        }
        if (!active) return
        es = new EventSource(`/api/investigations/${invId}/stream?after=${last.current}`)
        es.onopen = () => setConnected(true)
        es.addEventListener('trace', (msg) => {
          const ev = JSON.parse((msg as MessageEvent).data) as TraceEvent
          last.current = Math.max(last.current, ev.seq)
          setEvents((prev) => mergeEvents(prev, [ev]))
          if (ev.kind === 'status' || ev.kind === 'report' || ev.kind === 'awaiting_approval') {
            qc.invalidateQueries({ queryKey: ['investigation', invId] })
          }
        })
        es.addEventListener('end', () => {
          es?.close()
          setConnected(false)
          qc.invalidateQueries({ queryKey: ['investigation', invId] })
          qc.invalidateQueries({ queryKey: ['alerts'] })
          qc.invalidateQueries({ queryKey: ['approvals'] })
        })
        es.onerror = () => setConnected(false)
      })
      .catch(() => setConnected(false))
    return () => {
      closed = true
      es?.close()
    }
  }, [invId, active, qc])

  return { events, connected }
}

function mergeEvents(prev: TraceEvent[], add: TraceEvent[]): TraceEvent[] {
  const seen = new Set(prev.map((e) => e.seq))
  const out = prev.slice()
  for (const e of add) if (!seen.has(e.seq)) out.push(e)
  out.sort((a, b) => a.seq - b.seq)
  return out
}

/** Replays a recorded trace at a chosen speed (for demos of finished investigations). */
export function useReplay(events: TraceEvent[], speed: number, playing: boolean) {
  const [count, setCount] = useState(events.length)
  useEffect(() => {
    if (!playing) {
      setCount(events.length)
      return
    }
    setCount(0)
    if (!events.length) return
    let i = 0
    let timer: number
    const step = () => {
      i += 1
      setCount(i)
      if (i >= events.length) return
      const gap = Math.min(1800, Math.max(40, (events[i].ts_ms - events[i - 1].ts_ms) / speed))
      timer = window.setTimeout(step, gap)
    }
    timer = window.setTimeout(step, 200)
    return () => window.clearTimeout(timer)
  }, [playing, speed, events])
  return playing ? events.slice(0, count) : events
}

export function useLocalStorage<T>(key: string, initial: T): [T, (v: T) => void] {
  const [v, setV] = useState<T>(() => {
    try {
      const s = localStorage.getItem(key)
      return s ? (JSON.parse(s) as T) : initial
    } catch {
      return initial
    }
  })
  const set = useCallback(
    (nv: T) => {
      setV(nv)
      localStorage.setItem(key, JSON.stringify(nv))
    },
    [key],
  )
  return [v, set]
}
