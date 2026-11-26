import React, { useState } from 'react'
import { ChevronDown, ChevronRight, Globe, KeyRound, Terminal } from 'lucide-react'
import type { TimelineEvent } from '../types'

export const TimelineView: React.FC<{ timeline: TimelineEvent[] }> = ({ timeline }) => {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})

  if (!timeline || timeline.length === 0) {
    return (
      <div className="bg-soc-card border border-soc-border rounded-xl p-8 text-center text-slate-400 text-sm">
        No correlated log events were recorded for this investigation.
      </div>
    )
  }

  const iconFor = (src: string) => {
    if (src === 'authentication') return <KeyRound className="w-4 h-4 text-amber-400" />
    if (src === 'network') return <Globe className="w-4 h-4 text-cyan-400" />
    return <Terminal className="w-4 h-4 text-rose-400" />
  }

  return (
    <div className="bg-soc-card border border-soc-border rounded-xl p-5">
      <div className="flex items-center justify-between mb-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">
            Correlated Security Event Timeline (Observed Log Evidence)
          </h3>
          <p className="text-xs text-slate-400">
            Chronologically ordered raw records from Authentication, Network, and Endpoint logs.
          </p>
        </div>
        <span className="text-xs font-mono text-cyan-300 bg-cyan-500/10 border border-cyan-500/25 px-2.5 py-1 rounded">
          {timeline.length} Events
        </span>
      </div>

      <div className="relative pl-6 border-l border-soc-border space-y-4">
        {timeline.map((ev) => {
          const isOpen = !!expanded[ev.event_id]
          return (
            <div key={ev.event_id} className="relative">
              <span className="absolute -left-[33px] top-2 w-4 h-4 rounded-full bg-soc-surface border-2 border-cyan-500 flex items-center justify-center" />
              <div className="bg-soc-surface/80 border border-soc-border rounded-lg p-3.5 hover:border-cyan-500/40 transition-colors">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {iconFor(ev.source)}
                    <span className="font-mono text-xs font-semibold text-cyan-300">{ev.event_id}</span>
                    <span className="text-[11px] uppercase px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
                      {ev.source}
                    </span>
                    {ev.host && (
                      <span className="text-xs text-slate-400 font-mono">host:{ev.host}</span>
                    )}
                    {ev.user && (
                      <span className="text-xs text-slate-400 font-mono">user:{ev.user}</span>
                    )}
                  </div>
                  <span className="text-xs font-mono text-slate-400">{ev.timestamp}</span>
                </div>

                <p className="text-sm text-slate-200 mt-2 leading-relaxed">{ev.summary}</p>

                {ev.raw && (
                  <button
                    onClick={() => setExpanded((prev) => ({ ...prev, [ev.event_id]: !isOpen }))}
                    className="mt-2 inline-flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300"
                  >
                    {isOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                    {isOpen ? 'Hide raw log record' : 'Inspect raw log record'}
                  </button>
                )}

                {isOpen && ev.raw && (
                  <pre className="mt-2 p-3 rounded bg-slate-950/90 border border-slate-800 text-xs font-mono text-slate-300 overflow-x-auto">
                    {JSON.stringify(ev.raw, null, 2)}
                  </pre>
                )}
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
