import { Command } from 'cmdk'
import { Activity, FlaskConical, Gauge, Hand, Inbox, Moon, Network, RefreshCw, ScrollText, Search, Settings, Users } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import type { AlertRow, InvestigationLight } from '../lib/types'
import { SeverityGlyph, VerdictGlyph } from './badges'

const PAGES = [
  { to: '/', label: 'Overview', icon: Gauge, keys: 'g o' },
  { to: '/alerts', label: 'Alert queue', icon: Inbox, keys: 'g a' },
  { to: '/approvals', label: 'Approvals', icon: Hand, keys: 'g p' },
  { to: '/investigations', label: 'Investigations', icon: Activity, keys: 'g i' },
  { to: '/hunt', label: 'Threat hunting (HQL)', icon: Search, keys: 'g h' },
  { to: '/rules', label: 'Detection rules', icon: ScrollText, keys: 'g r' },
  { to: '/agents', label: 'Agent architecture', icon: Network, keys: 'g g' },
  { to: '/evaluation', label: 'Evaluation', icon: FlaskConical, keys: 'g e' },
  { to: '/study', label: 'Analyst study', icon: Users, keys: 'g u' },
  { to: '/settings', label: 'Models & settings', icon: Settings, keys: 'g s' },
]

export function CommandPalette({ open, onOpenChange, toggleTheme }: { open: boolean; onOpenChange: (o: boolean) => void; toggleTheme: () => void }) {
  const nav = useNavigate()
  const qc = useQueryClient()
  const alerts = useQuery({ queryKey: ['alerts', {}], queryFn: () => api.get('/api/alerts'), enabled: open })
  const invs = useQuery({ queryKey: ['investigations', 'palette'], queryFn: () => api.get<InvestigationLight[]>('/api/investigations?limit=30'), enabled: open })
  const go = (to: string) => {
    onOpenChange(false)
    nav(to)
  }
  return (
    <Command.Dialog
      open={open}
      onOpenChange={onOpenChange}
      label="Command palette"
      className="fixed left-1/2 top-[12vh] z-50 w-[min(640px,92vw)] -translate-x-1/2 overflow-hidden rounded-xl border border-line bg-surface shadow-pop"
      overlayClassName="fixed inset-0 z-40 bg-[var(--scrim)]"
    >
      <Command.Input placeholder="Type a command, alert ID, user or host…" autoFocus />
      <Command.List>
        <Command.Empty>No results.</Command.Empty>
        <Command.Group heading="Go to">
          {PAGES.map((p) => (
            <Command.Item key={p.to} value={`page ${p.label}`} onSelect={() => go(p.to)}>
              <p.icon size={14} className="text-ink-3" />
              <span className="flex-1">{p.label}</span>
              <span className="font-mono text-2xs text-ink-3">{p.keys}</span>
            </Command.Item>
          ))}
        </Command.Group>
        <Command.Group heading="Alerts">
          {(alerts.data?.alerts ?? []).map((a: AlertRow) => (
            <Command.Item
              key={a.id}
              value={`${a.id} ${a.title} ${(a.entities.users ?? []).join(' ')} ${(a.entities.hosts ?? []).join(' ')}`}
              onSelect={() => go(`/alerts/${a.id}`)}
            >
              <SeverityGlyph severity={a.severity} />
              <span className="font-mono text-2xs text-ink-3">{a.id}</span>
              <span className="flex-1 truncate">{a.title}</span>
            </Command.Item>
          ))}
        </Command.Group>
        <Command.Group heading="Investigations">
          {(invs.data ?? []).map((i) => (
            <Command.Item key={i.id} value={`${i.id} ${i.alert_title ?? ''} ${i.verdict ?? ''}`} onSelect={() => go(`/investigations/${i.id}`)}>
              <VerdictGlyph verdict={i.verdict} />
              <span className="font-mono text-2xs text-ink-3">{i.id}</span>
              <span className="flex-1 truncate">{i.alert_title}</span>
            </Command.Item>
          ))}
        </Command.Group>
        <Command.Group heading="Actions">
          <Command.Item
            value="toggle theme dark light"
            onSelect={() => {
              toggleTheme()
              onOpenChange(false)
            }}
          >
            <Moon size={14} className="text-ink-3" /> Toggle light / dark theme
          </Command.Item>
          <Command.Item
            value="re-run detection rules sigma"
            onSelect={async () => {
              onOpenChange(false)
              await api.post('/api/alerts/redetect')
              qc.invalidateQueries({ queryKey: ['alerts'] })
            }}
          >
            <RefreshCw size={14} className="text-ink-3" /> Re-run Sigma detection over the telemetry lake
          </Command.Item>
        </Command.Group>
      </Command.List>
    </Command.Dialog>
  )
}
