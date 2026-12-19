import clsx from 'clsx'
import {
  Activity,
  BookOpenCheck,
  Boxes,
  FlaskConical,
  Gauge,
  Hand,
  Inbox,
  Moon,
  Network,
  ScrollText,
  Search,
  Settings,
  Sun,
  Users,
} from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { api } from '../lib/api'
import { useHotkeys, useTheme } from '../lib/hooks'
import { CommandPalette } from './CommandPalette'
import { ModelTag } from './badges'
import { Kbd } from './ui'

export function Logo({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <rect width="32" height="32" rx="7" fill="var(--raised)" stroke="var(--line-strong)" />
      <path d="M8 20.5 16 7l8 13.5" fill="none" stroke="var(--accent)" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="16" cy="23.5" r="2.4" fill="var(--accent)" />
    </svg>
  )
}

function NavItem({ to, icon, children, count, hint, end }: { to: string; icon: ReactNode; children: ReactNode; count?: number; hint?: string; end?: boolean }) {
  return (
    <NavLink
      to={to}
      end={end}
      className={({ isActive }) =>
        clsx(
          'group flex h-8 items-center gap-2.5 rounded-md px-2.5 text-sm transition-colors',
          isActive ? 'bg-raised font-medium text-ink' : 'text-ink-2 hover:bg-raised hover:text-ink',
        )
      }
    >
      {({ isActive }) => (
        <>
          <span className={clsx('shrink-0', isActive ? 'text-accent' : 'text-ink-3 group-hover:text-ink-2')}>{icon}</span>
          <span className="flex-1 truncate">{children}</span>
          {count ? (
            <span className="num min-w-[20px] rounded-full bg-warn/15 px-1.5 text-center font-mono text-2xs leading-[18px] text-warn">{count}</span>
          ) : hint ? (
            <span className="hidden font-mono text-2xs text-ink-3 group-hover:inline">{hint}</span>
          ) : null}
        </>
      )}
    </NavLink>
  )
}

function Group({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="space-y-0.5">
      <div className="eyebrow px-2.5 pb-1 pt-4">{label}</div>
      {children}
    </div>
  )
}

export function Shell() {
  const [theme, toggleTheme] = useTheme()
  const [paletteOpen, setPaletteOpen] = useState(false)
  const nav = useNavigate()
  const status = useQuery({ queryKey: ['status'], queryFn: () => api.get('/api/system/status'), staleTime: 30000 })
  const approvals = useQuery({ queryKey: ['approvals'], queryFn: () => api.get<any[]>('/api/approvals'), refetchInterval: 8000 })

  useHotkeys(
    {
      'mod+k': () => setPaletteOpen((o) => !o),
      '/': () => setPaletteOpen(true),
      'g o': () => nav('/'),
      'g a': () => nav('/alerts'),
      'g p': () => nav('/approvals'),
      'g i': () => nav('/investigations'),
      'g h': () => nav('/hunt'),
      'g r': () => nav('/rules'),
      'g g': () => nav('/agents'),
      'g e': () => nav('/evaluation'),
      'g u': () => nav('/study'),
      'g s': () => nav('/settings'),
      't': () => toggleTheme(),
    },
    [toggleTheme],
  )

  const ready = (status.data?.providers ?? []).filter((p: any) => p.ready)
  return (
    <div className="grid h-full grid-cols-[228px_1fr]">
      <aside className="flex h-full flex-col border-r border-line bg-surface">
        <div className="flex h-14 items-center gap-2.5 border-b border-line px-4">
          <Logo />
          <div className="leading-tight">
            <div className="text-[15px] font-semibold tracking-[-0.01em] text-ink">SentinelAI</div>
            <div className="font-mono text-2xs text-ink-3">agentic SOC triage</div>
          </div>
        </div>
        <nav className="flex-1 overflow-y-auto px-2 pb-4">
          <Group label="Operate">
            <NavItem to="/" end icon={<Gauge size={15} />} hint="g o">
              Overview
            </NavItem>
            <NavItem to="/alerts" icon={<Inbox size={15} />} hint="g a">
              Alerts
            </NavItem>
            <NavItem to="/approvals" icon={<Hand size={15} />} count={approvals.data?.length} hint="g p">
              Approvals
            </NavItem>
            <NavItem to="/investigations" icon={<Activity size={15} />} hint="g i">
              Investigations
            </NavItem>
          </Group>
          <Group label="Detect">
            <NavItem to="/hunt" icon={<Search size={15} />} hint="g h">
              Hunt
            </NavItem>
            <NavItem to="/rules" icon={<ScrollText size={15} />} hint="g r">
              Detection rules
            </NavItem>
          </Group>
          <Group label="Research">
            <NavItem to="/agents" icon={<Network size={15} />} hint="g g">
              Agent architecture
            </NavItem>
            <NavItem to="/evaluation" icon={<FlaskConical size={15} />} hint="g e">
              Evaluation
            </NavItem>
            <NavItem to="/study" icon={<Users size={15} />} hint="g u">
              Analyst study
            </NavItem>
          </Group>
          <Group label="System">
            <NavItem to="/settings" icon={<Settings size={15} />} hint="g s">
              Models & settings
            </NavItem>
          </Group>
        </nav>
        <div className="border-t border-line px-4 py-3">
          <div className="eyebrow mb-1.5">Model providers</div>
          <div className="flex flex-wrap gap-x-3 gap-y-1">
            {(status.data?.providers ?? [])
              .filter((p: any) => ['groq', 'gemini', 'ollama', 'anthropic', 'openai'].includes(p.id))
              .map((p: any) => (
                <span key={p.id} className="inline-flex items-center gap-1.5 text-2xs text-ink-2" title={p.ready ? 'Ready' : 'Not configured'}>
                  <span className={clsx('h-1.5 w-1.5 rounded-full', p.ready ? 'bg-ok' : 'bg-line-strong')} />
                  {p.id}
                </span>
              ))}
          </div>
          <div className="mt-2 text-2xs text-ink-3">{!status.data ? 'Checking providers…' : ready.length ? `${ready.length} ready · read-only sandbox` : 'No provider configured'}</div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="flex h-14 shrink-0 items-center justify-between gap-4 border-b border-line bg-bg px-6">
          <button
            onClick={() => setPaletteOpen(true)}
            className="flex h-8 w-[min(420px,50vw)] items-center gap-2 rounded-md border border-line bg-surface px-2.5 text-sm text-ink-3 transition-colors hover:border-line-strong"
          >
            <Search size={14} />
            <span className="flex-1 text-left">Jump to an alert, investigation or page</span>
            <Kbd>Ctrl</Kbd>
            <Kbd>K</Kbd>
          </button>
          <div className="flex items-center gap-3">
            <span className="hidden items-center gap-1.5 text-xs text-ink-3 lg:inline-flex">
              <Boxes size={13} /> Halcyon Freight · synthetic telemetry
            </span>
            {status.data?.settings?.default_model && <ModelTag spec={status.data.settings.default_model} />}
            <button onClick={toggleTheme} className="rounded-md p-1.5 text-ink-3 hover:bg-raised hover:text-ink" aria-label="Toggle theme" title="Toggle theme (t)">
              {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
            </button>
            <a
              href="/docs"
              target="_blank"
              rel="noreferrer"
              className="rounded-md p-1.5 text-ink-3 hover:bg-raised hover:text-ink"
              title="API documentation (OpenAPI)"
            >
              <BookOpenCheck size={15} />
            </a>
          </div>
        </header>
        <main className="min-h-0 flex-1 overflow-y-auto">
          <div className="mx-auto w-full max-w-[1480px] px-6 py-6">
            <Outlet />
          </div>
        </main>
      </div>
      <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} toggleTheme={toggleTheme} />
    </div>
  )
}
