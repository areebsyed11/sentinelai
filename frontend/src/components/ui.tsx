import clsx from 'clsx'
import { Loader2 } from 'lucide-react'
import type { ButtonHTMLAttributes, ReactNode } from 'react'

type Variant = 'primary' | 'secondary' | 'ghost' | 'danger'

export function Button({
  variant = 'secondary',
  size = 'md',
  loading,
  icon,
  className,
  children,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: 'sm' | 'md'; loading?: boolean; icon?: ReactNode }) {
  return (
    <button
      {...rest}
      disabled={rest.disabled || loading}
      className={clsx(
        'inline-flex select-none items-center justify-center gap-1.5 whitespace-nowrap rounded-md font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50',
        size === 'sm' ? 'h-7 px-2.5 text-xs' : 'h-8 px-3 text-sm',
        variant === 'primary' && 'bg-primary-bg text-primary-ink hover:opacity-90',
        variant === 'secondary' && 'border border-line bg-raised text-ink hover:border-line-strong',
        variant === 'ghost' && 'text-ink-2 hover:bg-raised hover:text-ink',
        variant === 'danger' && 'border border-line bg-raised text-bad hover:border-bad/50',
        className,
      )}
    >
      {loading ? <Loader2 size={14} className="animate-spin" /> : icon}
      {children}
    </button>
  )
}

export function Panel({
  title,
  eyebrow,
  actions,
  children,
  className,
  bodyClass,
  flush,
}: {
  title?: ReactNode
  eyebrow?: ReactNode
  actions?: ReactNode
  children: ReactNode
  className?: string
  bodyClass?: string
  flush?: boolean
}) {
  return (
    <section className={clsx('panel flex min-w-0 flex-col', className)}>
      {(title || actions || eyebrow) && (
        <header className="flex min-h-[44px] items-center justify-between gap-3 border-b border-line px-4 py-2">
          <div className="min-w-0">
            {eyebrow && <div className="eyebrow mb-0.5">{eyebrow}</div>}
            {title && <h2 className="truncate text-sm font-semibold text-ink">{title}</h2>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-1.5">{actions}</div>}
        </header>
      )}
      <div className={clsx(!flush && 'p-4', 'min-w-0 flex-1', bodyClass)}>{children}</div>
    </section>
  )
}

export function PageHeader({
  title,
  eyebrow,
  description,
  actions,
  children,
}: {
  title: ReactNode
  eyebrow?: ReactNode
  description?: ReactNode
  actions?: ReactNode
  children?: ReactNode
}) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        {eyebrow && <div className="eyebrow mb-1.5">{eyebrow}</div>}
        <h1 className="text-2xl font-semibold tracking-[-0.015em] text-ink">{title}</h1>
        {description && <p className="mt-1 max-w-[72ch] text-sm text-ink-2">{description}</p>}
        {children}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  )
}

export function Tabs<T extends string>({
  value,
  onChange,
  items,
  className,
}: {
  value: T
  onChange: (v: T) => void
  items: { id: T; label: ReactNode; count?: number | string }[]
  className?: string
}) {
  return (
    <div role="tablist" className={clsx('flex items-center gap-4 border-b border-line', className)}>
      {items.map((it) => (
        <button
          key={it.id}
          role="tab"
          aria-selected={value === it.id}
          onClick={() => onChange(it.id)}
          className={clsx(
            '-mb-px flex h-9 items-center gap-1.5 border-b-2 text-sm transition-colors',
            value === it.id ? 'border-accent font-medium text-ink' : 'border-transparent text-ink-3 hover:text-ink-2',
          )}
        >
          {it.label}
          {it.count !== undefined && <span className="num font-mono text-2xs text-ink-3">{it.count}</span>}
        </button>
      ))}
    </div>
  )
}

export function Segmented<T extends string>({
  value,
  onChange,
  items,
  size = 'md',
}: {
  value: T
  onChange: (v: T) => void
  items: { id: T; label: ReactNode; title?: string }[]
  size?: 'sm' | 'md'
}) {
  return (
    <div className="inline-flex rounded-md border border-line bg-sunken p-0.5">
      {items.map((it) => (
        <button
          key={it.id}
          title={it.title}
          onClick={() => onChange(it.id)}
          className={clsx(
            'rounded-[5px] px-2.5 font-medium transition-colors',
            size === 'sm' ? 'h-6 text-xs' : 'h-7 text-sm',
            value === it.id ? 'bg-raised text-ink shadow-[0_0_0_1px_var(--line)]' : 'text-ink-3 hover:text-ink-2',
          )}
        >
          {it.label}
        </button>
      ))}
    </div>
  )
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="inline-flex h-[18px] min-w-[18px] items-center justify-center rounded border border-line bg-raised px-1 font-mono text-2xs text-ink-3">
      {children}
    </kbd>
  )
}

export function Spinner({ size = 14 }: { size?: number }) {
  return <Loader2 size={size} className="animate-spin text-ink-3" />
}

export function Empty({ title, children, icon }: { title: string; children?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
      {icon && <div className="mb-3 text-ink-3">{icon}</div>}
      <div className="text-sm font-medium text-ink">{title}</div>
      {children && <div className="mt-1 max-w-[48ch] text-sm text-ink-2">{children}</div>}
    </div>
  )
}

export function Loading({ label = 'Loading' }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 px-4 py-10 text-sm text-ink-3">
      <Spinner /> {label}
    </div>
  )
}

export function ErrorNote({ error }: { error: unknown }) {
  const msg = error instanceof Error ? error.message : String(error)
  return <div className="rounded-md border border-bad/40 bg-bad/5 px-3 py-2 text-sm text-bad">{msg}</div>
}

export function Stat({
  label,
  value,
  sub,
  accent,
}: {
  label: string
  value: ReactNode
  sub?: ReactNode
  accent?: boolean
}) {
  return (
    <div className="min-w-0">
      <div className="eyebrow">{label}</div>
      <div className={clsx('mt-1 text-xl font-semibold tracking-[-0.01em]', accent ? 'text-accent' : 'text-ink')}>
        {value}
      </div>
      {sub && <div className="mt-0.5 truncate text-xs text-ink-3">{sub}</div>}
    </div>
  )
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="block">
      <div className="eyebrow mb-1.5">{label}</div>
      {children}
      {hint && <div className="mt-1 text-xs text-ink-3">{hint}</div>}
    </label>
  )
}

export function Select({
  value,
  onChange,
  options,
  className,
}: {
  value: string
  onChange: (v: string) => void
  options: { value: string; label: string; disabled?: boolean }[]
  className?: string
}) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)} className={clsx('input pr-7', className)}>
      {options.map((o) => (
        <option key={o.value} value={o.value} disabled={o.disabled}>
          {o.label}
        </option>
      ))}
    </select>
  )
}

/** Horizontal meter: track is a lighter step of the fill. */
export function Meter({ value, color = 'var(--accent)', className }: { value: number; color?: string; className?: string }) {
  const v = Math.max(0, Math.min(1, value || 0))
  return (
    <div className={clsx('relative h-1.5 w-full overflow-hidden rounded-full', className)} style={{ background: 'var(--line)' }}>
      <div className="absolute inset-y-0 left-0 rounded-full" style={{ width: `${v * 100}%`, background: color }} />
    </div>
  )
}

export function KV({ k, children }: { k: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3 py-1.5">
      <dt className="shrink-0 text-xs text-ink-3">{k}</dt>
      <dd className="min-w-0 truncate text-right text-sm text-ink">{children}</dd>
    </div>
  )
}
