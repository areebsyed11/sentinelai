const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const pad = (n: number) => String(n).padStart(2, '0')

/** Telemetry timestamps are UTC; show them as UTC so they match the raw records. */
export function fmtTs(iso?: string | null, withSeconds = false): string {
  if (!iso) return '–'
  const d = new Date(iso)
  if (isNaN(d.getTime())) return iso
  const t = `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}${withSeconds ? `:${pad(d.getUTCSeconds())}` : ''}`
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${t}`
}

export function fmtTime(iso?: string | null): string {
  if (!iso) return '–'
  const d = new Date(iso)
  return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`
}

export function relTime(iso?: string | null): string {
  if (!iso) return '–'
  const s = (Date.now() - new Date(iso).getTime()) / 1000
  if (s < 45) return 'just now'
  if (s < 3600) return `${Math.round(s / 60)}m ago`
  if (s < 86400) return `${Math.round(s / 3600)}h ago`
  return `${Math.round(s / 86400)}d ago`
}

export function compact(n?: number | null): string {
  if (n === undefined || n === null || isNaN(n)) return '–'
  const a = Math.abs(n)
  if (a >= 1e9) return `${(n / 1e9).toFixed(1)}B`
  if (a >= 1e6) return `${(n / 1e6).toFixed(1)}M`
  if (a >= 1e4) return `${(n / 1e3).toFixed(1)}K`
  return n.toLocaleString('en-US', { maximumFractionDigits: 1 })
}

export function pct(x?: number | null, digits = 0): string {
  if (x === undefined || x === null || isNaN(x)) return '–'
  return `${(x * 100).toFixed(digits)}%`
}

export function duration(ms?: number | null): string {
  if (!ms && ms !== 0) return '–'
  const s = ms / 1000
  if (s < 1) return `${Math.round(ms)}ms`
  if (s < 60) return `${s.toFixed(s < 10 ? 1 : 0)}s`
  const m = Math.floor(s / 60)
  return `${m}m ${Math.round(s % 60)}s`
}

export function bytes(n?: number | null): string {
  if (!n) return '0 B'
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  let v = n
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(v < 10 && i ? 1 : 0)} ${u[i]}`
}

export const VERDICT_LABEL: Record<string, string> = {
  confirmed_incident: 'Confirmed incident',
  suspicious: 'Suspicious',
  false_positive: 'False positive',
  undetermined: 'Undetermined',
}

export const PIPELINE_LABEL: Record<string, string> = {
  single_prompt: 'Single prompt',
  single_agent: 'Single agent',
  multi_agent_no_critic: 'Multi-agent, no critic',
  multi_agent: 'Multi-agent + critic',
}

export const AGENT_LABEL: Record<string, string> = {
  orchestrator: 'Orchestrator',
  log_analyst: 'Log Analyst',
  context: 'Context',
  threat_intel: 'Threat Intel',
  critic: 'Critic',
  single_agent: 'Single agent',
  single_prompt: 'Single prompt',
  siem: 'SIEM',
  judge: 'Judge',
  system: 'System',
}

/** Fixed identity colours per agent (categorical slots 1-5, never re-ordered). */
export const AGENT_COLOR: Record<string, string> = {
  orchestrator: 'var(--s1)',
  log_analyst: 'var(--s2)',
  context: 'var(--s3)',
  threat_intel: 'var(--s4)',
  critic: 'var(--s5)',
  single_agent: 'var(--s1)',
  single_prompt: 'var(--s1)',
}

export const SERIES = ['var(--s1)', 'var(--s2)', 'var(--s3)', 'var(--s4)', 'var(--s5)', 'var(--s6)']

export const CATEGORY_LABEL: Record<string, string> = {
  brute_force: 'Brute force',
  phishing: 'Phishing',
  suspicious_login: 'Suspicious login',
  suspicious_powershell: 'PowerShell',
  web_compromise: 'Web compromise',
  lateral_movement: 'Lateral movement',
  data_exfiltration: 'Exfiltration',
  credential_access: 'Credential access',
  discovery: 'Discovery',
  persistence: 'Persistence',
  impact: 'Impact',
  benign_lookalike: 'Benign look-alike',
  adversarial: 'Adversarial',
}

export function label(map: Record<string, string>, key?: string | null): string {
  if (!key) return '–'
  return map[key] ?? key.replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase())
}

export function shortModel(spec?: string | null): string {
  if (!spec) return '–'
  const [, name = spec] = spec.split(/:(.*)/s)
  return name.split('/').pop() ?? name
}

export function providerOf(spec?: string | null): string {
  return spec?.split(':')[0] ?? ''
}

/** Matches IDs that can be cited as evidence (events, context records, ATT&CK, CVE). */
export const EVIDENCE_ID_RE =
  /\b(?:AUTH|IDP|M365|MAIL|NET|END|USR|AST|CHG|HD|HR|TRV|IOC|HIST)-[0-9]{2,6}\b|\bT1[0-9]{3}(?:\.[0-9]{3})?\b|\bCVE-[0-9]{4}-[0-9]{4,7}\b/g
