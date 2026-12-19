export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type Verdict = 'confirmed_incident' | 'suspicious' | 'false_positive'
export type Pipeline = 'single_prompt' | 'single_agent' | 'multi_agent_no_critic' | 'multi_agent'

export interface AlertRow {
  id: string
  title: string
  severity: Severity
  category: string
  status: string
  first_seen: string
  last_seen: string
  entities: { users?: string[]; hosts?: string[]; ips?: string[] }
  attack_ids: string[]
  rules: string[]
  event_count: number
  analyst_verdict?: Verdict | null
  latest_investigation: null | {
    id: string
    status: string
    verdict: Verdict | null
    severity: Severity | null
    confidence: number | null
    pipeline: Pipeline
    model: string
  }
}

export interface Detection {
  rule_id: string
  rule_name: string
  title: string
  level: string
  description: string
  attack_ids: string[]
  summary: string
  event_ids: string[]
  first: string
  last: string
}

export interface AlertDetail extends AlertRow {
  detections: Detection[]
  default_window: { start: string; end: string } | null
  triggering_events: EventRec[]
  investigations: InvestigationLight[]
}

export type EventRec = Record<string, any> & { event_id: string; timestamp: string; source: string; message?: string }

export interface InvestigationLight {
  id: string
  alert_id: string
  alert_title?: string
  pipeline: Pipeline
  interactive: boolean
  models: Record<string, string>
  primary_model: string
  status: string
  verdict: Verdict | null
  severity: Severity | null
  confidence: number | null
  hitl_required: boolean
  tool_calls: number
  llm_calls: number
  input_tokens: number
  output_tokens: number
  duration_ms: number
  guardrails: string
  error: string | null
  experiment_id: string | null
  created_at: string
  finished_at: string | null
  summary?: string
}

export interface Investigation extends InvestigationLight {
  report: Report | null
  plan: any
  findings: any[] | null
  critic_reviews: any[] | null
  route_log: any[] | null
  ledger: LedgerItem[] | null
  usage: any
  ratings: Rating[]
  rating_criteria: Record<string, string>
}

export interface LedgerItem {
  id: string
  kind: string
  title: string
  summary: string
  agent: string
  tool: string
  timestamp: string | null
  data: any
}

export interface Rating {
  id: number
  judge: string
  scores: Record<string, number>
  overall: number
  rationale: string
  human: boolean
  created_at: string
}

export interface Report {
  verdict: Verdict
  severity: Severity
  confidence: number
  confidence_breakdown: { value: number; model: number; citation_precision: number; evidence_coverage: number; critic: number }
  executive_summary: string
  verdict_rationale: string
  key_findings: { finding: string; evidence_ids: string[]; verified_ids: string[] }[]
  attack_narrative: string
  mitre_techniques: { id: string; name: string; tactic: string; reason: string; evidence_ids: string[]; retrieved: boolean }[]
  dropped_techniques: string[]
  benign_explanations_considered: string[]
  recommended_actions: {
    action: string
    target?: string
    priority: string
    impact: 'high' | 'low'
    rationale?: string
    requires_approval: boolean
    execution: string
    status?: string
  }[]
  open_questions: string[]
  citations: { cited: string[]; valid: string[]; invalid: string[]; precision: number }
  cited_evidence: { id: string; kind: string; title: string; summary: string; timestamp: string | null; retrieved_by: string }[]
  guardrail_flags: any[]
  hitl: { required: boolean; reasons: string[] }
  analyst_decision?: any
  analyst_verdict?: Verdict
}

export interface TraceEvent {
  seq: number
  ts_ms: number
  kind: string
  agent: string | null
  data: any
}
