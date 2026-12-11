export type VerdictType = 'false_positive' | 'suspicious' | 'confirmed_incident'
export type SeverityType = 'low' | 'medium' | 'high' | 'critical'
export type ArchitectureMode =
  | 'multi_agent'
  | 'multi_agent_no_critic'
  | 'single_agent'
  | 'single_prompt'

export interface AlertItem {
  id: string
  scenario_id?: string | null
  title: string
  category: string
  source_system: string
  initial_severity: string
  description: string
  timestamp: string
  affected_user?: string | null
  affected_host?: string | null
  source_ip?: string | null
  destination_ip?: string | null
  indicators: string[]
  is_benchmark_scenario: boolean
  status: string
  created_at: string
  latest_investigation_id?: string | null
  latest_verdict?: string | null
  latest_severity?: string | null
  latest_confidence?: number | null
  latest_approval_status?: string | null
}

export interface AlertCreatePayload {
  title: string
  category: string
  source_system: string
  initial_severity: SeverityType
  description: string
  affected_user?: string
  affected_host?: string
  source_ip?: string
  destination_ip?: string
  indicators: string[]
}

export interface EntityOption {
  value: string
  label: string
  hosts?: string[]
  ip?: string | null
}

export interface KnownEntities {
  users: EntityOption[]
  hosts: EntityOption[]
  ips: EntityOption[]
  indicators: EntityOption[]
}

export interface AgentTraceItem {
  id?: number
  step_order: number
  agent_name: string
  action_type: string
  summary: string
  tool_name?: string | null
  tool_input?: Record<string, unknown> | null
  tool_output_preview?: Record<string, unknown> | null
  evidence_ids: string[]
  duration_ms: number
  created_at?: string
}

export interface TimelineEvent {
  event_id: string
  timestamp: string
  source: string
  host?: string
  user?: string
  summary: string
  correlation_reasons?: string[]
  raw?: Record<string, unknown>
}

export interface ObservedEvidenceItem {
  id: string
  evidence_type: string
  source_agent: string
  timestamp?: string
  title: string
  summary: string
  raw?: Record<string, unknown>
}

export interface MitreTechnique {
  technique_id: string
  name: string
  tactic: string
  relevance: string
}

export interface CveReference {
  cve_id: string
  severity?: string
  relevance: string
}

export interface RecommendedAction {
  action: string
  priority: string
  impact_level?: string
  rationale: string
}

export interface HumanApprovalItem {
  id: number
  investigation_id: string
  reviewer_name: string
  decision: string
  override_verdict?: string | null
  override_severity?: string | null
  approved_actions: string[]
  notes: string
  created_at: string
}

export interface InvestigationSummary {
  id: string
  alert_id: string
  alert_title?: string | null
  alert_category?: string | null
  architecture_mode: string
  llm_provider: string
  llm_model: string
  status: string
  verdict?: string | null
  severity?: string | null
  confidence_score?: number | null
  evidence_quality_score?: number | null
  requires_human_approval: boolean
  approval_status: string
  tool_calls_count: number
  critic_loops_used: number
  duration_seconds?: number | null
  started_at: string
  completed_at?: string | null
}

export interface InvestigationDetail extends InvestigationSummary {
  approval_reasons: string[]
  confidence_breakdown: Record<string, number | null>
  executive_summary?: string | null
  investigation_plan: string[]
  timeline: TimelineEvent[]
  observed_evidence: ObservedEvidenceItem[]
  mitre_techniques: MitreTechnique[]
  cve_references: CveReference[]
  agent_findings: Record<string, any>
  critic_review: Record<string, any>
  recommended_actions: RecommendedAction[]
  verification_audit: Record<string, any>
  error_message?: string | null
  traces: AgentTraceItem[]
  approvals: HumanApprovalItem[]
}

export interface LLMProviderMeta {
  label: string
  default_model: string
  recommended_models: string[]
  requires_api_key: boolean
  key_env_var: string | null
  signup_url: string
}

export interface LLMStatus {
  provider: string
  model: string
  temperature: number
  key_configured: boolean
  ollama_base_url: string
  openai_base_url: string
  max_critic_loops: number
  hitl_confidence_threshold: number
  providers: Record<string, LLMProviderMeta>
}

export interface OverviewStats {
  total_alerts: number
  open_alerts: number
  total_investigations: number
  completed_investigations: number
  pending_approvals: number
  avg_investigation_time_sec: number
  avg_evidence_quality: number
  verdict_distribution: Record<string, number>
  severity_distribution: Record<string, number>
  alert_categories: Record<string, number>
  latest_evaluation_run_id?: string | null
  llm: LLMStatus
  kb_documents: number
}

export interface EvaluationScenarioMeta {
  alert_id: string
  scenario_id: string
  title: string
  category: string
  expected_verdict: string
  expected_severity: string
  expected_mitre_ids: string[]
  expected_evidence_ids: string[]
}

export interface EvaluationCaseResult {
  id: number
  scenario_id: string
  alert_id: string
  category: string
  configuration: string
  expected_verdict: string
  predicted_verdict: string
  expected_severity: string
  predicted_severity: string
  verdict_correct: boolean
  is_false_positive: boolean
  severity_exact_match: boolean
  severity_within_one: boolean
  confidence_score: number
  evidence_quality_score: number
  hallucinated_citations: number
  missed_indicators: number
  unnecessary_escalation: boolean
  tool_calls_count: number
  duration_seconds: number
  error_tags: string[]
  investigation_id?: string | null
}

export interface EvaluationRun {
  id: string
  name: string
  status: string
  llm_provider: string
  llm_model: string
  configurations: string[]
  scenario_ids: string[]
  total_cases: number
  completed_cases: number
  summary_metrics: {
    by_configuration?: Record<string, any>
    failed_cases?: { configuration: string; scenario_id: string; error: string }[]
  }
  error_message?: string | null
  started_at: string
  completed_at?: string | null
  case_results: EvaluationCaseResult[]
}
