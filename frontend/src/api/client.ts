import type {
  AlertCreatePayload,
  AlertItem,
  ArchitectureMode,
  EvaluationRun,
  EvaluationScenarioMeta,
  InvestigationDetail,
  InvestigationSummary,
  KnownEntities,
  LLMStatus,
  OverviewStats,
} from '../types'

const API_BASE = ''

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options?.headers || {}) },
    ...options,
  })
  if (!res.ok) {
    let detail = `HTTP ${res.status}`
    try {
      const body = await res.json()
      detail = body.detail || JSON.stringify(body)
    } catch {
      detail = await res.text()
    }
    throw new Error(detail)
  }
  return res.json() as Promise<T>
}

export const api = {
  // System & Overview
  getOverview: () => request<OverviewStats>('/api/system/overview'),
  getHealth: () => request<any>('/api/system/health'),
  getLLMConfig: () => request<LLMStatus>('/api/system/llm'),
  updateLLMConfig: (payload: Record<string, unknown>) =>
    request<LLMStatus>('/api/system/llm', { method: 'PUT', body: JSON.stringify(payload) }),
  testLLM: () => request<{ connected: boolean; message: string }>('/api/system/llm/test', { method: 'POST' }),
  getKBStats: () => request<any>('/api/system/kb'),
  searchKB: (q: string, sourceType?: string) => {
    const params = new URLSearchParams({ q })
    if (sourceType && sourceType !== 'all') params.set('source_type', sourceType)
    return request<{ query: string; embedding_backend: string; results: any[] }>(
      `/api/system/kb/search?${params.toString()}`
    )
  },

  // Alerts
  listAlerts: (params?: { category?: string; status?: string; search?: string }) => {
    const qs = new URLSearchParams()
    if (params?.category && params.category !== 'all') qs.set('category', params.category)
    if (params?.status && params.status !== 'all') qs.set('status', params.status)
    if (params?.search) qs.set('search', params.search)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<AlertItem[]>(`/api/alerts${suffix}`)
  },
  getAlert: (id: string) => request<AlertItem>(`/api/alerts/${id}`),
  createAlert: (payload: AlertCreatePayload) =>
    request<AlertItem>('/api/alerts', { method: 'POST', body: JSON.stringify(payload) }),
  getAlertRelatedLogs: (id: string) => request<any>(`/api/alerts/${id}/related-logs`),
  getKnownEntities: () => request<KnownEntities>('/api/alerts/entities'),

  // Investigations
  startInvestigation: (alertId: string, architectureMode: ArchitectureMode = 'multi_agent') =>
    request<InvestigationDetail>('/api/investigations/start', {
      method: 'POST',
      body: JSON.stringify({ alert_id: alertId, architecture_mode: architectureMode }),
    }),
  listInvestigations: (params?: { alert_id?: string; architecture_mode?: string }) => {
    const qs = new URLSearchParams()
    if (params?.alert_id) qs.set('alert_id', params.alert_id)
    if (params?.architecture_mode && params.architecture_mode !== 'all') {
      qs.set('architecture_mode', params.architecture_mode)
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<InvestigationSummary[]>(`/api/investigations${suffix}`)
  },
  getInvestigation: (id: string) => request<InvestigationDetail>(`/api/investigations/${id}`),
  exportMarkdownUrl: (id: string) => `${API_BASE}/api/investigations/${id}/export/markdown`,

  // Human Approvals
  listApprovals: (status: string = 'pending') =>
    request<InvestigationDetail[]>(`/api/approvals?status=${encodeURIComponent(status)}`),
  submitApproval: (
    investigationId: string,
    payload: {
      reviewer_name: string
      decision: 'approved' | 'modified' | 'rejected'
      override_verdict?: string
      override_severity?: string
      approved_actions: string[]
      notes: string
    }
  ) =>
    request<any>(`/api/approvals/${investigationId}/review`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Evaluation
  listEvalScenarios: () => request<EvaluationScenarioMeta[]>('/api/evaluation/scenarios'),
  startEvaluationRun: (payload: {
    name: string
    configurations: ArchitectureMode[]
    scenario_ids?: string[]
  }) =>
    request<EvaluationRun>('/api/evaluation/runs', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listEvaluationRuns: () => request<EvaluationRun[]>('/api/evaluation/runs'),
  getEvaluationRun: (runId: string) => request<EvaluationRun>(`/api/evaluation/runs/${runId}`),
  evaluationReportUrl: (runId: string) => `${API_BASE}/api/evaluation/runs/${runId}/report/markdown`,
}

export function subscribeInvestigationStream(
  investigationId: string,
  handlers: {
    onEvent: (eventType: string, data: any) => void
    onError?: () => void
  }
): () => void {
  const es = new EventSource(`${API_BASE}/api/investigations/${investigationId}/stream`)
  const types = [
    'investigation_started',
    'agent_active',
    'agent_step',
    'investigation_completed',
    'investigation_failed',
  ]
  for (const t of types) {
    es.addEventListener(t, (e: MessageEvent) => {
      try {
        handlers.onEvent(t, JSON.parse(e.data))
      } catch {
        handlers.onEvent(t, e.data)
      }
      if (t === 'investigation_completed' || t === 'investigation_failed') {
        es.close()
      }
    })
  }
  es.onerror = () => {
    handlers.onError?.()
  }
  return () => es.close()
}
