import React, { useEffect, useState } from 'react'
import { api } from './api/client'
import { Sidebar, type NavPage } from './components/Sidebar'
import { AlertsPage } from './pages/AlertsPage'
import { ApprovalsPage } from './pages/ApprovalsPage'
import { EvaluationPage } from './pages/EvaluationPage'
import { HistoryPage } from './pages/HistoryPage'
import { InvestigationPage } from './pages/InvestigationPage'
import { OverviewPage } from './pages/OverviewPage'
import { SettingsPage } from './pages/SettingsPage'
import type { ArchitectureMode, LLMStatus } from './types'

export default function App() {
  const [page, setPage] = useState<NavPage>('overview')
  const [activeInvestigationId, setActiveInvestigationId] = useState<string | null>(null)
  const [pendingApprovals, setPendingApprovals] = useState(0)
  const [llmStatus, setLlmStatus] = useState<LLMStatus | undefined>(undefined)
  const [toastError, setToastError] = useState<string | null>(null)

  const refreshShellStatus = () => {
    api
      .getOverview()
      .then((ov) => {
        setPendingApprovals(ov.pending_approvals || 0)
        setLlmStatus(ov.llm)
      })
      .catch(() => {})
  }

  useEffect(() => {
    refreshShellStatus()
  }, [page])

  const openInvestigation = (id: string) => {
    setActiveInvestigationId(id)
    setPage('investigation')
  }

  const startInvestigation = async (alertId: string, mode: ArchitectureMode = 'multi_agent') => {
    setToastError(null)
    try {
      const inv = await api.startInvestigation(alertId, mode)
      setActiveInvestigationId(inv.id)
      setPage('investigation')
      refreshShellStatus()
    } catch (e: any) {
      setToastError(e.message)
      if (String(e.message).toLowerCase().includes('api key')) {
        setPage('settings')
      }
    }
  }

  return (
    <div className="min-h-screen flex bg-soc-bg text-slate-100">
      <Sidebar
        currentPage={page}
        onNavigate={setPage}
        pendingApprovals={pendingApprovals}
        llm={llmStatus}
      />

      <main className="flex-1 min-w-0 p-6 lg:p-8 overflow-y-auto">
        <div className="max-w-7xl mx-auto">
          {toastError && (
            <div className="mb-4 p-3.5 rounded-xl bg-rose-500/15 border border-rose-500/40 text-xs text-rose-200 flex items-center justify-between">
              <span>{toastError}</span>
              <button onClick={() => setToastError(null)} className="text-rose-300 underline ml-4">
                Dismiss
              </button>
            </div>
          )}

          {page === 'overview' && (
            <OverviewPage
              onNavigate={setPage}
              onOpenInvestigation={openInvestigation}
              onStartQuickInvestigation={(aid) => startInvestigation(aid, 'multi_agent')}
            />
          )}
          {page === 'alerts' && (
            <AlertsPage
              onStartInvestigation={startInvestigation}
              onOpenInvestigation={openInvestigation}
            />
          )}
          {page === 'investigation' && (
            <InvestigationPage
              investigationId={activeInvestigationId}
              onApprovalSubmitted={refreshShellStatus}
            />
          )}
          {page === 'approvals' && (
            <ApprovalsPage
              onOpenInvestigation={openInvestigation}
              onChanged={refreshShellStatus}
            />
          )}
          {page === 'history' && <HistoryPage onOpenInvestigation={openInvestigation} />}
          {page === 'evaluation' && <EvaluationPage onOpenInvestigation={openInvestigation} />}
          {page === 'settings' && <SettingsPage onConfigUpdated={refreshShellStatus} />}
        </div>
      </main>
    </div>
  )
}
