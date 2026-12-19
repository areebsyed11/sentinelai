import '@fontsource/ibm-plex-sans/400.css'
import '@fontsource/ibm-plex-sans/500.css'
import '@fontsource/ibm-plex-sans/600.css'
import '@fontsource/ibm-plex-sans/400-italic.css'
import '@fontsource/ibm-plex-mono/400.css'
import '@fontsource/ibm-plex-mono/500.css'
import './styles.css'

import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { createBrowserRouter, RouterProvider } from 'react-router-dom'
import { QueryClient, QueryClientProvider, keepPreviousData } from '@tanstack/react-query'
import { EvidenceProvider } from './components/Evidence'
import { Shell } from './components/Shell'
import { AgentsPage } from './pages/Agents'
import { AlertDetailPage } from './pages/AlertDetail'
import { AlertsPage } from './pages/Alerts'
import { ApprovalsPage } from './pages/Approvals'
import { EvaluationPage } from './pages/Evaluation'
import { ExperimentPage } from './pages/Experiment'
import { HuntPage } from './pages/Hunt'
import { InvestigationPage } from './pages/Investigation'
import { InvestigationsPage } from './pages/Investigations'
import { OverviewPage } from './pages/Overview'
import { RulesPage } from './pages/Rules'
import { SettingsPage } from './pages/Settings'
import { StudyPage } from './pages/Study'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { staleTime: 5000, refetchOnWindowFocus: false, retry: 1, placeholderData: keepPreviousData },
  },
})

const router = createBrowserRouter([
  {
    path: '/',
    element: <Shell />,
    children: [
      { index: true, element: <OverviewPage /> },
      { path: 'alerts', element: <AlertsPage /> },
      { path: 'alerts/:id', element: <AlertDetailPage /> },
      { path: 'approvals', element: <ApprovalsPage /> },
      { path: 'investigations', element: <InvestigationsPage /> },
      { path: 'investigations/:id', element: <InvestigationPage /> },
      { path: 'hunt', element: <HuntPage /> },
      { path: 'rules', element: <RulesPage /> },
      { path: 'agents', element: <AgentsPage /> },
      { path: 'evaluation', element: <EvaluationPage /> },
      { path: 'evaluation/:id', element: <ExperimentPage /> },
      { path: 'study', element: <StudyPage /> },
      { path: 'settings', element: <SettingsPage /> },
    ],
  },
])

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <EvidenceProvider>
        <RouterProvider router={router} />
      </EvidenceProvider>
    </QueryClientProvider>
  </StrictMode>,
)
