import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { AgentGraph } from '../components/AgentGraph'
import { AgentKey, ModelTag } from '../components/badges'
import { Loading, PageHeader, Panel, Segmented } from '../components/ui'
import { api } from '../lib/api'
import { PIPELINE_LABEL } from '../lib/format'

const CONCEPTS = [
  { k: 'Planning', v: 'The Orchestrator states competing malicious and benign hypotheses, then a task list for the specialists, before any tool runs.' },
  { k: 'Tool use (ReAct)', v: 'Specialists reason and act in a loop with 15 read-only tools, finishing through a typed submit tool. Several independent calls can run in one turn.' },
  { k: 'Specialisation', v: 'Log Analyst, Context and Threat Intel each get only the tools and instructions for their domain; the supervisor knows what each can and cannot answer.' },
  { k: 'Supervisor routing', v: 'Planned tasks run in order; when the plan is exhausted the supervisor decides, using the LLM, whether more work could change the verdict or whether to stop.' },
  { k: 'Reflection', v: 'An independent Critic audits the findings, tests the strongest benign explanation and can send targeted follow-up tasks back to a specialist.' },
  { k: 'Memory', v: 'Short-term: a shared evidence ledger (blackboard) of every record retrieved. Long-term: analyst-reviewed cases embedded in a vector store and recalled for similar alerts. Durable: SQLite checkpoints of graph state.' },
  { k: 'Grounding (RAG)', v: 'ATT&CK techniques and CVEs come from a ChromaDB knowledge base; techniques the model names but the KB does not contain are dropped.' },
  { k: 'Verification', v: 'Every cited ID is checked deterministically against the ledger; confidence blends the model, citation precision, evidence coverage and the critic.' },
  { k: 'Guardrails', v: 'Attacker-controlled fields are screened by heuristics and Llama Prompt Guard 2, then wrapped as untrusted data rather than deleted.' },
  { k: 'Human in the loop', v: 'A policy decides when a person must approve; the graph pauses with interrupt() and resumes from its checkpoint with the decision. Actions are always simulated.' },
  { k: 'Observability', v: 'Every plan, route, thought, tool call, review and token is streamed to the UI and stored, so any run can be replayed and audited.' },
  { k: 'Evaluation', v: 'Labelled scenarios, ablations across architectures and models, paired statistical tests, an LLM judge from a different model family and a human study.' },
]

export function AgentsPage() {
  const [pipeline, setPipeline] = useState('multi_agent')
  const agents = useQuery({ queryKey: ['agents'], queryFn: () => api.get('/api/system/agents') })
  return (
    <div>
      <PageHeader
        eyebrow="Research"
        title="Agent architecture"
        description="A LangGraph state machine: planner, supervisor, three ReAct specialists, a critic and a verification/approval tail. The same graph is compiled in four variants so each design choice can be measured."
      />
      <Panel
        className="mb-4"
        title={PIPELINE_LABEL[pipeline]}
        eyebrow="Compiled graph"
        actions={<Segmented size="sm" value={pipeline} onChange={setPipeline} items={Object.entries(PIPELINE_LABEL).map(([id, label]) => ({ id, label }))} />}
      >
        <AgentGraph pipeline={pipeline} events={[]} />
      </Panel>

      <div className="mb-4 grid gap-px overflow-hidden rounded-lg border border-line bg-line md:grid-cols-2 xl:grid-cols-3">
        {CONCEPTS.map((c) => (
          <div key={c.k} className="bg-surface px-4 py-3.5">
            <div className="text-sm font-semibold text-ink">{c.k}</div>
            <p className="mt-1 text-xs leading-5 text-ink-2">{c.v}</p>
          </div>
        ))}
      </div>

      {!agents.data ? (
        <Loading />
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {agents.data.agents.map((a: any) => (
            <Panel key={a.id} title={<AgentKey agent={a.id} className="!text-sm font-semibold" />} eyebrow={a.pattern} actions={<ModelTag spec={a.model} />}>
              {a.tools.length > 0 ? (
                <ul className="mb-3 divide-y divide-line">
                  {a.tools.map((t: any) => (
                    <li key={t.name} className="py-2 first:pt-0">
                      <div className="break-words font-mono text-xs text-ink">
                        {t.name}
                        <span className="text-ink-3">({t.args.join(', ')})</span>
                      </div>
                      <p className="mt-0.5 text-xs leading-relaxed text-ink-2">{t.description}</p>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mb-3 text-xs text-ink-3">No tools: works on the findings, the evidence ledger and the automated citation audit.</p>
              )}
              {Object.entries(a.prompts).map(([name, text]) => (
                <details key={name} className="group border-t border-line pt-2">
                  <summary className="flex cursor-pointer list-none items-center gap-1 text-xs text-ink-3 hover:text-ink-2">
                    <ChevronRight size={12} className="transition-transform group-open:rotate-90" /> System prompt · {name}
                  </summary>
                  <pre className="code mt-2 max-h-80 overflow-auto">{String(text)}</pre>
                </details>
              ))}
            </Panel>
          ))}
          <Panel title="Budgets" eyebrow="Bounded autonomy">
            <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm">
              {Object.entries(agents.data.limits).map(([k, v]) => (
                <div key={k} className="flex justify-between gap-3 border-b border-line py-1">
                  <dt className="font-mono text-xs text-ink-3">{k}</dt>
                  <dd className="font-mono text-xs text-ink">{String(v)}</dd>
                </div>
              ))}
            </dl>
            <p className="mt-3 text-xs text-ink-3">Change these on the Models & settings page. Budgets keep every run inside provider rate limits and make cost predictable.</p>
          </Panel>
        </div>
      )}
    </div>
  )
}
