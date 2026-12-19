"""System status, model/provider configuration, agent graph, tools, prompts and detection rules."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, HTTPException
from fastapi.concurrency import run_in_threadpool
from langchain_core.messages import HumanMessage
from pydantic import BaseModel

from app.agents import prompts
from app.agents.graph import PIPELINE_LABELS, PIPELINES, SPECIALISTS, build_graph, graph_mermaid
from app.config import AGENT_ROLES, EDITABLE, settings, update_settings
from app.data.store import get_store, load_ground_truth
from app.detection.sigma import get_engine
from app.llm.catalog import MODELS, PROVIDERS, short_name
from app.llm.runtime import LLMConfigurationError, clear_model_cache, get_chat_model, invoke, parse_spec, provider_ready
from app.tools.registry import CONTEXT_TOOLS, HQL_HELP, INTEL_TOOLS, LOG_TOOLS

router = APIRouter(prefix="/api/system", tags=["system"])
VERSION = "2.0.0"
SECRET_KEYS = {k for k in EDITABLE if k.endswith("_api_key")}


_OLLAMA_CACHE: Dict[str, Any] = {"url": None, "at": 0.0, "models": None}
_OLLAMA_TTL = 20.0


def _ollama_models(fresh: bool = False) -> Optional[List[str]]:
    """Installed Ollama models, or None when the server is not reachable.

    Cached for a few seconds: the UI polls system status, and a refused connection
    to localhost can take seconds on Windows.
    """
    url = settings.ollama_base_url.rstrip("/")
    cache = _OLLAMA_CACHE
    if not fresh and cache["url"] == url and time.monotonic() - cache["at"] < _OLLAMA_TTL:
        return cache["models"]
    try:
        r = httpx.get(url + "/api/tags", timeout=httpx.Timeout(2.0, connect=0.6))
        r.raise_for_status()
        models: Optional[List[str]] = [m["name"] for m in r.json().get("models", [])]
    except Exception:  # noqa: BLE001 - Ollama not running
        models = None
    cache.update(url=url, at=time.monotonic(), models=models)
    return models


def _public_settings() -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k in sorted(EDITABLE):
        v = getattr(settings, k)
        out[k] = bool(str(v).strip()) if k in SECRET_KEYS else v
    out["default_model"] = settings.resolved_default_model
    return out


@router.get("/status")
def status() -> Dict[str, Any]:
    from app.rag.knowledge_base import get_case_memory, get_kb, kb_ready

    store = get_store()
    gt = load_ground_truth()
    local = _ollama_models()
    providers = []
    for pid, p in PROVIDERS.items():
        ready = provider_ready(pid) if pid != "ollama" else local is not None
        providers.append({"id": pid, "label": p["label"], "ready": ready, "needs_key": p["key"] is not None,
                          "env_var": p["key"].upper() if p["key"] else "OLLAMA_BASE_URL", "signup": p["signup"],
                          "notes": p["notes"], "rpm": getattr(settings, f"rpm_{pid}", 0)})
    ready_ids = {p["id"] for p in providers if p["ready"]}
    models = []
    for m in MODELS:
        pid = parse_spec(m["spec"])[0]
        installed = None if pid != "ollama" else (local is not None and m["spec"].split(":", 1)[1] in local)
        models.append({**m, "provider": pid, "short": short_name(m["spec"]),
                       "ready": pid in ready_ids and (installed is not False)})
    for name in local or []:
        spec = f"ollama:{name}"
        if not any(x["spec"] == spec for x in models):
            models.append({"spec": spec, "provider": "ollama", "short": name, "family": name.split(":")[0],
                           "vendor": "local", "params_b": None, "active_b": None, "open_weights": True,
                           "tool_calling": True, "ready": True})
    kb: Dict[str, Any] = {"loading": True}
    memory: Optional[int] = None
    if kb_ready():  # never block the dashboard on the embedding model loading
        try:
            kb = get_kb().stats()
            memory = get_case_memory().count()
        except Exception as exc:  # noqa: BLE001
            kb, memory = {"error": str(exc)[:200]}, 0
    return {
        "version": VERSION,
        "read_only": True,
        "dataset": {"events": len(store.events), "users": len(store.users), "assets": len(store.assets),
                    "tickets": len(store.tickets), "iocs": len(store.iocs), "scenarios": len(gt["scenarios"]),
                    "start": store.events[0]["timestamp"] if store.events else None,
                    "end": store.events[-1]["timestamp"] if store.events else None},
        "detection": {"rules": len(get_engine().rules)},
        "knowledge_base": kb,
        "case_memory": memory,
        "providers": providers,
        "models": models,
        "ollama_models": local,
        "agent_models": settings.agent_models(),
        "pipelines": [{"id": p, "label": PIPELINE_LABELS[p]} for p in PIPELINES],
        "settings": _public_settings(),
    }


class SettingsUpdate(BaseModel):
    values: Dict[str, Any]


@router.put("/settings")
def put_settings(body: SettingsUpdate) -> Dict[str, Any]:
    unknown = [k for k in body.values if k not in EDITABLE]
    if unknown:
        raise HTTPException(400, f"Not editable: {', '.join(unknown)}")
    for k, v in body.values.items():
        if k.startswith("model_") or k in ("default_model", "judge_model"):
            if v:
                try:
                    parse_spec(str(v))
                except LLMConfigurationError as exc:
                    raise HTTPException(400, str(exc)) from exc
    update_settings(body.values)
    clear_model_cache()
    _OLLAMA_CACHE["at"] = 0.0
    return {"settings": _public_settings(), "agent_models": settings.agent_models()}


class ModelTest(BaseModel):
    spec: str
    tools: bool = False


@router.post("/test-model")
async def test_model(body: ModelTest) -> Dict[str, Any]:
    def run() -> Dict[str, Any]:
        t0 = time.perf_counter()
        if body.spec.startswith("ollama:"):
            _OLLAMA_CACHE["at"] = 0.0
        try:
            llm = get_chat_model(body.spec, temperature=0.0, max_tokens=200)
            msg = invoke(llm, [HumanMessage(content="Reply with exactly: SentinelAI ready")], body.spec, kind="test",
                         max_attempts=2)
            text = msg.content if isinstance(msg.content, str) else str(msg.content)
            um = getattr(msg, "usage_metadata", None) or {}
            return {"ok": True, "spec": body.spec, "latency_ms": int((time.perf_counter() - t0) * 1000),
                    "reply": text.strip()[:200], "input_tokens": um.get("input_tokens"),
                    "output_tokens": um.get("output_tokens")}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "spec": body.spec, "latency_ms": int((time.perf_counter() - t0) * 1000),
                    "error": f"{type(exc).__name__}: {str(exc)[:400]}"}

    return await run_in_threadpool(run)


@router.get("/graph")
def graph(pipeline: str = "multi_agent") -> Dict[str, Any]:
    if pipeline not in PIPELINES:
        raise HTTPException(404, "Unknown pipeline")
    g = build_graph(pipeline).get_graph()
    nodes = [{"id": n} for n in g.nodes]
    edges = [{"source": e.source, "target": e.target, "conditional": bool(e.conditional)} for e in g.edges]
    return {"pipeline": pipeline, "label": PIPELINE_LABELS[pipeline], "nodes": nodes, "edges": edges,
            "mermaid": graph_mermaid(pipeline)}


def _summary(text: str, limit: int = 260) -> str:
    """First paragraph of a tool docstring, shortened at a sentence boundary."""
    first = " ".join(text.strip().split("\n\n")[0].split())
    if len(first) <= limit:
        return first
    cut = first.rfind(". ", 0, limit)
    return first[: cut + 1] if cut > 40 else first[:limit].rsplit(" ", 1)[0] + " …"


def _tool_info(t: Any) -> Dict[str, Any]:
    schema = t.args_schema.model_json_schema() if getattr(t, "args_schema", None) else {}
    return {"name": t.name, "description": _summary(t.description),
            "args": list((schema.get("properties") or {}).keys())}


@router.get("/agents")
def agents() -> Dict[str, Any]:
    tools = {"log_analyst": LOG_TOOLS, "context": CONTEXT_TOOLS, "threat_intel": INTEL_TOOLS}
    roles = {
        "orchestrator": {"title": "Orchestrator", "pattern": "Planner + supervisor + synthesiser",
                         "prompts": {"plan": prompts.PLANNER, "route": prompts.ROUTER, "synthesis": prompts.SYNTHESIS}},
        "log_analyst": {"title": "Log Analyst", "pattern": "ReAct tool agent", "prompts": {"system": prompts.LOG_ANALYST}},
        "context": {"title": "Context", "pattern": "ReAct tool agent", "prompts": {"system": prompts.CONTEXT}},
        "threat_intel": {"title": "Threat Intel", "pattern": "ReAct tool agent (RAG)",
                         "prompts": {"system": prompts.THREAT_INTEL}},
        "critic": {"title": "Critic", "pattern": "Reflection / verifier", "prompts": {"system": prompts.CRITIC}},
    }
    out = []
    for role in AGENT_ROLES:
        out.append({"id": role, **roles[role], "model": settings.model_for(role),
                    "tools": [_tool_info(t) for t in tools.get(role, [])]})
    return {"agents": out, "hql_help": HQL_HELP, "specialists": list(SPECIALISTS),
            "limits": {k: getattr(settings, k) for k in ("max_specialist_steps", "max_supervisor_dispatches",
                                                       "max_critic_loops", "max_critic_followups", "critic_rereview",
                                                       "hitl_confidence_threshold")}}


@router.get("/rules")
def rules() -> List[Dict[str, Any]]:
    from sqlalchemy import select

    from app.db import SessionLocal
    from app.models import Alert

    hits: Dict[str, int] = {}
    db = SessionLocal()
    try:
        for a in db.scalars(select(Alert)).all():
            for d in a.detections:
                hits[d["rule_id"]] = hits.get(d["rule_id"], 0) + 1
    finally:
        db.close()
    out = []
    for r in get_engine().rules:
        meta = r.meta
        out.append({"id": r.rule_id, "name": r.name, "title": r.title, "level": r.level, "attack_ids": r.attack_ids,
                    "description": r.raw.get("description", ""), "logsource": r.raw.get("logsource", {}),
                    "category": meta.get("category"), "correlation": "correlation" in r.raw,
                    "alerts": hits.get(r.rule_id, 0)})
    return sorted(out, key=lambda x: (-["informational", "low", "medium", "high", "critical"].index(x["level"]), x["title"]))


@router.get("/rules/{rule_id}")
def rule_source(rule_id: str) -> Dict[str, Any]:
    for r in get_engine().rules:
        if r.rule_id == rule_id or r.name == rule_id:
            return {"id": r.rule_id, "title": r.title, "yaml": r.path.read_text(encoding="utf-8") if r.path else ""}
    raise HTTPException(404, "Rule not found")
