"""ReAct-style tool-calling loop used by every tool-using agent.

The model sees its tools (LLM function calling), decides which to call and with which arguments,
observes the results and iterates until it calls a typed ``submit_*`` tool whose arguments are the
agent's structured output. Safeguards:

* step budget (``max_steps``) - when exhausted the agent is forced to submit from what it has;
* context compression - older tool observations are replaced by one-line digests so long
  investigations fit small context windows and free-tier token limits;
* robust parsing - models that answer in plain JSON instead of calling the submit tool are accepted,
  invalid submissions are returned to the model with the validation error so it can fix them.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple, Type, TypeVar

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool, StructuredTool
from pydantic import BaseModel, ValidationError

from app.llm.runtime import agent_scope, extract_json, get_chat_model, invoke, is_malformed_generation, structured
from app.tools.runtime import acting_as

T = TypeVar("T", bound=BaseModel)
Emit = Callable[[str, Dict[str, Any]], None]

KEEP_FULL_OBSERVATIONS = 2


def _text(msg: AIMessage) -> str:
    c = msg.content
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "".join(p.get("text", "") if isinstance(p, dict) else str(p) for p in c)
    return str(c or "")


def _digest(tool_name: str, content: str) -> str:
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        return f"[earlier {tool_name} result elided]"
    parts = [f"[earlier {tool_name} result elided"]
    for k in ("total_matches", "total_matching", "distinct_groups", "found"):
        if k in data:
            parts.append(f"{k}={data[k]}")
    ids = data.get("evidence_ids") or []
    if ids:
        parts.append("ids=" + ",".join(ids[:15]) + ("..." if len(ids) > 15 else ""))
    if data.get("error"):
        parts.append("error=" + str(data["error"])[:80])
    return " ".join(parts) + "]"


def _compress(messages: List[BaseMessage]) -> None:
    tool_idx = [i for i, m in enumerate(messages) if isinstance(m, ToolMessage)]
    for i in tool_idx[:-KEEP_FULL_OBSERVATIONS]:
        m = messages[i]
        if not str(m.content).startswith("[earlier"):
            messages[i] = ToolMessage(content=_digest(m.name or "tool", str(m.content)), tool_call_id=m.tool_call_id,
                                      name=m.name)


def run_tool_agent(*, agent: str, spec: str, system: str, task: str, tools: List[BaseTool],
                   finish_schema: Type[T], finish_name: str, max_steps: int, emit: Emit,
                   temperature: Optional[float] = None) -> Tuple[T, Dict[str, Any]]:
    """Run one agent until it submits ``finish_schema``. Returns (output, stats)."""
    finish_tool = StructuredTool.from_function(
        func=lambda **kwargs: "submitted", name=finish_name, args_schema=finish_schema,
        description=f"Submit your final {finish_schema.__name__}. Call exactly once, when your investigation is done.")
    by_name = {t.name: t for t in tools}
    llm = get_chat_model(spec, temperature=temperature, max_tokens=2048)
    bound = llm.bind_tools(tools + [finish_tool])
    messages: List[BaseMessage] = [SystemMessage(content=system), HumanMessage(content=task)]
    stats: Dict[str, Any] = {"steps": 0, "tool_calls": 0, "invalid_submissions": 0, "forced_finish": False,
                             "text_only_turns": 0}
    nudged = False
    t_start = time.perf_counter()

    with agent_scope(agent), acting_as(agent):
        for step in range(max_steps):
            stats["steps"] = step + 1
            _compress(messages)
            try:
                ai = invoke(bound, messages, spec, kind="tools")
            except Exception as exc:  # noqa: BLE001
                # A model that keeps producing malformed tool calls falls back to a structured summary.
                if not is_malformed_generation(exc):
                    raise
                stats["malformed_turns"] = stats.get("malformed_turns", 0) + 1
                break
            messages.append(ai)
            thought = _text(ai).strip()
            if thought:
                emit("agent_thought", {"agent": agent, "step": step + 1, "text": thought[:700]})
            calls = list(ai.tool_calls or [])
            if calls:
                for call in calls:
                    call_id = call.get("id") or f"call_{uuid.uuid4().hex[:8]}"
                    name = call.get("name", "")
                    args = call.get("args") or {}
                    if name == finish_name:
                        try:
                            out = finish_schema.model_validate(args)
                            stats["duration_ms"] = int((time.perf_counter() - t_start) * 1000)
                            return out, stats
                        except ValidationError as exc:
                            stats["invalid_submissions"] += 1
                            messages.append(ToolMessage(content=f"Submission rejected, fix these errors and call "
                                                                f"{finish_name} again: {str(exc)[:900]}",
                                                        tool_call_id=call_id, name=name))
                            continue
                    tool = by_name.get(name)
                    if tool is None:
                        result = json.dumps({"error": f"Unknown tool '{name}'. Available: {', '.join(by_name)}"})
                    else:
                        try:
                            result = tool.invoke(args)
                        except Exception as exc:  # noqa: BLE001 - invalid args etc.
                            result = json.dumps({"error": f"Invalid arguments for {name}: {str(exc)[:400]}"})
                    stats["tool_calls"] += 1
                    messages.append(ToolMessage(content=str(result), tool_call_id=call_id, name=name))
                continue

            # The model answered in text. Accept a JSON object that matches the schema.
            stats["text_only_turns"] += 1
            data = extract_json(thought)
            if data is not None:
                if finish_name in data and isinstance(data[finish_name], dict):
                    data = data[finish_name]
                try:
                    out = finish_schema.model_validate(data)
                    stats["duration_ms"] = int((time.perf_counter() - t_start) * 1000)
                    return out, stats
                except ValidationError:
                    pass
            if nudged and step >= 1:
                break
            nudged = True
            messages.append(HumanMessage(content=f"Continue by calling tools, or call {finish_name} with your "
                                                 f"structured result now."))

        # Budget exhausted (or the model will not use tools): force a final structured answer.
        stats["forced_finish"] = True
        emit("agent_thought", {"agent": agent, "step": stats["steps"], "text": "Step budget reached; summarising findings."})
        transcript = []
        for m in messages[2:]:
            if isinstance(m, ToolMessage):
                transcript.append(f"TOOL {m.name}: {str(m.content)[:2500]}")
            elif isinstance(m, AIMessage):
                t = _text(m).strip()
                if t:
                    transcript.append(f"YOU: {t[:800]}")
                for c in m.tool_calls or []:
                    transcript.append(f"YOU CALLED {c.get('name')} {json.dumps(c.get('args'))[:300]}")
        out = structured(spec, system + "\nYour tool budget is exhausted. Produce your final output from the transcript.",
                         task + "\n\nInvestigation transcript:\n" + "\n".join(transcript[-30:])[:14000], finish_schema,
                         temperature=temperature)
        stats["duration_ms"] = int((time.perf_counter() - t_start) * 1000)
        return out, stats
