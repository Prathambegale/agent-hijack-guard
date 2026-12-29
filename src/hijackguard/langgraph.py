"""LangChain / LangGraph integration.

    agent = create_agent(model, tools, middleware=[HijackGuardMiddleware(Policy.load("workspace"))], checkpointer=...)

The session is derived from the message history in the graph's own state, so it survives a restart or a
move to another worker. A call that needs a human pauses the graph with LangGraph's `interrupt`.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langgraph.config import get_config
from langgraph.types import interrupt

from .labels import Label, Trust
from .ledger import Ledger
from .monitor import REFUSAL, Decision, Firewall, Session, Verdict
from .policy import Policy

Approver = Callable[[Decision], bool]


def ask_with_interrupt(decision: Decision) -> bool:
    """Pause the graph. Resume it with ``Command(resume=True)`` to approve."""
    answer = interrupt({"hijackguard": decision.as_dict(), "question": decision.reason})
    return answer is True or (isinstance(answer, dict) and answer.get("approve") is True)


class HijackGuardMiddleware(AgentMiddleware):
    def __init__(
        self,
        policy: Policy | Firewall,
        *,
        ledger: Ledger | None = None,
        approver: Approver = ask_with_interrupt,
    ) -> None:
        super().__init__()
        self.firewall = policy if isinstance(policy, Firewall) else Firewall(policy, ledger)
        self.approver = approver
        self._seen: dict[str, set[str]] = {}

    def _session(self, messages: list[Any]) -> Session:
        """Bring the session up to date with every message in the graph's state."""
        try:
            thread = str(get_config().get("configurable", {}).get("thread_id", "default"))
        except RuntimeError:
            thread = "default"
        session = self.firewall.session(thread)
        seen = self._seen.setdefault(thread, set())
        calls: dict[str, dict[str, Any]] = {}
        for i, m in enumerate(messages):
            if isinstance(m, AIMessage):
                calls.update({str(c["id"]): dict(c) for c in m.tool_calls if c.get("id")})
            key = m.id or f"{type(m).__name__}-{i}"
            if key in seen:
                continue
            seen.add(key)
            if isinstance(m, HumanMessage):
                session.user(m.text if isinstance(m.text, str) else str(m.content))
            elif isinstance(m, ToolMessage) and not str(m.content).startswith(REFUSAL):
                call = calls.get(m.tool_call_id, {})
                session.result(
                    m.name or call.get("name", "unknown"),
                    call.get("args", {}),
                    m.content,
                    m.tool_call_id,
                    _labels_from(m.artifact),
                )
        return session

    def _decide(self, request: Any) -> ToolMessage | None:
        call = request.tool_call
        session = self._session(list(request.state["messages"]))
        decision = session.check(call["name"], call["args"])
        if decision.verdict is Verdict.ASK:
            if self.approver(decision):
                session.approve(decision.id)
            else:
                session.reject(decision.id)
        if decision.allowed:
            return None
        return ToolMessage(f"{REFUSAL} (ref {decision.id})", tool_call_id=call["id"], name=call["name"], status="error")

    def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        refused = self._decide(request)
        return refused if refused is not None else handler(request)

    async def awrap_tool_call(self, request: Any, handler: Callable[[Any], Awaitable[Any]]) -> Any:
        refused = self._decide(request)
        return refused if refused is not None else await handler(request)


def _labels_from(artifact: Any) -> dict[str, Label] | None:
    """Labels attached by :class:`hijackguard.rag.LabelledIndex`. Written by our code, never by the content."""
    raw = artifact.get("hijackguard_labels") if isinstance(artifact, dict) else None
    if not raw:
        return None
    return {path: Label(Trust.parse(v["trust"]), frozenset(v.get("tags", ()))) for path, v in raw.items()}
