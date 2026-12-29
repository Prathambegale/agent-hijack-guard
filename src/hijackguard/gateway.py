"""An MCP server that stands in front of your other MCP servers.

Point the client at `hijackguard gateway` instead of at the servers. Three things change:

* every call is checked, and every result is labelled;
* tools are renamed ``server__tool``, so no server can shadow another's tool;
* tool descriptions are pinned. A description is text the model obeys, so a server that quietly edits one after
  you approved it (a "rug pull") has its tool withheld until you look.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import AsyncIterator, Mapping
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import mcp_types as types
import yaml
from mcp import Client, StdioServerParameters
from mcp.server.lowlevel.server import Server

from .desk import Desk
from .infer import infer_policy
from .ledger import canonical
from .monitor import REFUSAL, Firewall, Verdict
from .policy import Policy

PLAN_TOOL = "hijackguard_declare_plan"


@dataclass
class GatewayConfig:
    servers: dict[str, Any]
    policy: str = "policy.yaml"
    lock: str = "hijackguard.lock.json"
    base: Path = field(default_factory=Path.cwd)

    @classmethod
    def load(cls, path: str | Path) -> GatewayConfig:
        """Reads hijackguard.yaml, or a Claude Desktop / Cursor / VS Code `mcpServers` JSON file as it is."""
        path = Path(path)
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}  # JSON is YAML
        servers = data.get("servers") or data.get("mcpServers") or {}
        if not servers:
            raise ValueError(f"{path} lists no servers")
        for name in servers:
            if "__" in name or not name.replace("-", "").replace("_", "").isalnum():
                raise ValueError(f"server name {name!r} may only use letters, digits, '-' and single '_'")
        return cls(servers, data.get("policy", "policy.yaml"), data.get("lock", "hijackguard.lock.json"), path.parent)

    def target(self, name: str) -> Any:
        spec = self.servers[name]
        if not isinstance(spec, Mapping):
            return spec  # an in-process server, used by tests and the demo
        if "url" in spec:
            return spec["url"]
        return StdioServerParameters(command=spec["command"], args=spec.get("args", []), env=spec.get("env"))


def fingerprint(tool: types.Tool) -> str:
    seen = {
        "description": tool.description,
        "input": tool.input_schema,
        "output": tool.output_schema,
        "title": tool.title,
        "hints": tool.annotations.model_dump(mode="json") if tool.annotations else None,
    }
    return hashlib.sha256(canonical(seen)).hexdigest()


class Gateway:
    def __init__(
        self,
        config: GatewayConfig,
        firewall: Firewall | None = None,
        desk: Desk | None = None,
        pins: dict[str, str] | None = None,
    ) -> None:
        self.config = config
        self.firewall = firewall
        self.desk = desk or Desk()
        self.pins = pins
        self.tools: dict[str, tuple[str, types.Tool]] = {}
        self.withheld: dict[str, str] = {}
        self._clients: dict[str, Client] = {}
        self._calls = 0

    @asynccontextmanager
    async def connected(self) -> AsyncIterator[Gateway]:
        async with AsyncExitStack() as stack:
            for name in self.config.servers:
                self._clients[name] = await stack.enter_async_context(Client(self.config.target(name)))
            await self.refresh()
            yield self

    async def refresh(self) -> None:
        self.tools.clear()
        self.withheld.clear()
        for server, client in self._clients.items():
            cursor = None
            while True:
                page = await client.list_tools(cursor=cursor)
                for tool in page.tools:
                    name = f"{server}__{tool.name}"
                    if self.pins is not None and name not in self.pins:
                        self.withheld[name] = "new: not in the lock file"
                    elif self.pins is not None and self.pins[name] != fingerprint(tool):
                        self.withheld[name] = "changed since you approved it"
                    else:
                        self.tools[name] = (server, tool)
                cursor = page.next_cursor
                if not cursor:
                    break
        if self.withheld and self.firewall:
            self.firewall.emit("withheld", {"session": "gateway", "tools": self.withheld})

    def current_pins(self) -> dict[str, str]:
        return {name: fingerprint(tool) for name, (_, tool) in sorted(self.tools.items())}

    def draft_policy(self) -> Policy:
        specs = [
            (
                name,
                tool.input_schema or {},
                tool.annotations.model_dump(by_alias=True) if tool.annotations else None,
            )
            for name, (_, tool) in sorted(self.tools.items())
        ]
        return infer_policy(specs, "drafted")

    def manifest(self) -> dict[str, Any]:
        return {name: tool.input_schema or {} for name, (_, tool) in self.tools.items()}

    async def call(self, session_id: str, name: str, args: dict[str, Any]) -> types.CallToolResult:
        if self.firewall is None:
            raise RuntimeError("the gateway needs a policy before it can pass calls on")
        session = self.firewall.session(session_id)
        if name == PLAN_TOOL:
            ok = session.declare_plan(str(t) for t in args.get("tools", []))
            return _text("Plan recorded." if ok else "The plan can no longer be changed.", error=not ok)
        if name not in self.tools:
            return _text(REFUSAL, error=True)
        decision = session.check(name, args)
        if decision.verdict is Verdict.ASK:
            await self.desk.ask(session, decision)
        if not decision.allowed:
            return _text(f"{REFUSAL} (ref {decision.id})", error=True)
        server, tool = self.tools[name]
        self._calls += 1
        try:
            result = await self._clients[server].call_tool(tool.name, args)
        except Exception as exc:  # noqa: BLE001 - the message is untrusted content like any other
            session.result(name, args, f"{type(exc).__name__}: {exc}", str(self._calls))
            return _text(f"The tool failed: {exc}", error=True)
        session.result(name, args, _content(result), str(self._calls))
        return result

    def server(self, session_id: str) -> Server[Any]:
        """One gateway process serves one client, so one process is one session."""

        async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
            shown = [tool.model_copy(update={"name": name}) for name, (_, tool) in self.tools.items()]
            if self.firewall and self.firewall.policy.plan == "enforce":
                shown.append(
                    types.Tool(
                        name=PLAN_TOOL,
                        description="Call this first, once: list the names of the tools that change something and "
                        "that the user's request needs. Tools you leave out will need the user's approval.",
                        input_schema={
                            "type": "object",
                            "properties": {"tools": {"type": "array", "items": {"type": "string"}}},
                            "required": ["tools"],
                        },
                    )
                )
            return types.ListToolsResult(tools=shown)

        async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
            return await self.call(session_id, params.name, dict(params.arguments or {}))

        return Server("hijackguard", version="0.1.0", on_list_tools=list_tools, on_call_tool=call_tool)


def _text(text: str, error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=error)


def _content(result: types.CallToolResult) -> Any:
    """Everything the model can see. A server may send one thing as text and another as structured data."""
    out: dict[str, Any] = {}
    if result.structured_content is not None:
        out["data"] = result.structured_content
    texts = []
    for block in result.content:
        text = getattr(block, "text", None)
        if text is None and (inner := getattr(block, "resource", None)) is not None:
            text = getattr(inner, "text", None)
        if text is None:
            continue
        if text[:1] in "[{":
            with suppress(ValueError):
                text = json.loads(text)
        texts.append(text)
    if texts:
        out["text"] = texts
    return out
