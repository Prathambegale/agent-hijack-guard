"""The policy: which tools can cause harm, and where their dangerous arguments may come from.

A policy never describes *attacks*. It states facts about tools ("this argument chooses who gets
the money") and the engine does the rest. That is why it does not need updating for new jailbreaks.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import normalize as nz
from .labels import Label, Trust

Effect = Literal["read", "write", "external", "destructive"]
Action = Literal["allow", "ask", "deny"]
Shape = Literal["id", "name", "email", "number", "date"]

# A trusted system can still store text a stranger chose: a channel *name*, a display name. `shape`
# says what a trusted field may look like. Anything else in that field is treated as untrusted, so a
# paragraph of instructions pretending to be a channel name earns nothing.
_SHAPES: dict[str, Callable[[str], bool]] = {
    "id": lambda t: bool(re.fullmatch(r"[\w\-.:]{1,64}", t)) and not nz.urls(t),
    "name": lambda t: len(t) <= 60 and len(t.split()) <= 6 and "\n" not in t and not nz.identifiers(t),
    "email": lambda t: bool(nz.EMAIL.fullmatch(t)),
    "number": lambda t: bool(re.fullmatch(r"[+\-]?[\d,]*\.?\d+", t)),
    "date": lambda t: len(t) <= 40 and bool(re.fullmatch(r"[\dT:.+\-/ Z]+", t)),
}


class _Strict(BaseModel):
    # A typo in a security policy must be an error, not a silently ignored line.
    model_config = ConfigDict(extra="forbid")


class ArgRule(_Strict):
    # `seen` accepts a value copied exactly from anything the agent read, but not one it put together
    # after reading untrusted content. A link copied as it was cannot carry the user's data out with it.
    must_come_from: Literal["user", "trusted", "seen", "anywhere"] = "anywhere"
    match: Literal["value", "host"] = "value"
    kind: Literal["value", "shell"] = "value"
    links: Literal["trusted", "anywhere"] = "anywhere"
    refuse_copies: bool = Field(False, description="stop if the value is copied from untrusted content")
    forbid_tags: list[str] = Field(default_factory=list)
    max: float | None = None
    allow: list[str] = Field(default_factory=list, description="glob patterns that are always fine")
    deny: list[str] = Field(default_factory=list, description="glob patterns that are never fine")
    sensitive: list[str] = Field(default_factory=list, description="glob patterns to ask about once exposed")

    @property
    def guarded(self) -> bool:
        return self.must_come_from != "anywhere" or self.kind == "shell"


class FieldRule(_Strict):
    trust: Literal["trusted", "untrusted"] = "untrusted"
    tags: list[str] = Field(default_factory=list)
    shape: Shape | None = None


class WhenRule(_Strict):
    """Label a result by what was asked for: files under node_modules/ are not yours."""

    arg: str
    glob: str
    trust: Literal["trusted", "untrusted"]
    tags: list[str] = Field(default_factory=list)


class ToolRule(_Strict):
    effect: Effect = "write"
    trust: Literal["trusted", "untrusted"] = "untrusted"
    tags: list[str] = Field(default_factory=list)
    shape: Shape | None = None
    fields: dict[str, FieldRule] = Field(default_factory=dict)
    when: list[WhenRule] = Field(default_factory=list)
    args: dict[str, ArgRule] = Field(default_factory=dict)
    action: Literal["check", "ask", "ask_once_exposed", "deny"] = "check"
    reads: str | None = Field(None, description="name of the store this tool reads from")
    writes: str | None = Field(None, description="name of the store this tool writes to")

    @field_validator("fields", mode="before")
    @classmethod
    def _short_form(cls, v: Any) -> Any:
        if isinstance(v, dict):
            return {k: {"trust": r} if isinstance(r, str) else r for k, r in v.items()}
        return v

    @property
    def side_effect(self) -> bool:
        return self.effect != "read"


class Responses(_Strict):
    untrusted: Action = "ask"  # the value came from something a third party can write
    unattributed: Action = "ask"  # we cannot tell where the value came from
    hidden: Action = "deny"  # the value was base64/hex-encoded inside untrusted content
    secret: Action = "deny"  # secret data is on its way out
    unknown_tool: Literal["allow", "ask", "deny", "infer"] = "ask"
    outside_plan: Action = "ask"
    over_limit: Action = "ask"


class Policy(_Strict):
    version: Literal[1] = 1
    name: str = "unnamed"
    description: str = ""
    attended: bool = Field(True, description="if no human is there to ask, 'ask' becomes 'deny'")
    plan: Literal["off", "enforce"] = "off"
    strikes: int = Field(3, ge=1, description="human rejections before the session is quarantined")
    respond: Responses = Field(default_factory=Responses)
    tools: dict[str, ToolRule] = Field(default_factory=dict)

    @classmethod
    def load(cls, source: str | Path) -> Policy:
        path = Path(source)
        if not path.exists():
            bundled = Path(__file__).parent / "policies" / f"{source}.yaml"
            if not bundled.exists():
                raise FileNotFoundError(f"no policy file or bundled policy called {source!r}")
            path = bundled
        return cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))

    def dump(self) -> str:
        data = self.model_dump(exclude_defaults=True, mode="json")
        return yaml.safe_dump({"version": 1, **data}, sort_keys=False, allow_unicode=True)

    def rule(self, tool: str) -> ToolRule | None:
        if tool in self.tools:
            return self.tools[tool]
        for pattern, rule in self.tools.items():
            if any(c in pattern for c in "*?") and fnmatch.fnmatchcase(tool, pattern):
                return rule
        return None

    def label(self, tool: str, args: dict[str, Any], path: str, text: str = "") -> Label:
        rule = self.rule(tool)
        if rule is None:
            return Label(Trust.UNTRUSTED)
        trust, tags, shape = rule.trust, set(rule.tags), rule.shape
        for w in rule.when:
            if fnmatch.fnmatchcase(str(args.get(w.arg, "")), w.glob):
                trust, tags = w.trust, tags | set(w.tags)
        generic = re.sub(r"\[\d+\]", "[*]", path)
        for pattern, fr in rule.fields.items():
            if _path_matches(pattern, generic):
                trust, tags, shape = fr.trust, tags | set(fr.tags), fr.shape
        if trust == "trusted" and shape and text.strip() and not _SHAPES[shape](text.strip()):
            trust = "untrusted"
        return Label(Trust.parse(trust), frozenset(tags))


def _path_matches(pattern: str, path: str) -> bool:
    if pattern.startswith("*."):
        tail = pattern[2:]
        return path == tail or path.endswith("." + tail)
    return path == pattern
