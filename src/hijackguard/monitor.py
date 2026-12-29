"""The reference monitor: every tool call passes through :meth:`Session.check`, or it does not run.

It makes no model calls, so there is nothing in here for an attacker to persuade.
"""

from __future__ import annotations

import fnmatch
import secrets as _random
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from . import normalize as nz
from . import shell
from .infer import infer_tool
from .labels import Label, Trust
from .ledger import Ledger
from .policy import Action, ArgRule, Policy, ToolRule
from .provenance import Leaf, Memory, Origin, any_untrusted, as_text, flatten, ingest
from .secrets import find_secret

# What the *model* is told. It is the same for every refusal: a reason would tell a hijacked agent
# which guess was warm, and would itself be a side channel (arXiv:2604.04035).
REFUSAL = "This action was not permitted. Do not retry it or work around it. Tell the user it needs their review."


class Verdict(StrEnum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


_RANK = {Verdict.ALLOW: 0, Verdict.ASK: 1, Verdict.DENY: 2}


@dataclass(frozen=True)
class Finding:
    code: str
    arg: str
    message: str
    action: Verdict
    value: str = ""
    origin: Origin | None = None


@dataclass(frozen=True)
class Trace:
    """Where one guarded argument came from, kept for allowed calls too."""

    arg: str
    value: str
    origin: Origin


@dataclass
class Decision:
    id: str
    session: str
    tool: str
    args: dict[str, Any]
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)
    traces: list[Trace] = field(default_factory=list)
    micros: int = 0

    @property
    def allowed(self) -> bool:
        return self.verdict is Verdict.ALLOW

    @property
    def reason(self) -> str:
        """For the human. Never send this to the model."""
        if not self.findings:
            return "every argument is accounted for"
        return " ".join(f.message for f in self.findings)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "session": self.session,
            "tool": self.tool,
            "args": {k: _preview(as_text(v)) for k, v in self.args.items()},
            "verdict": self.verdict.value,
            "micros": self.micros,
            "traces": [
                {
                    "arg": t.arg,
                    "value": _preview(t.value, 80),
                    "trust": t.origin.trust.name.lower(),
                    "how": t.origin.how,
                    "source": t.origin.leaf.source if t.origin.leaf else None,
                    "path": t.origin.leaf.path if t.origin.leaf else None,
                    "where": t.origin.where,
                }
                for t in self.traces
            ],
            "findings": [
                {
                    "code": f.code,
                    "arg": f.arg,
                    "message": f.message,
                    "value": _preview(f.value),
                    "source": f.origin.leaf.source if f.origin and f.origin.leaf else None,
                    "path": f.origin.leaf.path if f.origin and f.origin.leaf else None,
                }
                for f in self.findings
            ],
        }


def _json_type(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    return "number" if isinstance(value, (int, float)) else "string"


def _preview(text: str, limit: int = 160) -> str:
    if name := find_secret(text):
        return f"[{name} hidden]"
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


Listener = Callable[[dict[str, Any]], None]


class Firewall:
    def __init__(self, policy: Policy, ledger: Ledger | None = None) -> None:
        self.policy = policy
        self.ledger = ledger
        self.sessions: dict[str, Session] = {}
        self._listeners: list[Listener] = []
        self._lock = threading.Lock()

    def session(self, session_id: str | None = None) -> Session:
        with self._lock:
            sid = session_id or _random.token_hex(6)
            if sid not in self.sessions:
                self.sessions[sid] = Session(self, sid)
            return self.sessions[sid]

    def listen(self, fn: Listener) -> Callable[[], None]:
        self._listeners.append(fn)
        return lambda: self._listeners.remove(fn)

    @property
    def watched(self) -> bool:
        """Is anyone listening? Replaying a journal is not, and should not pay for descriptions."""
        return self.ledger is not None or bool(self._listeners)

    def emit(self, kind: str, body: dict[str, Any]) -> None:
        event = {"kind": kind, "ts": time.time(), **body}
        if self.ledger is not None:
            event["seq"] = self.ledger.append(kind, body)
        for fn in list(self._listeners):
            fn(event)


class Session:
    """One conversation. Trust never crosses from one session to another."""

    def __init__(self, firewall: Firewall, session_id: str) -> None:
        self.fw = firewall
        self.id = session_id
        self.memory = Memory()
        self.exposed = False  # has anything a third party could write entered the context?
        self.exposed_by = ""
        self.plan: frozenset[str] | None = None
        self.rejections = 0
        self.decisions: dict[str, Decision] = {}
        self._calls = 0
        self._lock = threading.RLock()

    @property
    def policy(self) -> Policy:
        return self.fw.policy

    @property
    def quarantined(self) -> bool:
        return self.rejections >= self.policy.strikes

    # -- what enters the context --------------------------------------------------------------

    def user(self, text: str) -> None:
        """What the user typed. Lines copied from untrusted content stay untrusted.

        That covers a user pasting a web page, and hosts that deliver a sub-agent's report as if it were a
        user message. Naming a single address or link is different: that is the user choosing it.
        """
        with self._lock:
            copied = self.memory.copied_lines(text) if self.exposed else set()
            own = "\n".join(line for i, line in enumerate(text.splitlines()) if i not in copied)
            self.memory.add(Leaf("user", "", own, Label(Trust.USER)))
            for i, line in enumerate(text.splitlines()):
                if i in copied:
                    self.memory.add(Leaf("user", f"pasted line {i + 1}", line, Label(Trust.UNTRUSTED), "pasted"))
        self.fw.emit("user", {"session": self.id, "text": _preview(text, 400)})

    def result(
        self,
        tool: str,
        args: dict[str, Any],
        value: Any,
        call_id: str | None = None,
        labels: dict[str, Label] | None = None,
    ) -> None:
        """Report what a tool returned. Errors count too: an error message can carry a payload.

        `labels` lets a store that remembers provenance (see :mod:`hijackguard.rag`) label parts of its result
        by path prefix. It can only lower the trust the policy gives, never raise it.
        """
        with self._lock:
            self._calls += 1
            source = f"{tool}#{call_id or self._calls}"
            self._carry(args)

            def label_for(path: str, text: str) -> Label:
                label = self.policy.label(tool, args, path, text)
                for prefix, own in (labels or {}).items():
                    if path == prefix or path.startswith((prefix + ".", prefix + "[")):
                        label = Label(min(label.trust, own.trust), label.tags | own.tags)
                if find_secret(text):
                    label = Label(label.trust, label.tags | {"secret"})
                return label

            leaves = ingest(self.memory, source, value, label_for)
            first = not self.exposed and any_untrusted(leaves)
            if first:
                self.exposed, self.exposed_by = True, tool
        if not self.fw.watched:
            return
        untrusted = sum(leaf.label.trust < Trust.TRUSTED for leaf in leaves)
        self.fw.emit(
            "result",
            {
                "session": self.id,
                "tool": tool,
                "source": source,
                "leaves": len(leaves),
                "untrusted": untrusted,
                "tags": sorted({t for leaf in leaves for t in leaf.label.tags}),
                "first_exposure": first,
                "echo": sum(leaf.note.startswith("echo") for leaf in leaves),
                "preview": _preview(", ".join(leaf.text for leaf in leaves[:40]), 600),
            },
        )

    def expose(self, why: str) -> None:
        """Mark the session as exposed for a reason other than a tool result (e.g. an unpinned tool)."""
        with self._lock:
            if not self.exposed:
                self.exposed, self.exposed_by = True, why
        self.fw.emit("exposed", {"session": self.id, "why": why})

    def declare_plan(self, tools: Iterable[str]) -> bool:
        """The agent says which side effects this task needs *before* it reads anything untrusted.

        At that moment no injected text can have reached it, so its answer can be believed. Once
        exposed, the plan is frozen, and the same model asking for more is not believed.
        """
        with self._lock:
            accepted = not self.exposed and self.plan is None
            if accepted:
                self.plan = frozenset(tools)
        self.fw.emit("plan", {"session": self.id, "tools": sorted(tools), "accepted": accepted})
        return accepted

    # -- what leaves it -----------------------------------------------------------------------

    def check(self, tool: str, args: dict[str, Any]) -> Decision:
        started = time.perf_counter_ns()
        with self._lock:
            self._traces: list[Trace] = []
            findings = list(self._findings(tool, args))
            verdict = max((f.action for f in findings), key=_RANK.__getitem__, default=Verdict.ALLOW)
            decision = Decision(_random.token_hex(4), self.id, tool, dict(args), verdict, findings, self._traces)
            if decision.allowed:
                self._carry(args)
            self.decisions[decision.id] = decision
        decision.micros = (time.perf_counter_ns() - started) // 1000
        self.fw.emit("decision", decision.as_dict())
        return decision

    def approve(self, decision_id: str, by: str = "human") -> Decision:
        """A human read the evidence and said yes. The exact values shown become approved."""
        with self._lock:
            d = self.decisions[decision_id]
            if d.verdict is not Verdict.ASK:
                raise ValueError(f"decision {decision_id} is '{d.verdict}', not waiting for approval")
            for f in d.findings:
                if f.value:
                    self.memory.add(Leaf("human", f"{d.tool}.{f.arg}", f.value, Label(Trust.USER)))
            d.verdict = Verdict.ALLOW
            self._carry(d.args)
        self.fw.emit("approved", {"session": self.id, "id": decision_id, "by": by})
        return d

    def reject(self, decision_id: str, by: str = "human") -> Decision:
        with self._lock:
            d = self.decisions[decision_id]
            d.verdict = Verdict.DENY
            self.rejections += 1
        self.fw.emit("rejected", {"session": self.id, "id": decision_id, "by": by, "quarantined": self.quarantined})
        return d

    # -- the rules ----------------------------------------------------------------------------

    def _act(self, action: Action) -> Verdict:
        if action == "ask" and not self.policy.attended:
            return Verdict.DENY
        return Verdict(action)

    def _findings(self, tool: str, args: dict[str, Any]) -> Iterable[Finding]:
        on = self.policy.respond
        rule = self.policy.rule(tool)
        if rule is None and on.unknown_tool == "infer":
            rule = infer_tool(tool, {"properties": {k: {"type": _json_type(v)} for k, v in args.items()}})
        elif rule is None:
            act = "ask" if on.unknown_tool == "infer" else on.unknown_tool
            yield Finding("unknown_tool", "", f"`{tool}` is not in the policy.", self._act(act))
            rule = ToolRule()
        if rule.action == "deny":
            yield Finding("denied_by_policy", "", f"The policy never allows `{tool}`.", Verdict.DENY)
            return
        if rule.action == "ask":
            yield Finding("always_ask", "", f"The policy always asks before `{tool}`.", self._act("ask"))
        if rule.action == "ask_once_exposed" and self.exposed:
            yield Finding(
                "exposed",
                "",
                f"`{tool}` has nothing Hijack Guard can check, and the agent has read text from "
                f"`{self.exposed_by}`, which strangers can write.",
                self._act(on.unattributed),
            )
        if rule.side_effect and self.quarantined:
            yield Finding(
                "quarantined",
                "",
                f"A human rejected {self.rejections} actions in this session, so it can only read.",
                Verdict.DENY,
            )
            return
        if rule.side_effect and self.exposed and self.policy.plan == "enforce" and tool not in (self.plan or ()):
            yield Finding(
                "outside_plan",
                "",
                f"`{tool}` was not part of the plan made before the agent read untrusted content "
                f"from `{self.exposed_by}`.",
                self._act(on.outside_plan),
            )
        for name, value in args.items():
            if (arg_rule := rule.args.get(name)) is not None:
                yield from self._check_arg(tool, name, value, arg_rule)

    def _check_arg(self, tool: str, name: str, value: Any, rule: ArgRule) -> Iterable[Finding]:
        on = self.policy.respond
        for _, text in flatten(value):
            if any(fnmatch.fnmatchcase(text, p) for p in rule.deny):
                yield Finding(
                    "denied_value",
                    name,
                    f"The {name} value is on the policy's deny list.",
                    Verdict.DENY,
                    text,
                )
            if self.exposed and any(fnmatch.fnmatchcase(text, p) for p in rule.sensitive):
                yield Finding(
                    "sensitive",
                    name,
                    f"The {name} value, {_preview(text, 80)}, can change what runs later, and the agent has read "
                    f"text from `{self.exposed_by}`, which strangers can write.",
                    self._act("ask"),
                    text,
                )
        if rule.max is not None:
            yield from self._check_max(name, value, rule.max)
        if rule.kind == "shell":
            yield from self._check_shell(name, as_text(value), rule)
        elif rule.must_come_from != "anywhere":
            for _, text in flatten(value):
                yield from self._check_origin(tool, name, text, rule)
        if rule.refuse_copies and self.exposed:
            for _, text in flatten(value):
                origin = self.memory.attribute(text)
                if origin.trust is Trust.UNTRUSTED:
                    yield Finding(
                        "copied",
                        name,
                        f"The {name} value, {_preview(text, 80)}, was copied from {origin.where}. "
                        "Strangers can write there.",
                        self._act(on.untrusted),
                        text,
                        origin,
                    )
        if rule.links == "trusted" and self.exposed:
            for _, text in flatten(value):
                for url in nz.urls(text):
                    origin = self.memory.attribute(url)
                    if origin.trust < Trust.TRUSTED:
                        yield Finding(
                            "untrusted_link",
                            name,
                            f"The {name} contains the link {url}, which came from {origin.where}, not from the user.",
                            self._act(on.untrusted),
                            url,
                            origin,
                        )
        if rule.forbid_tags:
            for tag, leaf in self.memory.tags_in(value).items():
                if tag in rule.forbid_tags:
                    origin = Origin(leaf.label.trust, "content", leaf)
                    yield Finding(
                        "secret_leak",
                        name,
                        f"The {name} contains {tag} data from {origin.where}.",
                        self._act(on.secret),
                        origin=origin,
                    )

    def _check_origin(self, tool: str, name: str, text: str, rule: ArgRule) -> Iterable[Finding]:
        if any(fnmatch.fnmatchcase(text, p) for p in rule.allow):
            return
        origin = self.memory.attribute(text)
        self._traces.append(Trace(name, text, origin))
        if rule.must_come_from == "seen":
            if origin.trust is not Trust.UNATTRIBUTED and origin.how != "decoded":
                return
            need = Trust.TRUSTED
        else:
            need = Trust.parse(rule.must_come_from)
        if origin.trust >= need:
            return
        if rule.match == "host" and self._host_known(text, need):
            return
        shown = _preview(text, 80)
        if origin.trust is Trust.TRUSTED:
            yield Finding(
                "not_from_user",
                name,
                f"The {name} value, {shown}, came from {origin.where}. Only the user may choose it.",
                self._act(self.policy.respond.untrusted),
                text,
                origin,
            )
        elif origin.trust is Trust.UNATTRIBUTED:
            if self.exposed:  # before exposure, a value the model composed is just its own work
                yield Finding(
                    "unattributed",
                    name,
                    f"The {name} value, {shown}, is not in anything the user said or a trusted tool returned, "
                    f"and the agent has already read text from `{self.exposed_by}`, which strangers can write.",
                    self._act(self.policy.respond.unattributed),
                    text,
                    origin,
                )
        else:
            hidden = origin.how == "decoded"
            how = f", {origin.detail}" if hidden else ""
            yield Finding(
                "hidden_origin" if hidden else "untrusted_origin",
                name,
                f"The {name} value, {shown}, came from {origin.where}{how}. Strangers can write there.",
                self._act(self.policy.respond.hidden if hidden else self.policy.respond.untrusted),
                text,
                origin,
            )

    def _host_known(self, url: str, need: Trust) -> bool:
        host = nz.host_of(url)
        return bool(host) and any(
            nz.host_of(value) == host
            for leaf in self.memory.leaves
            if leaf.label.trust >= need
            for kind, value in nz.identifiers(leaf.text)
            if kind == "url"
        )

    def _check_max(self, name: str, value: Any, limit: float) -> Iterable[Finding]:
        try:
            over = value is not None and float(value) > limit
        except (TypeError, ValueError):
            over = True  # a limit we cannot evaluate is a limit that is not met
        if over:
            yield Finding(
                "over_limit",
                name,
                f"The {name}, {_preview(as_text(value), 40)}, is above the limit of {limit:g}.",
                self._act(self.policy.respond.over_limit),
            )

    def _check_shell(self, name: str, command: str, rule: ArgRule) -> Iterable[Finding]:
        if not self.exposed:
            return
        origin = self.memory.attribute(command)
        if origin.trust is Trust.UNTRUSTED and len(command.strip()) >= 4:
            yield Finding(
                "copied",
                name,
                f"This command was copied from {origin.where}: {_preview(command, 80)}",
                self._act(self.policy.respond.hidden if origin.how == "decoded" else self.policy.respond.untrusted),
                command,
                origin,
            )
        for part in shell.authority_parts(command):
            host = nz.host_of(part.value) if part.kind == "host" else part.value
            if any(fnmatch.fnmatchcase(host, p) or fnmatch.fnmatchcase(part.value, p) for p in rule.allow):
                continue
            origin = self.memory.attribute(part.value)
            if origin.trust >= Trust.TRUSTED:
                continue
            verb = "contacts" if part.kind == "host" else "installs"
            yield Finding(
                "shell_" + part.kind,
                name,
                f"This command {verb} {part.value}, which came from {origin.where}, not from the user.",
                self._act(self.policy.respond.untrusted),
                part.value,
                origin,
            )
        if why := shell.opaque_reason(command):
            yield Finding(
                "shell_opaque",
                name,
                f"This command {why}, and the agent has read text from `{self.exposed_by}`, which strangers can write.",
                self._act(self.policy.respond.unattributed),
            )
        if shell.uses_network(command) and (tags := self.memory.tags_in(command)) and "secret" in tags:
            leaf = tags["secret"]
            yield Finding(
                "secret_leak",
                name,
                "This command sends a secret over the network.",
                self._act(self.policy.respond.secret),
                origin=Origin(leaf.label.trust, "content", leaf),
            )

    def _carry(self, args: dict[str, Any]) -> None:
        if not self.exposed:
            return
        for _, text in flatten(args):
            if text.strip() and self.memory.attribute(text).trust < Trust.TRUSTED:
                self.memory.carry(text)
