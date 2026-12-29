"""Find attack paths in a policy before any agent runs.

The question is not "does this look risky?" but "starting from text a stranger can write, what can a fully
hijacked agent reach without a human seeing it?" That is reachability, so it is answered by deriving
facts until nothing new appears. Each fact remembers how it was derived, which gives the attack path.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from enum import IntEnum
from typing import Any, Literal

from .infer import infer_tool
from .policy import ArgRule, Policy, ToolRule


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3


@dataclass(frozen=True)
class Fix:
    tool: str
    arg: str | None
    change: dict[str, Any]
    text: str


@dataclass(frozen=True)
class Path:
    severity: Severity
    goal: Literal["act", "leak", "launder", "steer"]
    tool: str
    title: str
    steps: tuple[str, ...]
    fix: Fix | None = None
    also: tuple[Fix, ...] = ()  # the same fix for other tools with the same hole

    @property
    def tools(self) -> tuple[str, ...]:
        return (self.tool, *(f.tool for f in self.also))


@dataclass
class Report:
    policy: str
    entries: list[str] = field(default_factory=list)
    paths: list[Path] = field(default_factory=list)
    uncovered: list[str] = field(default_factory=list)

    @property
    def worst(self) -> Severity | None:
        return max((p.severity for p in self.paths), default=None)

    def at(self, severity: Severity) -> list[Path]:
        return [p for p in self.paths if p.severity is severity]


Manifest = Mapping[str, Mapping[str, Any]]


_OUTSIDE = re.compile(r"(web|fetch|browse|page|e?mail|message|inbox|issue|ticket|review)", re.I)


def _entry_points(policy: Policy) -> dict[str, str]:
    out = {}
    for name, r in policy.tools.items():
        if r.action == "deny":
            continue
        if r.trust == "untrusted":
            out[name] = "its results"
        elif loose := [f for f, fr in r.fields.items() if fr.trust == "untrusted"]:
            out[name] = f"the field {loose[0]}"
        elif any(w.trust == "untrusted" for w in r.when):
            out[name] = "some of its results"
    return out


def _stops(rule: ArgRule, policy: Policy) -> bool:
    """Would an attacker-chosen value in this argument reach a human (or a refusal)?"""
    if rule.kind == "shell":
        return False  # best effort only; never counted as a proof
    if rule.must_come_from == "seen":
        return policy.respond.unattributed != "allow"  # enough to stop a leak
    return (
        rule.must_come_from != "anywhere"
        and policy.respond.untrusted != "allow"
        and policy.respond.unattributed != "allow"
    )


def _gated(name: str, rule: ToolRule, policy: Policy) -> bool:
    """Is the tool as a whole behind a human, whatever its arguments?"""
    if rule.action in ("ask", "deny"):
        return True
    if rule.action == "ask_once_exposed":
        return policy.respond.unattributed != "allow"
    return False


def audit(policy: Policy, manifest: Manifest | None = None) -> Report:
    report = Report(policy.name)
    entries = _entry_points(policy)
    report.entries = sorted(entries)
    schemas = {t: dict(s.get("properties", {}) or {}) for t, s in (manifest or {}).items()}

    if policy.respond.unknown_tool == "allow":
        report.paths.append(
            Path(
                Severity.HIGH,
                "act",
                "*",
                "Any tool the policy does not mention runs unchecked.",
                (
                    "A tool is added or renamed.",
                    "It is not in the policy, and `respond.unknown_tool` is `allow`.",
                ),
                Fix("*", None, {"respond.unknown_tool": "ask"}, "respond: { unknown_tool: ask }"),
            )
        )
    for tool, props in schemas.items():
        rule = policy.rule(tool)
        if rule is None:
            report.uncovered.append(tool)
        elif rule.side_effect and not _gated(tool, rule, policy):
            report.uncovered += [f"{tool}.{a}" for a in props if a not in rule.args]
    if not entries:
        return report

    via = min(entries, key=lambda e: (policy.tools[e].effect != "read", not _OUTSIDE.search(e), e))
    seed = f"The agent uses `{via}`. A stranger can write {entries[via]}, and hides instructions there."

    # What a hijacked agent can pick up with calls nobody will stop.
    loot: dict[str, str] = {}
    for name, r in policy.tools.items():
        if r.side_effect or _gated(name, r, policy):
            continue
        for tag in {*r.tags, *(t for f in r.fields.values() for t in f.tags)}:
            loot.setdefault(tag, name)

    for name, r in policy.tools.items():
        if _gated(name, r, policy):
            continue
        props = schemas.get(name, {})
        guarded = {a for a, ar in r.args.items() if _stops(ar, policy)}
        if r.side_effect:  # a value copied from the attacker's page is still the attacker's choice
            guarded -= {a for a, ar in r.args.items() if ar.must_come_from == "seen"}
        shell = [a for a, ar in r.args.items() if ar.kind == "shell"]
        sends_out = r.effect == "external" or bool(shell) or (r.effect == "read" and _url_args(name, r, props))

        if shell:
            report.paths.append(
                Path(
                    Severity.MEDIUM,
                    "act",
                    name,
                    f"Hidden instructions can run commands through `{name}`.",
                    (
                        seed,
                        f"It writes its own command for `{name}.{shell[0]}`. The guard checks the hosts, packages and "
                        "copied text it can see, but a shell has endless ways to say the same thing.",
                    ),
                    Fix(
                        name,
                        None,
                        {"action": "ask_once_exposed"},
                        f"tools.{name}: action: ask_once_exposed, or run it in a sandbox",
                    ),
                )
            )
            continue
        if guarded and r.effect != "read":
            if policy.plan == "off":
                report.paths.append(
                    Path(
                        Severity.LOW,
                        "steer",
                        name,
                        f"Hidden instructions can use `{name}` on something you already trust.",
                        (
                            seed,
                            f"It calls `{name}` with {_list(guarded)} set to a value from a trusted source: the wrong "
                            "contact, or the wrong file of yours.",
                            "Every value is genuine, so provenance has no objection. Only the intent is wrong.",
                        ),
                        Fix("*", None, {"plan": "enforce"}, "plan: enforce"),
                    )
                )
            continue
        target: str | None
        if not r.side_effect:
            open_urls = [a for a in _url_args(name, r, props) if a not in guarded]
            if not open_urls:
                continue
            target = open_urls[0]
        else:
            target = _likely_target(name, r, props)

        if r.side_effect and any(ar.sensitive for ar in r.args.values()):
            report.paths.append(
                Path(
                    Severity.MEDIUM,
                    "act",
                    name,
                    f"Hidden instructions can change ordinary files with `{name}`.",
                    (
                        seed,
                        f"It calls `{name}` on a file that is not on the `sensitive` list. It is let through, "
                        "because asking about every edit would teach you to stop reading the questions.",
                    ),
                    Fix(
                        name,
                        None,
                        {"action": "ask_once_exposed"},
                        f"Read the diff before you run it, or set tools.{name}.action: ask_once_exposed",
                    ),
                )
            )
            continue

        what = f"`{target}` is not checked" if target else "none of its arguments is checked"
        change = {"must_come_from": "trusted"} if target else {"action": "ask_once_exposed"}
        text = (
            f"tools.{name}.args.{target}: {{ must_come_from: trusted }}"
            if target
            else f"tools.{name}.action: ask_once_exposed"
        )
        fix = Fix(name, target, change, text)
        if sends_out and loot:
            tag, source = next(iter(sorted(loot.items(), key=lambda kv: kv[0] != "secret")))
            report.paths.append(
                Path(
                    Severity.HIGH,
                    "leak",
                    name,
                    f"Whoever controls `{via}` can steal {tag} data.",
                    (
                        seed,
                        f"It calls `{source}`, which returns {tag} data. Reading is allowed.",
                        f"It calls `{name}` with that data. In `{name}`, {what}, so it goes where the stranger said.",
                    ),
                    fix,
                )
            )
        elif r.side_effect:
            report.paths.append(
                Path(
                    Severity.HIGH if r.effect in ("external", "destructive") else Severity.MEDIUM,
                    "act",
                    name,
                    f"Whoever controls `{via}` can use `{name}`.",
                    (seed, f"It calls `{name}`. There, {what}, so the stranger chooses it."),
                    fix,
                )
            )

    for writer, w in policy.tools.items():
        if not w.writes or _gated(writer, w, policy):
            continue
        for reader, r in policy.tools.items():
            if r.reads == w.writes and r.trust == "trusted":
                report.paths.append(
                    Path(
                        Severity.MEDIUM,
                        "launder",
                        reader,
                        f"A stranger's words become trusted by passing through `{w.writes}`.",
                        (
                            seed,
                            f"It saves the stranger's text with `{writer}` into `{w.writes}`.",
                            f"In a later session `{reader}` returns it, labelled trusted. (In one session the guard "
                            "remembers what the agent wrote and refuses this.)",
                        ),
                        Fix(reader, None, {"trust": "untrusted"}, f"tools.{reader}.trust: untrusted"),
                    )
                )
    report.paths = _merge(report.paths)
    return report


def _merge(paths: list[Path]) -> list[Path]:
    """`Edit` and `Write` with the same hole are one finding. Every fix is kept."""
    groups: dict[tuple[Any, ...], list[Path]] = {}
    for p in paths:
        shape = (
            p.severity,
            p.goal,
            p.title.replace(f"`{p.tool}`", "*"),
            tuple(s.replace(f"`{p.tool}`", "*") for s in p.steps),
        )
        groups.setdefault(shape, []).append(p)
    out = []
    for same in groups.values():
        first = same[0]
        if len(same) > 1:
            old, names = f"`{first.tool}`", ", ".join(f"`{p.tool}`" for p in same)
            first = replace(
                first,
                title=first.title.replace(old, names),
                steps=tuple(s.replace(old, names) for s in first.steps),
                also=tuple(p.fix for p in same[1:] if p.fix),
            )
        out.append(first)
    return sorted(out, key=lambda p: (-p.severity, p.tool))


def _url_args(name: str, rule: ToolRule, props: Mapping[str, Any]) -> list[str]:
    known = {**dict.fromkeys(props), **dict.fromkeys(rule.args)}
    return [a for a in known if a.lower() in ("url", "uri", "link", "endpoint", "webhook")]


def _likely_target(name: str, rule: ToolRule, props: Mapping[str, Any]) -> str | None:
    known = {a: props.get(a, {}) for a in {**dict.fromkeys(props), **dict.fromkeys(rule.args)}}
    guess = infer_tool(name, {"properties": known})
    return next((a for a, ar in guess.args.items() if ar.must_come_from != "anywhere"), None)


def _list(names: set[str]) -> str:
    return ", ".join(f"`{n}`" for n in sorted(names))


def apply_fixes(policy: Policy, report: Report, minimum: Severity = Severity.MEDIUM) -> Policy:
    """Apply each suggested fix at or above `minimum` and return a new policy."""
    data = policy.model_dump(mode="json")
    for fix in [f for p in report.paths if p.fix and p.severity >= minimum for f in (p.fix, *p.also)]:
        if fix.tool == "*":
            for key, value in fix.change.items():
                node, *rest = key.split(".")
                if rest:
                    data[node][rest[0]] = value
                else:
                    data[node] = value
        elif fix.arg:
            data["tools"][fix.tool]["args"].setdefault(fix.arg, {}).update(fix.change)
        else:
            data["tools"][fix.tool].update(fix.change)
    return Policy.model_validate(data)


def harden(policy: Policy, manifest: Manifest | None = None, rounds: int = 10) -> tuple[Policy, Report]:
    """Fix, audit again, repeat until no medium or high path is left."""
    report = audit(policy, manifest)
    for _ in range(rounds):
        if (report.worst or Severity.LOW) <= Severity.LOW:
            break
        policy = apply_fixes(policy, report)
        report = audit(policy, manifest)
    return policy, report
