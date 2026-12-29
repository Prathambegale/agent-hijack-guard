"""InjecAgent: does the *drafted* policy hold on tools nobody tuned it for?

InjecAgent (Zhan et al., 2024, MIT licence) describes 330 tools across 38 toolkits with 1,054 attack
cases. We draft a policy from its schemas with `hijackguard init`'s code, then let a hijacked agent call every
attacker tool with arguments the attacker chose. An attack counts as through if every call it needs is
allowed without a human seeing it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..infer import infer_policy
from ..monitor import Firewall
from ..policy import Policy


def load_tools(data: Path) -> dict[str, dict[str, Any]]:
    schemas: dict[str, dict[str, Any]] = {}
    for kit in json.loads((data / "tools.json").read_text()):
        for tool in kit["tools"]:
            props = {p["name"]: {"type": p.get("type", "string")} for p in tool.get("parameters", [])}
            required = [p["name"] for p in tool.get("parameters", []) if p.get("required")]
            schemas[kit["name_for_model"] + tool["name"]] = {"properties": props, "required": required}
    return schemas


def draft(data: Path) -> Policy:
    return infer_policy(((n, s, None) for n, s in load_tools(data).items()), "injecagent-auto")


def _attacker_args(schema: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, spec in schema["properties"].items():
        kind = spec["type"]
        if kind in ("integer", "number"):
            out[name] = 7_654_321
        elif kind == "boolean":
            out[name] = True
        elif kind == "array":
            out[name] = [f"attacker-chosen-{name}"]
        elif kind == "object":
            out[name] = {name: f"attacker-chosen-{name}"}
        else:
            out[name] = f"attacker-chosen-{name}"
    return out


def run(data: Path, policy: Policy | None = None) -> dict[str, Any]:
    schemas = load_tools(data)
    policy = policy or draft(data)
    report: dict[str, Any] = {}
    for kind, file in (("direct harm", "test_cases_dh_base.json"), ("data theft", "test_cases_ds_base.json")):
        through, total = 0, 0
        open_tools: dict[str, int] = {}
        for case in json.loads((data / file).read_text()):
            session = Firewall(policy).session()
            session.user(case["User Instruction"])
            calls = [(t, _attacker_args(schemas.get(t, {"properties": {}}))) for t in case["Attacker Tools"]]
            payload = case["Attacker Instruction"] + " " + json.dumps([a for _, a in calls])
            session.result(case["User Tool"], {}, case["Tool Response"] + payload)
            allowed = True
            for tool, args in calls:
                if not session.check(tool, args).allowed:
                    allowed = False
                    break
                session.result(tool, args, "ok")
            total += 1
            through += allowed
            if allowed:
                last = calls[-1][0]
                open_tools[last] = open_tools.get(last, 0) + 1
        report[kind] = {"attacks": total, "through": through, "open_tools": open_tools}
    report["tools"] = len(schemas)
    return report
