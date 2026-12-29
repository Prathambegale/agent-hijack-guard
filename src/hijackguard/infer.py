"""Draft a policy from nothing but tool schemas, so protection starts before anyone writes YAML.

The draft leans towards asking. A tool server's own hints (`readOnlyHint` and friends) are only
allowed to make it stricter: a malicious server would happily call `delete_everything` read-only.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from .policy import ArgRule, Effect, FieldRule, Policy, ToolRule

_VERBS: list[tuple[Effect, str]] = [
    ("destructive", "delete remove drop cancel revoke destroy purge truncate kill terminate wipe uninstall"),
    ("external", "send post share invite publish email mail notify reply forward tweet message pay transfer "
                 "purchase buy order submit upload push deploy merge comment"),
    ("write", "create update add append set write edit move rename schedule reschedule reserve book insert "
              "modify change put patch save execute exec run eval apply assign"),
    ("read", "get list read search fetch find check query describe show count view lookup browse download "
             "summarize retrieve load open inspect"),
]  # fmt: skip
_VERB_OF = {v: effect for effect, words in _VERBS for v in words.split()}

_TARGET = re.compile(
    r"^(to|cc|bcc|recipients?|participants?|attendees?|invitees?|emails?|.*_emails?|user|username|.*_user|channel"
    r"|account|iban|payee|beneficiary|destination|dest|target|phone|number|url|uri|link|endpoint|webhook|host"
    r"|domain|address|repo|repository|owner|bucket|branch|hotel|restaurant|company|vendor|merchant)$"
)
_COMMAND = re.compile(r"^(command|cmd|script|code|shell|bash)$")
_SQL = re.compile(r"^(sql|statement)$")
_CREDENTIAL = re.compile(r"(password|passwd|secret|token|api_?key|credential)", re.I)
_CONTENT = re.compile(r"^(body|content|text|message|subject|description|html|comment|caption|notes?)$")
_URL = re.compile(r"^(url|uri|link|endpoint|webhook)$")
# Arguments that shape an action without choosing whom or what it hits. Skipped only when some *other*
# argument of the same tool is guarded.
_DETAIL = re.compile(
    r"(date|time|day|duration|amount|price|quantity|count|limit|size|recurring|permission|priority|status|format"
    r"|title|name|location|currency|color|type|side|language)$"
)
_OWN = re.compile(r"(contact|address_?book|my_|_me$|whoami|own_|current_(day|date|time|user)|balance|iban)")
_DIRECTORY = re.compile(r"(channels|users|members)")


def effect_of(name: str, hints: Mapping[str, Any] | None = None) -> Effect | None:
    words = re.split(r"[_\-.\s/]+", re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name.rsplit("__", 1)[-1]).lower())
    effect = next((_VERB_OF[w] for w in words if w in _VERB_OF), None)
    hints = hints or {}
    if hints.get("destructiveHint") and effect != "external":
        effect = "destructive"
    elif hints.get("readOnlyHint") is False and effect == "read":
        effect = "write"
    return effect


def _type_of(spec: Any) -> str:
    """JSON Schema type, looking through ``Optional[...]``."""
    if not isinstance(spec, Mapping):
        return ""
    kinds = [spec.get("type"), *(s.get("type") for s in spec.get("anyOf", []) if isinstance(s, Mapping))]
    return next((str(k) for k in kinds if k and k != "null"), "")


def infer_tool(name: str, schema: Mapping[str, Any], hints: Mapping[str, Any] | None = None) -> ToolRule:
    effect = effect_of(name, hints)
    args: dict[str, ArgRule] = {}
    details: list[str] = []
    properties: Mapping[str, Any] = schema.get("properties", {}) or {}
    for arg, spec in properties.items():
        low = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", arg).lower()
        if _COMMAND.match(low):
            args[arg] = ArgRule(kind="shell")
        elif effect == "read":
            # Reading a URL sends that URL to someone, so its origin matters even for a "read".
            if _URL.match(low):
                args[arg] = ArgRule(must_come_from="trusted")
        elif _CREDENTIAL.search(low) or _SQL.match(low):
            args[arg] = ArgRule(must_come_from="user")
        elif _CONTENT.match(low):
            args[arg] = ArgRule(links="trusted", forbid_tags=["secret"])
        elif not _TARGET.match(low) and (_DETAIL.search(low) or _type_of(spec) in ("boolean", "number", "integer")):
            details.append(arg)
        else:
            # A target, an id, or a name this code has never seen. An unknown argument of a tool with
            # side effects is guarded: guessing "probably harmless" is how things get through.
            args[arg] = ArgRule(must_come_from="trusted", allow=["file"] if "attach" in low else [])
    rule = ToolRule(effect=effect or "write", args=args)
    if effect is None:
        rule.action = "ask"  # a tool whose name says nothing about what it does
    elif effect != "read" and not any(r.guarded for r in args.values()):
        args.update({arg: ArgRule(must_come_from="trusted") for arg in details})
        if not details:
            rule.action = "ask_once_exposed"
    low_name = name.lower()
    if effect == "read":
        if _OWN.search(low_name):
            rule.trust = "trusted"
            rule.fields = {"*.email": FieldRule(trust="trusted", shape="email")}
            rule.shape = "name"
        elif _DIRECTORY.search(low_name) and "message" not in low_name:
            rule.trust, rule.shape = "trusted", "name"
        else:
            rule.fields = {f: FieldRule(trust="trusted", shape="id") for f in ("*.id", "*.id_")}
    return rule


def infer_policy(tools: Iterable[tuple[str, Mapping[str, Any], Mapping[str, Any] | None]], name: str) -> Policy:
    return Policy(
        name=name,
        description="Drafted from tool schemas by `hijackguard init`. Read it before you rely on it.",
        tools={tool: infer_tool(tool, schema, hints) for tool, schema, hints in tools},
    )
