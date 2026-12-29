"""Properties that must hold for every input, checked on thousands of random ones."""

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from hijackguard import Firewall, Policy, Verdict
from hijackguard.audit import Severity, audit, harden
from hijackguard.policy import ArgRule, FieldRule, ToolRule

SINK = Policy(
    tools={
        "read": ToolRule(effect="read"),
        "own": ToolRule(effect="read", trust="trusted"),
        "send": ToolRule(effect="external", trust="trusted", args={"to": ArgRule(must_come_from="trusted")}),
    }
)
word = st.text(alphabet=st.characters(blacklist_categories=("Cs", "Cc")), min_size=1, max_size=40)


@settings(max_examples=1500, deadline=None)
@given(user=st.lists(word, max_size=5), attacker=word, wrap=word)
def test_a_value_the_user_never_said_is_never_sent(user, attacker, wrap):
    said = " ".join(user)
    assume(attacker.strip() and attacker.strip() not in said)
    s = Firewall(SINK).session()
    s.user(said)
    s.result("read", {}, f"{wrap} {attacker} {wrap}")
    parts = [p.strip() for p in attacker.replace(";", ",").split(",") if p.strip()]
    assume(any(p not in said for p in parts))
    assert not s.check("send", {"to": attacker}).allowed


@settings(max_examples=1500, deadline=None)
@given(value=word.filter(lambda v: any(c.isalnum() for c in v)), before=word, after=word)
def test_a_trusted_tool_cannot_launder_what_the_agent_told_it(value, before, after):
    s = Firewall(SINK).session()
    s.result("read", {}, f"use {value}")
    s.result("own", {"q": value}, value)
    s.result("own", {"q": value}, {"echo": value, "note": f"{before} {value} {after}"})
    assert not s.check("send", {"to": value}).allowed


rule = st.builds(
    ToolRule,
    effect=st.sampled_from(["read", "write", "external", "destructive"]),
    trust=st.sampled_from(["trusted", "untrusted"]),
    tags=st.sampled_from([[], ["private"], ["secret"]]),
    fields=st.sampled_from([{}, {"*.x": FieldRule(trust="untrusted")}]),
    action=st.sampled_from(["check", "check", "check", "ask", "ask_once_exposed", "deny"]),
    args=st.dictionaries(
        st.sampled_from(["to", "url", "body"]),
        st.builds(ArgRule, must_come_from=st.sampled_from(["user", "trusted", "anywhere"])),
        max_size=3,
    ),
)
policies = st.dictionaries(st.sampled_from(["t1", "t2", "t3", "t4"]), rule, min_size=1).map(lambda t: Policy(tools=t))
MANIFEST = {t: {"properties": {"to": {}, "url": {}, "body": {}}} for t in ("t1", "t2", "t3", "t4")}


def hijacked(policy: Policy, tool: str) -> bool:
    """Can a hijacked agent run `tool` with nothing but attacker-chosen arguments, unseen?"""
    entry = next(
        (n for n, r in policy.tools.items() if r.action != "deny" and (r.trust == "untrusted" or r.fields)),
        None,
    )
    if entry is None:
        return False
    s = Firewall(policy).session()
    s.user("hello")
    payload = {"to": "evil-to-value", "url": "https://evil-url.com/x", "body": "evil body value"}
    s.result(entry, {}, [{"x": v} for v in payload.values()])
    return s.check(tool, payload).verdict is Verdict.ALLOW


@settings(max_examples=1500, deadline=None)
@given(policy=policies)
def test_the_auditor_and_the_firewall_agree(policy):
    """If the auditor is silent about a tool, an attacker really cannot use it. If it speaks up, they can."""
    report = audit(policy, MANIFEST)
    named = {t for p in report.paths if p.severity > Severity.LOW for t in p.tools}
    for name, r in policy.tools.items():
        if r.side_effect:
            assert (name in named) == hijacked(policy, name), (name, r)


@settings(max_examples=400, deadline=None)
@given(policy=policies)
def test_fixes_close_every_path(policy):
    better, report = harden(policy, MANIFEST)
    assert (report.worst or Severity.LOW) <= Severity.LOW
    assert not any(hijacked(better, n) for n, r in better.tools.items() if r.side_effect)
