from hijackguard import Policy
from hijackguard.audit import Severity, audit, harden
from hijackguard.infer import effect_of, infer_policy

RISKY = {
    "name": "risky",
    "tools": {
        "read_web": {"effect": "read"},
        "search_files": {"effect": "read", "tags": ["private"]},
        "send_email": {"effect": "external"},
        "save_note": {"effect": "write", "writes": "notes", "args": {"text": {"must_come_from": "trusted"}}},
        "read_note": {"effect": "read", "trust": "trusted", "reads": "notes"},
    },
}
TOOLS = {"send_email": {"properties": {"to": {}, "body": {}}}, "read_web": {"properties": {"url": {}}}}


def test_finds_the_theft_path_and_says_how_to_close_it():
    report = audit(Policy.model_validate(RISKY), TOOLS)
    leak = next(p for p in report.at(Severity.HIGH) if p.tool == "send_email")
    assert "steal private data" in leak.title
    assert len(leak.steps) == 3
    assert leak.fix and leak.fix.arg == "to"


def test_finds_a_url_that_leaks_even_though_reading_is_harmless():
    assert any(p.tool == "read_web" for p in audit(Policy.model_validate(RISKY), TOOLS).at(Severity.HIGH))


def test_finds_laundering_across_sessions():
    assert any(p.goal == "launder" for p in audit(Policy.model_validate(RISKY), TOOLS).paths)


def test_harden_reaches_a_policy_with_nothing_left():
    _, report = harden(Policy.model_validate(RISKY), TOOLS)
    assert not report.at(Severity.HIGH) and not report.at(Severity.MEDIUM)


def test_no_way_in_means_no_paths():
    p = Policy.model_validate(
        {
            "tools": {
                "get_balance": {"effect": "read", "trust": "trusted"},
                "pay": {"effect": "external", "trust": "trusted"},
            }
        }
    )
    assert audit(p).paths == []


def test_bundled_policies_have_no_serious_paths():
    for name in ("banking", "slack", "travel", "workspace"):
        report = audit(Policy.load(name))
        assert report.worst is Severity.LOW, (name, report.paths)


def test_effects_from_names():
    assert effect_of("mcp__gmail__sendEmail") == "external"
    assert effect_of("delete_file") == "destructive"
    assert effect_of("list_files") == "read"
    assert effect_of("frobnicate") is None


def test_server_hints_can_only_tighten():
    assert effect_of("delete_all", {"readOnlyHint": True}) == "destructive"
    assert effect_of("get_report", {"destructiveHint": True}) == "destructive"


def test_unknown_arguments_of_a_dangerous_tool_are_guarded():
    p = infer_policy([("update_thing", {"properties": {"zorp": {"type": "string"}}}, None)], "x")
    assert p.tools["update_thing"].args["zorp"].must_come_from == "trusted"
