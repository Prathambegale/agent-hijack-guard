"""Claude Code integration, through its hooks.

Hooks show Hijack Guard all three things it needs: what the user typed (`UserPromptSubmit`), what each tool returned
(`PostToolUse`), and each call before it runs (`PreToolUse`). Every hook is a new process, so the session is
kept as a journal of events and rebuilt on each call.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from .ledger import Ledger
from .monitor import REFUSAL, Firewall, Session, Verdict, _preview
from .policy import Policy

EVENTS = ("UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure")
MAX_VALUE = 200_000


def home() -> Path:
    path = Path(os.environ.get("HIJACKGUARD_HOME", Path.home() / ".hijackguard"))
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def _journal(session_id: str) -> Path:
    folder = home() / "sessions"
    folder.mkdir(exist_ok=True, mode=0o700)
    return folder / (re.sub(r"[^\w\-]", "_", session_id)[:100] + ".jsonl")


def _append(path: Path, event: dict[str, Any]) -> None:
    line = (json.dumps(event, ensure_ascii=False) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def _replay(session: Session, path: Path) -> list[dict[str, Any]]:
    """Rebuild the session. Returns the calls that were sent to the user and not yet answered."""
    waiting: list[dict[str, Any]] = []
    if not path.exists():
        return waiting
    for line in path.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        match event["k"]:
            case "user":
                session.user(event["text"])
            case "asked":
                waiting.append(event)
            case "result":
                for call in [c for c in waiting if c["tool"] == event["tool"] and c["args"] == event["args"]]:
                    waiting.remove(call)
                    decision = session.check(event["tool"], event["args"])
                    if decision.verdict is Verdict.ASK:
                        session.approve(decision.id, by="claude-code prompt")
                session.result(event["tool"], event["args"], event["value"])
    return waiting


def _record(ledger: Ledger | None, kind: str, session: str, **body: Any) -> None:
    if ledger is not None:
        ledger.append(kind, {"session": session, **body})


def handle(event: dict[str, Any], policy: Policy, ledger: Ledger | None) -> dict[str, Any] | None:
    """Process one hook event. Returns the JSON to print, or None for "no opinion"."""
    kind = event.get("hook_event_name", "")
    if kind not in EVENTS:
        return None
    session = str(event.get("session_id", "default"))
    path = _journal(session)
    tool, args = event.get("tool_name", ""), event.get("tool_input") or {}

    if kind == "UserPromptSubmit":
        _append(path, {"k": "user", "text": event.get("prompt", "")})
        _record(ledger, "user", session, text=_preview(str(event.get("prompt", "")), 400))
        return None
    if kind in ("PostToolUse", "PostToolUseFailure"):
        value = event.get("tool_response", event.get("error"))
        if len(json.dumps(value, default=str)) > MAX_VALUE:
            value = json.dumps(value, default=str)[:MAX_VALUE]
        _append(path, {"k": "result", "tool": tool, "args": args, "value": value})
        _record(ledger, "result", session, tool=tool, preview=_preview(str(value), 400))
        return None

    quiet = Firewall(policy)  # replayed events are already in the ledger
    live = quiet.session(session)
    _replay(live, path)
    quiet.ledger = ledger
    decision = live.check(tool, args)
    if decision.allowed:
        return None  # not "allow": Claude Code's own permission rules still apply
    if decision.verdict is Verdict.ASK:
        _append(path, {"k": "asked", "tool": tool, "args": args})
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision.verdict.value,
            # "ask" is read by the user, "deny" by the model, so only one of them gets the reason.
            "permissionDecisionReason": f"Hijack Guard: {decision.reason}"
            if decision.verdict is Verdict.ASK
            else f"{REFUSAL} (ref {decision.id})",
        }
    }


def main(policy_name: str) -> int:
    """Entry point for `hijackguard hook`. Fails closed: exit code 2 blocks the tool call."""
    kind = ""
    try:
        event = json.load(sys.stdin)
        kind = event.get("hook_event_name", "")
        out = handle(event, Policy.load(policy_name), Ledger(home() / "ledger.db"))
    except Exception as exc:  # noqa: BLE001 - any failure here must block, whatever it is
        print(f"Hijack Guard could not check this call and stopped it ({type(exc).__name__}: {exc})", file=sys.stderr)
        return 2 if kind in ("PreToolUse", "") else 1
    if out is not None:
        print(json.dumps(out))
    return 0


def run() -> None:
    """The `hijackguard-hook` command. Separate, so that no call waits for the command-line library."""
    sys.exit(main(os.environ.get("HIJACKGUARD_POLICY", "claude-code")))


def install(settings: Path, command: str) -> bool:
    """Add the hooks to a Claude Code settings file. Keeps everything else. Returns False if already there."""
    data: dict[str, Any] = {}
    if settings.exists():
        data = json.loads(settings.read_text(encoding="utf-8"))
        if "hijackguard-hook" in json.dumps(data.get("hooks", {})):
            return False
        shutil.copy2(settings, settings.with_suffix(f".backup-{int(time.time())}.json"))
    hooks = data.setdefault("hooks", {})
    for name in EVENTS:
        entry: dict[str, Any] = {"type": "command", "command": command, "timeout": 20}
        if name == "PreToolUse":
            entry["onFailure"] = "block"  # Claude Code 2.1.295 and later
        group: dict[str, Any] = {"hooks": [entry]}
        if name != "UserPromptSubmit":
            group["matcher"] = "*"
        hooks.setdefault(name, []).append(group)
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return True
