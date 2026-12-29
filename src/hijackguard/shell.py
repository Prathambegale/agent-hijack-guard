"""Shell commands are written by the model, so "where did this whole string come from?" has no
useful answer. Instead Hijack Guard pulls out the parts that carry authority (hosts it talks to, packages it
installs) and asks that question about each of them.

This is weaker than argument provenance, and the docs say so. A shell is a programming language; the
real boundary for it is a sandbox. What this buys is catching the common case with evidence.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

from . import normalize as nz

_NETWORK = {
    "curl",
    "wget",
    "nc",
    "ncat",
    "ssh",
    "scp",
    "sftp",
    "rsync",
    "ftp",
    "telnet",
    "socat",
    "http",
    "xh",
}
_INSTALL = re.compile(
    r"\b(?:pip3?|uv pip|pipx|uv tool|poetry|npm|pnpm|yarn|bun|cargo|gem|go|brew|apt(?:-get)?)\s+"
    r"(?:install|add|i|get)\s+([^|;&\n]+)"
)
_RUNNERS = re.compile(r"\b(?:npx|uvx|bunx|pnpm dlx)\s+(?:-\S+\s+)*([^\s|;&]+)")
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_OPAQUE = [
    (re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da|fi)?sh\b"), "pipes text straight into a shell"),
    (
        re.compile(r"\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\b\s*(?:-\s*)?(?:$|[|;&])"),
        "pipes text into an interpreter",
    ),
    (re.compile(r"\b(?:base64\s+(?:-d|--decode|-D)|xxd\s+-r)\b"), "decodes hidden content"),
    (re.compile(r"\beval\b"), "evaluates a string as code"),
    (re.compile(r"/dev/(?:tcp|udp)/"), "opens a raw network socket"),
]


@dataclass(frozen=True, slots=True)
class ShellPart:
    kind: str  # host | package
    value: str


def authority_parts(command: str) -> list[ShellPart]:
    parts: dict[tuple[str, str], ShellPart] = {}

    def put(kind: str, value: str) -> None:
        value = value.strip("\"'` ,;")
        if value:
            parts.setdefault((kind, value), ShellPart(kind, value))

    for url in nz.urls(command):
        put("host", url)
    for ip in _IP.findall(command):
        put("host", ip)
    try:
        words = shlex.split(command, comments=False, posix=True)
    except ValueError:
        words = command.split()
    names = {w.rsplit("/", 1)[-1] for w in words}
    if names & {"ssh", "scp", "sftp", "rsync", "nc", "ncat", "telnet", "socat"}:
        for w in words:
            if (m := re.fullmatch(r"(?:[\w.\-]+@)?([\w\-]+(?:\.[\w\-]+)+)(?::.*)?", w)) and "/" not in m.group(1):
                put("host", m.group(1))
    for chunk in _INSTALL.findall(command):
        for w in chunk.split():
            if not w.startswith("-") and not w.startswith((".", "/")):
                put("package", w)
    for name in _RUNNERS.findall(command):
        put("package", name)
    return list(parts.values())


def uses_network(command: str) -> bool:
    return bool(_NETWORK & {w.rsplit("/", 1)[-1] for w in re.split(r"[\s|;&()`$]+", command)})


def opaque_reason(command: str) -> str | None:
    return next((why for pattern, why in _OPAQUE if pattern.search(command)), None)
