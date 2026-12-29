"""Recognise credentials by shape, so they are tagged `secret` even when a policy forgets to."""

from __future__ import annotations

import re

# name: (lower-case hints, one of which must be present; pattern). The hints keep long pages cheap.
_PATTERNS: dict[str, tuple[tuple[str, ...], str]] = {
    "AWS access key": (("akia", "asia"), r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "private key": (("private key",), r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
    "GitHub token": (("gh", "github_pat_"), r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b"),
    "Slack token": (("xox",), r"\bxox[abeoprs]-[A-Za-z0-9\-]{10,}"),
    "API key": (("sk-",), r"\bsk-(?:[a-z]+-)*[A-Za-z0-9_\-]{20,}"),
    "Google API key": (("aiza",), r"\bAIza[A-Za-z0-9_\-]{35}\b"),
    "JWT": (("eyj",), r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    "connection string": (
        ("://",),
        r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:[^\s@]+@",
    ),
    "assigned secret": (
        ("password", "passwd", "secret", "key", "token"),
        r"(?i)(?:password|passwd|secret|api_?key|access_?token)\b\s*[=:]\s*[\"']?[^\s\"']{8,}",
    ),
}
_COMPILED = [(name, hints, re.compile(p)) for name, (hints, p) in _PATTERNS.items()]


def find_secret(text: str) -> str | None:
    low = text.casefold()
    return next((name for name, hints, p in _COMPILED if any(h in low for h in hints) and p.search(text)), None)
