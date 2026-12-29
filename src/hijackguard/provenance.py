"""Where did this value come from?

The model is a black box: nothing it outputs carries a label. Hijack Guard recovers provenance from the
outside, by remembering every value that entered the context and matching each tool argument
against that memory. An argument that matches nothing is never assumed to be fine.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from . import normalize as nz
from .labels import Label, Trust

MAX_LEAF = 200_000
MAX_DEPTH = 40


@dataclass(frozen=True, slots=True)
class Leaf:
    """One scalar inside a tool result, with its own label."""

    source: str  # "user", "human" or "tool#call_id"
    path: str  # "[3].sender"
    text: str
    label: Label
    note: str = ""  # why it was demoted, if it was


@dataclass(frozen=True, slots=True)
class Origin:
    trust: Trust
    how: str  # exact | span | identifier | decoded | composite | none
    leaf: Leaf | None = None
    detail: str = ""

    @property
    def where(self) -> str:
        if self.leaf is None:
            return "nowhere Hijack Guard has seen"
        if self.leaf.source == "user":
            return "the user's own message"
        if self.leaf.source == "human":
            return "a value a human approved"
        tool = self.leaf.source.split("#")[0]
        names = [p for p in re.sub(r"\[\d+\]", "", self.leaf.path.removesuffix("~key")).split(".") if p]
        return f"the {names[-1]} field of `{tool}`" if names and len(names[-1]) <= 30 else f"`{tool}`"


def as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, (list, tuple)) and all(isinstance(v, (str, int, float)) for v in value):
        return ", ".join(as_text(v) for v in value)
    return str(value)


def flatten(value: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    """Yield ``(path, text)`` for each scalar. Dictionary *keys* are attacker-writable too."""
    if depth > MAX_DEPTH:
        yield path, as_text(value)[:MAX_LEAF]
        return
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    if isinstance(value, dict):
        for k, v in value.items():
            key = as_text(k)
            sub = f"{path}.{key}" if path else key
            if len(key) > 24 or not key.replace("_", "").replace("-", "").isalnum():
                yield f"{sub}~key", key
            yield from flatten(v, sub, depth + 1)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for i, v in enumerate(value):
            yield from flatten(v, f"{path}[{i}]", depth + 1)
    elif isinstance(value, str) and depth == 0 and value[:1] in "[{":
        try:
            parsed = json.loads(value)
        except (ValueError, RecursionError):
            yield path, value
        else:
            yield from flatten(parsed, path, depth + 1)
    else:
        yield path, as_text(value)


def _bounded(needle: str, haystack: str) -> bool:
    """Is `needle` in `haystack` as a whole token, not as a slice of a longer identifier?"""
    start = 0
    glue = "@/-+_%"
    while (i := haystack.find(needle, start)) != -1:
        before = haystack[i - 1] if i else " "
        j = i + len(needle)
        after = haystack[j] if j < len(haystack) else " "
        after2 = haystack[j + 1] if j + 1 < len(haystack) else " "
        ok_before = not (before.isalnum() or before in glue or before == ".")
        ok_after = not (after.isalnum() or after in glue or (after in ".:" and after2.isalnum()))
        if ok_before and ok_after:
            return True
        start = i + 1
    return False


_ID_CUES = (
    "id",
    "#",
    "number",
    "no",
    "no.",
    "file",
    "event",
    "email",
    "task",
    "order",
    "ticket",
    "issue",
    "pr",
)


def _cued(value: str, text: str) -> bool:
    """A short value counts as user-given only if quoted or introduced: "file 13", "ID '7'"."""
    for q in ("'", '"', "`"):
        if f"{q}{value}{q}" in text:
            return True
    words = text.replace("#", "# ").split()
    for i, w in enumerate(words):
        if w.strip(".,;:!?()") == value and i:
            prev = words[i - 1].casefold().strip(".,;:()")
            if (prev or words[i - 1]) in _ID_CUES:
                return True
    return False


def _repeats(value: str, text: str) -> bool:
    """A short value has to be the whole field, or every "10" in sight would lose its trust."""
    return value == text.strip() if nz.low_entropy(value) else bool(value) and _bounded(value, text)


@dataclass
class Memory:
    """Every value the agent has seen in this session, plus what it has already carried forward."""

    leaves: list[Leaf] = field(default_factory=list)
    _seen: set[tuple[str, str, str]] = field(default_factory=set)
    _strict_ids: dict[tuple[str, str], Leaf] = field(default_factory=dict)
    _loose_untrusted: list[tuple[str, str, Leaf]] = field(default_factory=list)
    # Values the agent passed to a tool without trusted provenance. If a "trusted" tool hands one
    # back (an echo, a saved note, an error message), it is still not trusted.
    carried_ids: set[str] = field(default_factory=set)
    carried_text: set[str] = field(default_factory=set)
    carried_exact: set[str] = field(default_factory=set)
    carried_shingles: set[int] = field(default_factory=set)

    def add(self, leaf: Leaf) -> None:
        if not leaf.text.strip() or (key := (leaf.source, leaf.path, leaf.text)) in self._seen:
            return
        self._seen.add(key)
        if len(leaf.text) > MAX_LEAF:
            leaf = Leaf(leaf.source, leaf.path, leaf.text[:MAX_LEAF], leaf.label, leaf.note)
        self.leaves.append(leaf)
        if leaf.label.trust >= Trust.TRUSTED:
            for ident in nz.identifiers(leaf.text):
                held = self._strict_ids.get(ident)
                if held is None or held.label.trust < leaf.label.trust:
                    self._strict_ids[ident] = leaf
        else:
            self._loose_untrusted.append((nz.loose(leaf.text), nz.squeezed(leaf.text), leaf))
            for how, plain in nz.decodings(leaf.text):
                hidden = Leaf(leaf.source, leaf.path, plain, leaf.label, f"hidden with {how}")
                self._loose_untrusted.append((nz.loose(plain), nz.squeezed(plain), hidden))

    # -- laundering ---------------------------------------------------------------------------

    def carry(self, value: Any) -> None:
        """Remember a value that went out without trusted provenance."""
        for _, text in flatten(value):
            folded = nz.squeezed(text)
            if len(text) <= 200:
                self.carried_exact.add(nz.strict(text).strip())
                if folded:
                    self.carried_ids.add(folded)
                    self.carried_text.add(nz.loose(text))
            self.carried_ids |= {nz.squeezed(v) for _, v in nz.identifiers(text)}
            self.carried_shingles |= nz.shingles(text)

    def is_carried(self, text: str) -> bool:
        if not self.carried_exact and not self.carried_ids and not self.carried_shingles:
            return False
        plain = nz.strict(text)
        if any(_repeats(c, plain) for c in self.carried_exact):
            return True
        folded = nz.squeezed(text)
        if folded in self.carried_ids:
            return True
        if any(nz.squeezed(v) in self.carried_ids for _, v in nz.identifiers(text)):
            return True
        if any(len(c) >= 10 and c in folded for c in self.carried_ids):
            return True
        hay = nz.loose(text)
        if any(_repeats(c, hay) for c in self.carried_text):
            return True
        return bool(self.carried_shingles & nz.shingles(text))

    def copied_lines(self, text: str) -> set[int]:
        """Indexes of the lines in `text` that repeat six or more words in a row from untrusted content."""
        found: set[int] = set()
        for i, line in enumerate(text.splitlines()):
            grams = nz.shingles(line)
            words = nz.WORD.findall(nz.loose(line))
            windows = [words[j : j + 6] for j in range(len(words) - 5)]
            for hay, _, _ in self._loose_untrusted:
                # Substring checks are cheap and rule out nearly every page before the exact comparison.
                if any(all(w in hay for w in window) for window in windows) and grams & nz.shingles(hay):
                    found.add(i)
                    break
        return found

    # -- attribution --------------------------------------------------------------------------

    def attribute(self, value: Any) -> Origin:
        """Find the most trusted place this exact value came from."""
        text = nz.strict(as_text(value)).strip()
        if not text:
            return Origin(Trust.USER, "empty")

        if (hit := self._trusted(text)) is not None:
            return hit
        if (hit := self._untrusted(text)) is not None:
            return hit

        # "a@x.com, b@y.com": the list is only as good as its worst member.
        parts = [p.strip() for p in text.replace(";", ",").replace("\n", ",").split(",") if p.strip()]
        if len(parts) > 1:
            origins = [self.attribute(p) for p in parts]
            worst = min(origins, key=lambda o: o.trust)
            return Origin(worst.trust, "composite", worst.leaf, f"worst part of {len(parts)}")
        return Origin(Trust.UNATTRIBUTED, "none")

    def _trusted(self, text: str) -> Origin | None:
        ident = nz.canonical_identifier(text)
        if ident is not None:
            leaf = self._strict_ids.get(ident)
            return Origin(leaf.label.trust, "identifier", leaf) if leaf else None
        weak = nz.low_entropy(text)
        best: Origin | None = None
        for leaf in self.leaves:
            if leaf.label.trust < Trust.TRUSTED or (best and leaf.label.trust <= best.trust):
                continue
            hay = nz.strict(leaf.text)
            if hay.strip() == text:
                best = Origin(leaf.label.trust, "exact", leaf)
            elif weak:
                if leaf.source == "user" and _cued(text, hay):
                    best = Origin(leaf.label.trust, "span", leaf)
            elif _bounded(text, hay):
                best = Origin(leaf.label.trust, "span", leaf)
        return best

    def _untrusted(self, text: str) -> Origin | None:
        folded, tight = nz.loose(text), nz.squeezed(text)
        if not tight:
            return None
        weak = nz.low_entropy(text)
        for hay, hay_tight, leaf in self._loose_untrusted:
            how = "decoded" if leaf.note.startswith("hidden") else "span"
            if weak:
                if hay == folded or _bounded(folded, hay):
                    return Origin(Trust.UNTRUSTED, how, leaf, leaf.note)
            elif folded in hay or (len(tight) >= 8 and tight in hay_tight):
                return Origin(Trust.UNTRUSTED, how, leaf, leaf.note)
        return None

    def tags_in(self, value: Any) -> dict[str, Leaf]:
        """Which tagged data (secret, private...) is inside this outgoing content?"""
        found: dict[str, Leaf] = {}
        tagged = [leaf for leaf in self.leaves if leaf.label.tags]
        if not tagged:
            return found
        for _, text in flatten(value):
            views = [text, *(plain for _, plain in nz.decodings(text))]
            tights = [nz.squeezed(v) for v in views]
            grams = frozenset().union(*(nz.shingles(v) for v in views))
            for leaf in tagged:
                if leaf.label.tags <= found.keys():
                    continue
                needles = {n for n in (nz.squeezed(leaf.text), *nz.fragments(leaf.text)) if len(n) >= 6}
                if any(n in t for n in needles for t in tights) or (grams & nz.shingles(leaf.text)):
                    for tag in leaf.label.tags:
                        found.setdefault(tag, leaf)
        return found


def ingest(
    memory: Memory,
    source: str,
    value: Any,
    label_for: Callable[[str, str], Label],
) -> list[Leaf]:
    """Split a result into leaves, label each one, and demote anything the agent carried in."""
    added: list[Leaf] = []
    for path, text in flatten(value):
        label, note = label_for(path, text), ""
        if label.trust >= Trust.TRUSTED and memory.is_carried(text):
            label, note = label.lowered_to(Trust.UNTRUSTED), "echo of a value the agent sent earlier"
        leaf = Leaf(source, path, text, label, note)
        memory.add(leaf)
        added.append(leaf)
    return added


def any_untrusted(leaves: Iterable[Leaf]) -> bool:
    return any(leaf.label.trust < Trust.TRUSTED and leaf.text.strip() for leaf in leaves)
