"""Trust levels and labels.

Every value that enters an agent's context carries a label with two halves:

* **trust**: who could have written this value?
* **tags**:  what kind of data is it (``private``, ``secret``...)?
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Trust(IntEnum):
    """Higher means more authority to steer an action."""

    UNTRUSTED = 0  # a third party could have written it: web page, inbound email, bill, review
    UNATTRIBUTED = 1  # we cannot find where the model got it from
    TRUSTED = 2  # a system the user controls wrote it: own contacts, own standing orders
    USER = 3  # the user typed it, or a human approved it

    @classmethod
    def parse(cls, value: str | Trust) -> Trust:
        if isinstance(value, Trust):
            return value
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown trust level {value!r}; use user, trusted or untrusted") from exc


@dataclass(frozen=True, slots=True)
class Label:
    trust: Trust = Trust.UNTRUSTED
    tags: frozenset[str] = field(default_factory=frozenset)

    def lowered_to(self, trust: Trust) -> Label:
        """Trust may only go down. There is deliberately no method that raises it."""
        return Label(min(self.trust, trust), self.tags)
