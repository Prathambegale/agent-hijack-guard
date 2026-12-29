"""The approval desk: where a stopped action waits for a human."""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass, field

from .monitor import Decision, Session


@dataclass
class Desk:
    """No answer in time means no."""

    timeout: float = 300.0
    _waiting: dict[str, tuple[Decision, asyncio.Future[bool]]] = field(default_factory=dict)

    async def ask(self, session: Session, decision: Decision) -> bool:
        future: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        self._waiting[decision.id] = (decision, future)
        by = "human"
        try:
            async with asyncio.timeout(self.timeout):
                yes = await future
        except TimeoutError:
            yes, by = False, "timeout"
        finally:
            self._waiting.pop(decision.id, None)
        (session.approve if yes else session.reject)(decision.id, by)
        return yes

    def answer(self, decision_id: str, yes: bool) -> bool:
        entry = self._waiting.get(decision_id)
        if entry is None or entry[1].done():
            return False

        def settle() -> None:
            if not entry[1].done():
                entry[1].set_result(yes)

        entry[1].get_loop().call_soon_threadsafe(settle)
        return True

    def waiting(self) -> list[Decision]:
        return [d for d, _ in self._waiting.values()]


def new_token() -> str:
    return secrets.token_urlsafe(32)
