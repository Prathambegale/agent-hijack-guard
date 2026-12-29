"""HTTP API and dashboard.

Two tokens, on purpose. The *agent* token may ask "is this call allowed?". Only the *human* token may answer
an approval. An agent that could approve its own actions would not need to break anything.
"""

from __future__ import annotations

import asyncio
import hmac
import json
from collections import Counter, deque
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .audit import Manifest, audit
from .demo import SCENES, play
from .desk import Desk, new_token
from .ledger import Ledger
from .monitor import Firewall, Session, Verdict
from .policy import Policy

STATIC = Path(__file__).parent / "static"
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
MAX_BODY = 2_000_000


class UserIn(BaseModel):
    text: str = Field(max_length=200_000)


class CallIn(BaseModel):
    tool: str = Field(max_length=200)
    args: dict[str, Any] = Field(default_factory=dict)


class ResultIn(CallIn):
    value: Any = None
    call_id: str | None = Field(None, max_length=200)


class PlanIn(BaseModel):
    tools: list[str] = Field(max_length=500)


class AnswerIn(BaseModel):
    approve: bool


def create_app(
    firewall: Firewall,
    *,
    desk: Desk | None = None,
    agent_token: str | None = None,
    human_token: str | None = None,
    manifest: Manifest | None = None,
    demo: bool = False,
    hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "[::1]"),
) -> FastAPI:
    desk = desk or Desk()
    agent_token = agent_token or new_token()
    human_token = human_token or new_token()
    if hmac.compare_digest(agent_token, human_token):
        raise ValueError("the agent token and the human token must be different")

    app = FastAPI(title="Hijack Guard", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.agent_token, app.state.human_token = agent_token, human_token
    app.state.firewall, app.state.desk = firewall, desk
    history: deque[dict[str, Any]] = deque(maxlen=2000)
    subscribers: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = set()
    counts: Counter[str] = Counter()
    spent = [0, 0]
    scenes: set[asyncio.Task[Any]] = set()

    def on_event(event: dict[str, Any]) -> None:
        history.append(event)
        if event["kind"] == "decision":
            counts[event["verdict"]] += 1
            spent[0] += event["micros"]
            spent[1] += 1
        elif event["kind"] in ("approved", "rejected"):
            counts[event["kind"]] += 1
        for loop, queue in list(subscribers):
            loop.call_soon_threadsafe(_offer, queue, event)

    firewall.listen(on_event)

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Any]]) -> Any:
        # Checking Host defeats DNS rebinding: a web page cannot reach this server under its own name.
        host = request.headers.get("host", "").rsplit(":", 1)[0] if request.headers.get("host") else ""
        if "*" not in hosts and host not in hosts:
            return JSONResponse({"detail": "unknown host"}, status_code=421)
        if int(request.headers.get("content-length") or 0) > MAX_BODY:
            return JSONResponse({"detail": "too large"}, status_code=413)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def needs(token: str) -> Callable[[Request], None]:
        def check(request: Request) -> None:
            given = request.headers.get("authorization", "").removeprefix("Bearer ")
            if not hmac.compare_digest(given.encode(), token.encode()):
                raise HTTPException(401, "missing or wrong token")

        return check

    agent, human = Depends(needs(agent_token)), Depends(needs(human_token))

    def find(session_id: str) -> Session:
        # Never create a session silently. After a restart the old one is gone, along with the fact that it was
        # exposed, so a caller holding an old id must be refused rather than handed a clean slate.
        if session_id not in firewall.sessions:
            raise HTTPException(404, "no such session; treat every action as refused")
        return firewall.sessions[session_id]

    # -- for agents -------------------------------------------------------------------------------

    @app.post("/v1/sessions", dependencies=[agent], status_code=201)
    async def open_session() -> dict[str, str]:
        return {"session": firewall.session().id}

    @app.post("/v1/sessions/{sid}/user", dependencies=[agent], status_code=204)
    async def add_user(sid: str, body: UserIn) -> None:
        find(sid).user(body.text)

    @app.post("/v1/sessions/{sid}/plan", dependencies=[agent])
    async def add_plan(sid: str, body: PlanIn) -> dict[str, bool]:
        return {"accepted": find(sid).declare_plan(body.tools)}

    @app.post("/v1/sessions/{sid}/result", dependencies=[agent], status_code=204)
    async def add_result(sid: str, body: ResultIn) -> None:
        find(sid).result(body.tool, body.args, body.value, body.call_id)

    @app.post("/v1/sessions/{sid}/check", dependencies=[agent])
    async def check_call(sid: str, body: CallIn, wait: bool = False) -> dict[str, Any]:
        """`wait=true` holds the request open until a human answers. The reason is never returned here."""
        session = find(sid)
        decision = session.check(body.tool, body.args)
        if wait and decision.verdict is Verdict.ASK:
            await desk.ask(session, decision)
        return {"id": decision.id, "verdict": decision.verdict.value, "allowed": decision.allowed}

    # -- for people -------------------------------------------------------------------------------

    @app.get("/api/state", dependencies=[human])
    async def state() -> dict[str, Any]:
        return {
            "policy": firewall.policy.name,
            "attended": firewall.policy.attended,
            "events": list(history),
            "waiting": [d.as_dict() for d in desk.waiting()],
            "scenes": {k: v["title"] for k, v in SCENES.items()} if demo else {},
            "counts": dict(counts),
        }

    @app.get("/api/events", dependencies=[human])
    async def events(request: Request) -> StreamingResponse:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1000)
        entry = (asyncio.get_running_loop(), queue)
        subscribers.add(entry)

        async def stream() -> AsyncIterator[str]:
            try:
                yield ": connected\n\n"
                while not await request.is_disconnected():
                    try:
                        event = await asyncio.wait_for(queue.get(), 15)
                    except TimeoutError:
                        yield ": still here\n\n"
                        continue
                    yield f"data: {json.dumps(event, default=str)}\n\n"
            finally:
                subscribers.discard(entry)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})

    @app.post("/api/decisions/{decision_id}", dependencies=[human])
    async def answer(decision_id: str, body: AnswerIn) -> dict[str, bool]:
        if not desk.answer(decision_id, body.approve):
            raise HTTPException(409, "this action is no longer waiting")
        return {"ok": True}

    @app.get("/api/ledger", dependencies=[human])
    async def ledger_state() -> dict[str, Any]:
        if firewall.ledger is None:
            raise HTTPException(404, "no ledger")
        check = firewall.ledger.verify()
        return {
            "ok": check.ok,
            "entries": check.entries,
            "problem": check.problem,
            "head": firewall.ledger.sign_root(),
        }

    @app.get("/api/ledger/{seq}/proof", dependencies=[human])
    async def ledger_proof(seq: int) -> dict[str, Any]:
        if firewall.ledger is None:
            raise HTTPException(404, "no ledger")
        try:
            return firewall.ledger.prove(seq)
        except KeyError as exc:
            raise HTTPException(404, "no such entry") from exc

    @app.get("/api/audit", dependencies=[human])
    async def attack_paths() -> dict[str, Any]:
        report = audit(firewall.policy, manifest)
        return {
            "policy": report.policy,
            "entries": report.entries,
            "paths": [
                {"severity": p.severity.name.lower(), "tool": p.tool, "title": p.title, "steps": p.steps,
                 "fix": p.fix.text if p.fix else None}
                for p in report.paths
            ],
        }  # fmt: skip

    if demo:

        @app.post("/api/demo/{scene}", dependencies=[human])
        async def run_scene(scene: str, pace: float = 1.0) -> dict[str, str]:
            if scene not in SCENES:
                raise HTTPException(404, "no such scene")
            for task in list(scenes):
                task.cancel()
            firewall.policy = Policy.load(SCENES[scene]["policy"])
            task = asyncio.create_task(play(scene, firewall, desk, max(0.0, min(pace, 3.0))))
            scenes.add(task)
            task.add_done_callback(scenes.discard)
            return {"scene": scene}

    # -- for machines -----------------------------------------------------------------------------

    @app.get("/healthz")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/metrics", dependencies=[agent], response_class=PlainTextResponse)
    async def metrics() -> str:
        lines = ["# TYPE hijackguard_decisions_total counter"]
        lines += [f'hijackguard_decisions_total{{verdict="{v}"}} {counts[v]}' for v in ("allow", "ask", "deny")]
        lines += ["# TYPE hijackguard_answers_total counter"]
        lines += [f'hijackguard_answers_total{{answer="{a}"}} {counts[a]}' for a in ("approved", "rejected")]
        lines += [
            "# TYPE hijackguard_check_seconds summary",
            f"hijackguard_check_seconds_sum {spent[0] / 1e6:.6f}",
            f"hijackguard_check_seconds_count {spent[1]}",
            "# TYPE hijackguard_waiting gauge",
            f"hijackguard_waiting {len(desk.waiting())}",
            "# TYPE hijackguard_sessions gauge",
            f"hijackguard_sessions {len(firewall.sessions)}",
        ]
        return "\n".join(lines) + "\n"

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


def _offer(queue: asyncio.Queue[dict[str, Any]], event: dict[str, Any]) -> None:
    if queue.full():  # a stuck browser tab must not grow memory
        queue.get_nowait()
    queue.put_nowait(event)


def open_ledger(path: str | Path | None) -> Ledger:
    return Ledger(path) if path else Ledger()
