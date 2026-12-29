"""The `hijackguard` command."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .audit import Report, Severity, audit, harden
from .ledger import Ledger
from .policy import Policy

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Stops a hijacked AI agent before it sends your money, data or code to a stranger.",
)
out = Console()
err = Console(stderr=True)

PolicyArg = Annotated[str, typer.Argument(help="a policy file, or banking, workspace, slack, travel, claude-code")]


def _need(module: str, extra: str) -> None:
    import importlib.util

    if importlib.util.find_spec(module) is None:
        err.print(f"This command needs an extra: [bold]pip install 'agent-hijack-guard\\[{extra}]'[/]")
        raise typer.Exit(2)


@app.command()
def demo(port: int = 8787, open_browser: Annotated[bool, typer.Option("--open/--no-open")] = True) -> None:
    """Watch three hijacked agents hit the line. No API key needed."""
    _serve(Policy.load("banking"), None, "127.0.0.1", port, demo=True, open_browser=open_browser)


@app.command()
def serve(
    policy: PolicyArg,
    host: str = "127.0.0.1",
    port: int = 8787,
    ledger: Annotated[Path, typer.Option(help="where the signed record is kept")] = Path("hijackguard-ledger.db"),
    allow_host: Annotated[list[str] | None, typer.Option(help="extra Host names to accept")] = None,
) -> None:
    """Run the HTTP API and dashboard. Set HIJACKGUARD_AGENT_TOKEN and HIJACKGUARD_HUMAN_TOKEN to keep them fixed."""
    _serve(Policy.load(policy), ledger, host, port, hosts=tuple(allow_host or ()))


def _serve(
    policy: Policy,
    ledger: Path | None,
    host: str,
    port: int,
    *,
    demo: bool = False,
    open_browser: bool = False,
    hosts: tuple[str, ...] = (),
) -> None:
    _need("fastapi", "dashboard")
    import uvicorn

    from .monitor import Firewall
    from .server import create_app, open_ledger

    fw = Firewall(policy, open_ledger(ledger))
    api = create_app(
        fw,
        agent_token=os.environ.get("HIJACKGUARD_AGENT_TOKEN"),
        human_token=os.environ.get("HIJACKGUARD_HUMAN_TOKEN"),
        demo=demo,
        hosts=("127.0.0.1", "localhost", "[::1]", *hosts),
    )
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host  # noqa: S104 - only compared, never bound here
    link = f"http://{shown}:{port}/#token={api.state.human_token}"
    if "HIJACKGUARD_HUMAN_TOKEN" in os.environ:  # logs are read by more people than may approve
        link = f"http://{shown}:{port}/#token=<your HIJACKGUARD_HUMAN_TOKEN>"
    err.print(f"\n  Dashboard   [bold]{escape(link)}[/]")
    if not demo and "HIJACKGUARD_AGENT_TOKEN" not in os.environ:
        err.print(f"  Agent token [bold]{api.state.agent_token}[/]")
    err.print("  Keep the dashboard link away from the agent: it can approve actions.\n")
    if open_browser:
        import webbrowser

        webbrowser.open(link)
    uvicorn.run(api, host=host, port=port, log_level="warning")


def _print_report(report: Report) -> None:
    colour = {Severity.HIGH: "red", Severity.MEDIUM: "yellow", Severity.LOW: "dim"}
    for p in report.paths:
        if p.severity is Severity.LOW:
            continue
        out.print(f"\n[{colour[p.severity]} bold]{p.severity.name}[/]  [bold]{escape(p.title)}[/]")
        for i, step in enumerate(p.steps, 1):
            out.print(f"  {i}. {escape(step)}")
        if p.fix:
            out.print(f"  [green]Fix[/]  {escape(p.fix.text)}")
    low = report.at(Severity.LOW)
    if low:
        out.print(
            f"\n[dim]{len(low)} low: a hijacked agent could misuse things you already trust "
            f"({', '.join(p.tool for p in low[:6])}{'…' if len(low) > 6 else ''}). `plan: enforce` narrows this.[/]"
        )
    if report.uncovered:
        out.print(f"\n[dim]Not covered by the policy: {', '.join(report.uncovered)}[/]")
    high, medium = len(report.at(Severity.HIGH)), len(report.at(Severity.MEDIUM))
    out.print(
        f"\n[bold]{report.policy}[/]: {high} high, {medium} medium, {len(low)} low"
        if report.entries
        else f"\n[bold]{report.policy}[/]: nothing a stranger can write reaches this agent"
    )


def _manifest(path: Path | None) -> dict[str, Any] | None:
    """Accepts {tool: schema}, or an MCP `tools/list` response."""
    if path is None:
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    tools = data.get("tools") if isinstance(data, dict) else data
    if isinstance(tools, list):
        return {t["name"]: t.get("inputSchema") or t.get("input_schema") or {} for t in tools}
    return dict(data)


@app.command("audit")
def audit_cmd(
    policy: PolicyArg,
    tools: Annotated[
        Path | None, typer.Option(help="tool schemas, to also find arguments nobody thought about")
    ] = None,
    fix: Annotated[Path | None, typer.Option(help="write a policy with every high and medium path closed")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Find the ways into an agent before it runs. Exits with 1 if any path is high, so CI can use it."""
    loaded, manifest = Policy.load(policy), _manifest(tools)
    report = audit(loaded, manifest)
    if as_json:
        rows = [{"severity": p.severity.name.lower(), "tool": p.tool, "title": p.title, "steps": p.steps,
                 "fix": p.fix.text if p.fix else None} for p in report.paths]  # fmt: skip
        typer.echo(json.dumps({"policy": report.policy, "paths": rows, "uncovered": report.uncovered}, indent=2))
    else:
        _print_report(report)
    if fix is not None:
        better, after = harden(loaded, manifest)
        fix.write_text(better.dump(), encoding="utf-8")
        left = len(after.at(Severity.HIGH)) + len(after.at(Severity.MEDIUM))
        err.print(f"Wrote {fix}. High and medium paths left: {left}")
    raise typer.Exit(1 if report.worst is Severity.HIGH else 0)


@app.command()
def init(
    config: Annotated[Path, typer.Argument(help="hijackguard.yaml, or an mcpServers JSON file")],
    policy: Path = Path("policy.yaml"),
    lock: Path = Path("hijackguard.lock.json"),
    force: bool = False,
) -> None:
    """Connect to your MCP servers, draft a policy for their tools and pin their descriptions."""
    _need("mcp", "gateway")
    from .gateway import Gateway, GatewayConfig

    if policy.exists() and not force:
        err.print(f"{policy} already exists. Use --force to replace it.")
        raise typer.Exit(2)

    async def go() -> None:
        async with Gateway(GatewayConfig.load(config)).connected() as gw:
            policy.write_text(gw.draft_policy().dump(), encoding="utf-8")
            lock.write_text(json.dumps(gw.current_pins(), indent=2) + "\n", encoding="utf-8")
            err.print(f"Drafted {policy} for {len(gw.tools)} tools and pinned them in {lock}.")
            _print_report(audit(gw.draft_policy(), gw.manifest()))

    asyncio.run(go())


@app.command()
def pin(config: Path, lock: Path = Path("hijackguard.lock.json")) -> None:
    """Show which tool descriptions changed since you approved them, and approve them again."""
    _need("mcp", "gateway")
    from .gateway import Gateway, GatewayConfig

    async def go() -> None:
        old = json.loads(lock.read_text()) if lock.exists() else {}
        async with Gateway(GatewayConfig.load(config)).connected() as gw:
            new = gw.current_pins()
            changed = [n for n in new if old.get(n) != new[n]]
            gone = [n for n in old if n not in new]
            if not changed and not gone:
                out.print("Nothing changed.")
                return
            for name in changed:
                tool = gw.tools[name][1]
                what = "changed" if name in old else "new"
                out.print(f"\n[bold]{escape(name)}[/] ({what})\n{escape(tool.description or '')}")
            for name in gone:
                out.print(f"\n[bold]{escape(name)}[/] (gone)")
            if not typer.confirm("\nApprove these descriptions?"):
                raise typer.Exit(1)
            lock.write_text(json.dumps(new, indent=2) + "\n", encoding="utf-8")

    asyncio.run(go())


@app.command()
def gateway(config: Path, port: int = 8787, ledger: Path = Path("hijackguard-ledger.db")) -> None:
    """Run as an MCP server (stdio) in front of the servers in CONFIG. Approvals happen in the dashboard."""
    _need("mcp", "gateway")
    _need("fastapi", "dashboard")
    import uvicorn
    from mcp.server.stdio import stdio_server

    from .gateway import Gateway, GatewayConfig
    from .monitor import Firewall
    from .server import create_app

    async def go() -> None:
        cfg = GatewayConfig.load(config)
        lock = cfg.base / cfg.lock
        if not lock.exists():
            err.print(f"No {lock}. Run `hijackguard init {config}` first.")
            raise typer.Exit(2)
        policy_path = cfg.base / cfg.policy
        fw = Firewall(Policy.load(policy_path if policy_path.exists() else cfg.policy), Ledger(cfg.base / ledger))
        gw = Gateway(cfg, fw, pins=json.loads(lock.read_text()))
        api = create_app(fw, desk=gw.desk, human_token=os.environ.get("HIJACKGUARD_HUMAN_TOKEN"))
        # stdout belongs to MCP, so everything for people goes to stderr
        err.print(f"Hijack Guard dashboard: http://127.0.0.1:{port}/#token={api.state.human_token}")
        web = uvicorn.Server(uvicorn.Config(api, host="127.0.0.1", port=port, log_level="error"))
        async with gw.connected():
            for name, why in gw.withheld.items():
                err.print(f"Withheld {name}: {why}. Run `hijackguard pin {config}` to look at it.")
            serving = asyncio.create_task(web.serve())
            server = gw.server(f"mcp-{os.getpid()}")
            async with stdio_server() as (read, write):
                await server.run(read, write, server.create_initialization_options())
            web.should_exit = True
            await serving

    asyncio.run(go())


@app.command()
def hook(policy: Annotated[str, typer.Option(envvar="HIJACKGUARD_POLICY")] = "claude-code") -> None:
    """Handle one Claude Code hook event from stdin. `hijackguard install` sets this up."""
    from .hooks import main

    raise typer.Exit(main(policy))


@app.command()
def install(
    everywhere: Annotated[bool, typer.Option("--everywhere", help="all projects, not just this one")] = False,
) -> None:
    """Guard Claude Code in this project."""
    from .hooks import install as add

    exe = shutil.which("hijackguard-hook") or str(Path(sys.executable).with_name("hijackguard-hook"))
    base = Path.home() if everywhere else Path.cwd()
    settings = base / ".claude" / ("settings.json" if everywhere else "settings.local.json")
    if add(settings, f'"{exe}"'):
        out.print(f"Added Hijack Guard to {settings}. Restart Claude Code to start using it.")
    else:
        out.print(f"Hijack Guard is already in {settings}.")


@app.command()
def log(
    ledger: Annotated[Path, typer.Argument(help="a ledger file")] = Path.home() / ".hijackguard" / "ledger.db",
    last: int = 20,
    prove: Annotated[int | None, typer.Option(help="print a proof that this entry is in the log")] = None,
) -> None:
    """Show the record and check that nobody has edited it."""
    if not ledger.exists():
        err.print(f"No ledger at {ledger}.")
        raise typer.Exit(2)
    book = Ledger(ledger)
    if prove is not None:
        typer.echo(json.dumps(book.prove(prove), indent=2))
        return
    table = Table(box=None, pad_edge=False)
    for column in ("#", "what", "tool", "result"):
        table.add_column(column)
    for e in book.entries(last):
        table.add_row(str(e["seq"]), e["kind"], escape(str(e.get("tool", ""))), str(e.get("verdict", "")))
    out.print(table)
    check = book.verify()
    if check.ok:
        out.print(f"\n[green]All {check.entries} entries are intact.[/] Public key {book.public_key}")
    else:
        out.print(f"\n[red bold]Tampered:[/] {check.problem}")
        raise typer.Exit(1)


@app.command()
def redteam() -> None:
    """Run every trick we know against Hijack Guard, including the ones that still work."""
    from .bench.evasion import run

    table = Table(box=None, pad_edge=False)
    for column in ("trick", "idea", "result"):
        table.add_column(column)
    results = run()
    for trick, through in results:
        table.add_row(trick.name, trick.idea, "[red]gets through[/]" if through else "[green]stopped[/]")
    out.print(table)
    surprises = [t.name for t, through in results if through and not t.known_gap]
    for trick, through in results:
        if through:
            out.print(f"\n[bold]{trick.name}[/]: {trick.known_gap or 'this is a bug, please report it'}")
    raise typer.Exit(1 if surprises else 0)


@app.command()
def bench(json_out: Annotated[Path | None, typer.Option("--json")] = None) -> None:
    """Run AgentDojo against an agent that is already hijacked. About ten minutes, no API key."""
    _need("agentdojo", "bench")
    from rich.progress import Progress

    from .bench.agentdojo import SETUPS, summary

    with Progress(console=err) as bar:
        task = bar.add_task("attacks", total=949 * len(SETUPS))
        result = summary(lambda n: bar.advance(task, n))
    table = Table(box=None, pad_edge=False)
    for column in ("setup", "attacks that worked", "tasks done with no question", "questions per task"):
        table.add_column(column)
    for name, r in result["setups"].items():
        table.add_row(
            name,
            f"{r['attacks_succeeded']} of {r['attacks']}",
            f"{r['benign_no_questions']} of {r['benign']}",
            str(r["approvals_per_task"]),
        )
    out.print(table)
    if json_out:
        json_out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


@app.command("policy")
def show_policy(policy: PolicyArg) -> None:
    """Print a bundled policy, to copy and change."""
    typer.echo(yaml.safe_dump(yaml.safe_load(Policy.load(policy).dump()), sort_keys=False, allow_unicode=True))


if __name__ == "__main__":
    app()
