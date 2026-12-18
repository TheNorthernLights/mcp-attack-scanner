"""Command-line entrypoint for mcp-attack-scanner.

`list-tools` and `call-tool` are discovery/debug helpers; `scan` runs every
implemented attack module against the target and renders one combined report.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import click

from . import __version__
from .client import DEFAULT_CONNECT_TIMEOUT, MCPClient, TargetConfig, Transport
from .reporting import (
    Outcome,
    ScanReport,
    render_human,
    render_json,
    render_tools_human,
    render_tools_json,
)
from .scanner import (  # ATTACK_MODULES re-exported for v0.1 importers
    ATTACK_MODULES,  # noqa: F401
    TargetUnreachable,
    discover_tools,
    friendly_connect_error,
    run_scan,
    target_label,
    unwrap,
)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="mcp-attack-scanner")
@click.option(
    "-v", "--verbose",
    is_flag=True,
    default=False,
    help="Show the target server's own stderr output. Off by default so a "
         "chatty server does not obscure the scanner's findings.",
)
@click.pass_context
def main(ctx: click.Context, verbose: bool) -> None:
    """Dynamic security testing for MCP (Model Context Protocol) servers.

    Executes attacks end-to-end against a live MCP server (tool-chaining
    exfiltration, permission escalation, prompt injection via tool output)
    rather than statically scanning tool descriptions. Findings are reported
    only when the attack actually succeeded against the running target.
    """
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = verbose


def _target_options(f, *, arg_flag: str = "--arg"):
    """Shared options describing how to reach the target MCP server.

    `arg_flag` names the repeatable option carrying the stdio subprocess
    arguments; it defaults to ``--arg`` but is overridable so a command that
    needs ``--arg`` for its own purpose (e.g. ``call-tool``) can move the
    subprocess args onto ``--server-arg``.
    """
    f = click.option(
        "--transport",
        type=click.Choice([t.value for t in Transport]),
        default=Transport.STDIO.value,
        show_default=True,
        help="Transport used to reach the target MCP server.",
    )(f)
    f = click.option(
        "--command",
        default=None,
        metavar="EXECUTABLE",
        help="[stdio] Executable to spawn as the target MCP server.",
    )(f)
    f = click.option(
        arg_flag,
        "args",
        multiple=True,
        metavar="ARG",
        help=f"[stdio] Argument to pass to --command "
             f"(repeat {arg_flag} once per argument).",
    )(f)
    f = click.option(
        "--url",
        default=None,
        metavar="URL",
        help="[http] Streamable-HTTP endpoint of the target server "
             "(e.g. http://localhost:8081/mcp).",
    )(f)
    f = click.option(
        "--header",
        "headers",
        multiple=True,
        metavar="'NAME: VALUE'",
        help="[http] Custom HTTP header to send with every request, e.g. "
             "--header 'Authorization: Bearer <token>' (repeat once per "
             "header). Only valid with --transport http.",
    )(f)
    f = click.option(
        "--connect-timeout",
        type=click.FloatRange(min=0.1),
        default=DEFAULT_CONNECT_TIMEOUT,
        show_default=True,
        metavar="SECONDS",
        help="How long to wait for the target's MCP initialize handshake.",
    )(f)
    return f


def _target_options_server_arg(f):
    """Target options with the subprocess args on ``--server-arg``."""
    return _target_options(f, arg_flag="--server-arg")


def _parse_headers(raw: tuple[str, ...]) -> dict[str, str]:
    """Parse repeated ``Name: Value`` strings into an HTTP headers dict.

    Splits on the first colon so header values may themselves contain colons
    (Bearer tokens, URLs). Both the name and value are stripped of surrounding
    whitespace, matching how ``Name: Value`` is written on the wire.
    """
    headers: dict[str, str] = {}
    for item in raw:
        name, sep, value = item.partition(":")
        if not sep or not name.strip():
            raise click.ClickException(
                f"invalid header format {item!r}, expected 'Name: Value'."
            )
        headers[name.strip()] = value.strip()
    return headers


def _build_config(ctx: click.Context, transport: str, command: str | None,
                  args: tuple[str, ...], url: str | None,
                  connect_timeout: float,
                  headers: tuple[str, ...] = ()) -> TargetConfig:
    """Assemble a validated TargetConfig, converting validation failures into
    clean ClickExceptions so the user sees a readable message, not a
    traceback."""
    cfg = TargetConfig(
        transport=Transport(transport),
        command=command,
        args=list(args),
        url=url,
        headers=_parse_headers(headers),
        verbose=bool(ctx.obj.get("verbose") if ctx.obj else False),
        connect_timeout=connect_timeout,
    )
    try:
        cfg.validate()
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
    return cfg


# Kept under their old private names; the logic now lives in scanner.py.
_unwrap = unwrap
_friendly_connect_error = friendly_connect_error
_target_label = target_label


@main.command(name="list-tools")
@_target_options
@click.option(
    "--output",
    type=click.Choice(["human", "json"]),
    default="human",
    show_default=True,
    help="Report format: human table or full JSON schemas.",
)
@click.pass_context
def list_tools(ctx: click.Context, transport: str, command: str | None,
               args: tuple[str, ...], url: str | None,
               connect_timeout: float, headers: tuple[str, ...],
               output: str) -> None:
    """Connect to the target and enumerate the tools it exposes."""
    cfg = _build_config(ctx, transport, command, args, url, connect_timeout,
                        headers)
    try:
        tools = asyncio.run(discover_tools(cfg))
    except Exception as exc:  # surface a clean CLI error, not a traceback
        raise click.ClickException(
            f"could not enumerate tools: {_friendly_connect_error(exc, cfg)}"
        ) from None

    label = _target_label(cfg)
    if output == "json":
        click.echo(render_tools_json(label, tools))
    else:
        click.echo(render_tools_human(label, tools))


def _parse_tool_args(pairs: tuple[str, ...]) -> dict[str, str]:
    """Parse repeated ``key=value`` strings into an arguments dict.

    Values are kept as strings; JSON typing of arguments is out of scope for
    this debug command.
    """
    arguments: dict[str, str] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise click.BadParameter(
                f"expected key=value, got {pair!r}", param_hint="--arg"
            )
        arguments[key] = value
    return arguments


async def _call_tool(cfg: TargetConfig, tool_name: str,
                     arguments: dict[str, Any]) -> Any:
    client = MCPClient(cfg)
    async with client.connect():
        available = {t.name for t in await client.list_tools()}
        if tool_name not in available:
            raise click.ClickException(
                f"target does not expose a tool named {tool_name!r}. "
                f"Available: {', '.join(sorted(available)) or '(none)'}"
            )
        return await client.call_tool(tool_name, arguments)


@main.command(name="call-tool")
@_target_options_server_arg
@click.option("--tool-name", required=True, metavar="NAME",
              help="Name of the tool to invoke on the target.")
@click.option(
    "--arg",
    "tool_args",
    multiple=True,
    metavar="KEY=VALUE",
    help="Argument to pass to the tool (repeat --arg once per argument).",
)
@click.pass_context
def call_tool(ctx: click.Context, transport: str, command: str | None,
              args: tuple[str, ...], url: str | None,
              connect_timeout: float, headers: tuple[str, ...],
              tool_name: str, tool_args: tuple[str, ...]) -> None:
    """Invoke a single tool on the target and print the raw result.

    Debug/verification helper — not part of `scan`. Because --arg carries the
    tool's own key=value arguments here, the stdio subprocess arguments move
    to --server-arg.
    """
    cfg = _build_config(ctx, transport, command, args, url, connect_timeout,
                        headers)
    arguments = _parse_tool_args(tool_args)
    try:
        result = asyncio.run(_call_tool(cfg, tool_name, arguments))
    except Exception as exc:  # surface a clean CLI error, not a traceback
        unwrapped = _unwrap(exc)
        if isinstance(unwrapped, click.ClickException):
            raise unwrapped from None
        raise click.ClickException(
            f"could not call tool {tool_name!r}: "
            f"{_friendly_connect_error(exc, cfg)}"
        ) from None

    is_error = getattr(result, "isError", None)
    click.echo(f"tool:     {tool_name}")
    click.echo(f"arguments: {arguments}")
    click.echo(f"isError:  {is_error}")
    click.echo("result:")
    # `result` is a pydantic CallToolResult; dump it verbatim as JSON.
    if hasattr(result, "model_dump_json"):
        click.echo(result.model_dump_json(indent=2))
    else:
        click.echo(repr(result))


# --------------------------------------------------------------------- scan


def _open_history(db: str | None, save: bool):
    """Open the history store, or return None (with a warning) if saving is
    off or the database cannot be opened. A broken history file must never
    stop a scan from running."""
    if not save:
        return None
    from .history import HistoryStore

    try:
        return HistoryStore(db)
    except Exception as exc:
        click.echo(f"warning: scan history disabled, could not open the "
                   f"database: {exc}", err=True)
        return None


def _scan_one(cfg: TargetConfig, *, name: str | None, store,
              label: str | None = None) -> ScanReport:
    """Scan one target, recording it in history. Raises TargetUnreachable."""
    label = label or target_label(cfg)
    scan_id = None
    if store is not None:
        try:
            scan_id = store.create(target=label, transport=cfg.transport.value,
                                   target_name=name, source="cli")
        except Exception as exc:
            click.echo(f"warning: could not save scan history: {exc}",
                       err=True)
    try:
        report = asyncio.run(run_scan(cfg, label=label))
    except TargetUnreachable as exc:
        if scan_id:
            store.fail(scan_id, str(exc))
        raise
    except Exception as exc:
        message = friendly_connect_error(exc, cfg)
        if scan_id:
            store.fail(scan_id, message)
        raise TargetUnreachable(f"scan failed: {message}") from exc
    if scan_id:
        store.complete(scan_id, report)
    return report


def _has_vulnerable(report: ScanReport) -> bool:
    return any(f.outcome is Outcome.VULNERABLE for f in report.findings)


@main.command()
@_target_options
@click.option(
    "--config", "config_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="YAML file listing targets to scan (instead of --command/--url). "
         "See README 'Config file'.",
)
@click.option(
    "--target", "target_names",
    multiple=True,
    metavar="NAME",
    help="With --config: only scan the named target (repeatable). Default: "
         "every target in the file.",
)
@click.option(
    "--output",
    type=click.Choice(["human", "json"]),
    default="human",
    show_default=True,
    help="Report format: human table or machine-readable JSON.",
)
@click.option(
    "--save/--no-save",
    default=True,
    show_default=True,
    help="Record the scan in local history (viewable with `history` and the "
         "dashboard).",
)
@click.option(
    "--db",
    type=click.Path(dir_okay=False),
    default=None,
    help="History database path. Default: $MCP_ATTACK_SCANNER_DB or "
         "~/.mcp-attack-scanner/history.db.",
)
@click.option(
    "--fail-on-findings",
    is_flag=True,
    default=False,
    help="Exit with status 1 if any confirmed vulnerability is found "
         "(useful in CI).",
)
@click.pass_context
def scan(ctx: click.Context, transport: str, command: str | None,
         args: tuple[str, ...], url: str | None, connect_timeout: float,
         headers: tuple[str, ...], config_path: str | None,
         target_names: tuple[str, ...], output: str, save: bool,
         db: str | None, fail_on_findings: bool) -> None:
    """Run every implemented attack module against one or more targets.

    Runs tool-chaining exfiltration, permission escalation, and prompt
    injection via tool output, and reports the findings from all three in one
    combined report per target.

    Scan a single target with --command/--url, or every target in a config
    file with --config.
    """
    if config_path is None:
        if target_names:
            raise click.ClickException("--target only applies with --config")
        cfg = _build_config(ctx, transport, command, args, url,
                            connect_timeout, headers)
        store = _open_history(db, save)
        try:
            report = _scan_one(cfg, name=None, store=store)
        except TargetUnreachable as exc:
            message = str(exc)
            if not message.startswith("scan failed"):
                message = f"could not connect to target: {message}"
            raise click.ClickException(message) from None
        click.echo(render_json(report) if output == "json"
                   else render_human(report))
        if fail_on_findings and _has_vulnerable(report):
            ctx.exit(1)
        return

    if command or url or args or headers:
        raise click.ClickException(
            "use either --config or --command/--url/--arg/--header, not both"
        )
    from .config import ConfigError, load_config

    try:
        targets = load_config(config_path)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from None
    if target_names:
        known = {t.name for t in targets}
        missing = [n for n in target_names if n not in known]
        if missing:
            raise click.ClickException(
                f"no target named {', '.join(map(repr, missing))} in "
                f"{config_path}. Available: {', '.join(sorted(known))}"
            )
        targets = [t for t in targets if t.name in target_names]

    verbose = bool(ctx.obj.get("verbose") if ctx.obj else False)
    store = _open_history(db, save)
    results: list[dict[str, Any]] = []
    for target in targets:
        target.config.verbose = verbose
        if output == "human":
            click.echo(f"Scanning {target.name} ...", err=True)
        try:
            report = _scan_one(target.config, name=target.name, store=store,
                               label=target.label)
            results.append({"name": target.name, "status": "completed",
                            "error": None, "report": report})
        except TargetUnreachable as exc:
            results.append({"name": target.name, "status": "failed",
                            "error": str(exc), "report": None})

    if output == "json":
        click.echo(json.dumps({"scans": [
            {**r, "report": r["report"].to_dict() if r["report"] else None}
            for r in results
        ]}, indent=2, default=str))
    else:
        for r in results:
            click.echo(f"\n=== {r['name']} ===")
            if r["report"] is not None:
                click.echo(render_human(r["report"]))
            else:
                click.echo(f"FAILED: {r['error']}")
        done = [r for r in results if r["report"] is not None]
        vulnerable = sum(1 for r in done for f in r["report"].findings
                         if f.outcome is Outcome.VULNERABLE)
        click.echo(f"\n{len(done)}/{len(results)} target(s) scanned, "
                   f"{vulnerable} confirmed vulnerabilit"
                   f"{'y' if vulnerable == 1 else 'ies'}.")

    failed = [r for r in results if r["status"] == "failed"]
    if failed:
        click.echo(f"error: {len(failed)} target(s) could not be scanned: "
                   f"{', '.join(r['name'] for r in failed)}", err=True)
        ctx.exit(1)
    if fail_on_findings and any(_has_vulnerable(r["report"]) for r in results):
        ctx.exit(1)


# ------------------------------------------------------------------ history


@main.group()
@click.option(
    "--db",
    type=click.Path(dir_okay=False),
    default=None,
    help="History database path. Default: $MCP_ATTACK_SCANNER_DB or "
         "~/.mcp-attack-scanner/history.db.",
)
@click.pass_context
def history(ctx: click.Context, db: str | None) -> None:
    """Browse and manage past scans."""
    from .history import HistoryStore

    try:
        ctx.obj["store"] = HistoryStore(db)
    except Exception as exc:
        raise click.ClickException(
            f"could not open history database: {exc}") from None


@history.command(name="list")
@click.option("--limit", type=click.IntRange(1, 1000), default=20,
              show_default=True)
@click.option("--target", "target_name", default=None, metavar="NAME",
              help="Only scans of this config target.")
@click.option("--output", type=click.Choice(["human", "json"]),
              default="human", show_default=True)
@click.pass_context
def history_list(ctx: click.Context, limit: int, target_name: str | None,
                 output: str) -> None:
    """List recent scans, newest first."""
    scans, total = ctx.obj["store"].list(limit=limit, target_name=target_name)
    if output == "json":
        click.echo(json.dumps({"scans": scans, "total": total}, indent=2))
        return
    if not scans:
        click.echo("No scans recorded yet.")
        return
    import io

    from rich.console import Console
    from rich.table import Table

    console = Console(record=True, file=io.StringIO(), width=120)
    table = Table(title=f"Scan history ({len(scans)} of {total})")
    for column in ("ID", "Started (UTC)", "Target", "Status", "Vulnerable",
                   "Source"):
        table.add_column(column)
    for s in scans:
        label = s["target_name"] or s["target"]
        table.add_row(s["id"], (s["started_at"] or "")[:19].replace("T", " "),
                      label, s["status"], str(s["vulnerable_count"]),
                      s["source"])
    console.print(table)
    click.echo(console.export_text())


@history.command(name="show")
@click.argument("scan_id")
@click.option("--output", type=click.Choice(["human", "json"]),
              default="human", show_default=True)
@click.pass_context
def history_show(ctx: click.Context, scan_id: str, output: str) -> None:
    """Show the full report of one past scan."""
    scan = ctx.obj["store"].get(scan_id)
    if scan is None:
        raise click.ClickException(f"no scan with id {scan_id!r}")
    if output == "json":
        click.echo(json.dumps(scan, indent=2, default=str))
        return
    click.echo(f"scan {scan['id']}  status={scan['status']}  "
               f"started={scan['started_at']}")
    if scan["error"]:
        click.echo(f"error: {scan['error']}")
    if scan["report"]:
        click.echo(render_human(ScanReport.from_dict(scan["report"])))


@history.command(name="delete")
@click.argument("scan_id")
@click.pass_context
def history_delete(ctx: click.Context, scan_id: str) -> None:
    """Delete one past scan from history."""
    if not ctx.obj["store"].delete(scan_id):
        raise click.ClickException(f"no scan with id {scan_id!r}")
    click.echo(f"deleted {scan_id}")


# ----------------------------------------------------------------------- ui


def _open_browser_privately(link: str) -> None:
    """Open the dashboard without putting the token on a command line.

    Handing the tokenised URL straight to the browser would pass it as a
    process argument, which other users on the machine can read with `ps`.
    Instead (as Jupyter does) write a small redirect page readable only by
    this user and open that file; the token stays inside the file.
    """
    import atexit
    import html
    import os
    import tempfile
    import threading
    import webbrowser
    from pathlib import Path

    fd, path = tempfile.mkstemp(prefix="mcp-attack-scanner-", suffix=".html")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:  # mkstemp: mode 0600
        fh.write(
            '<!DOCTYPE html><meta charset="utf-8">'
            '<meta name="referrer" content="no-referrer">'
            f'<meta http-equiv="refresh" content="0;url={html.escape(link)}">'
            '<title>mcp-attack-scanner</title>'
            '<p>Opening the dashboard...</p>')
    atexit.register(lambda: os.path.exists(path) and os.remove(path))
    threading.Timer(1.0, webbrowser.open,
                    args=(Path(path).resolve().as_uri(),)).start()



@main.command()
@click.option("--host", default="127.0.0.1", show_default=True,
              help="Interface to listen on. Keep the default unless you know "
                   "why: anyone who reaches the dashboard with its token can "
                   "run commands on this machine through stdio targets.")
@click.option("--port", type=click.IntRange(1, 65535), default=8765,
              show_default=True)
@click.option("--config", "config_path", type=click.Path(dir_okay=False),
              default=None,
              help="YAML targets file whose entries appear in the dashboard.")
@click.option("--db", type=click.Path(dir_okay=False), default=None,
              help="History database path.")
@click.option("--no-browser", is_flag=True, default=False,
              help="Do not open a browser tab automatically.")
@click.option("--scan-timeout", type=click.FloatRange(min=10), default=600,
              show_default=True, metavar="SECONDS",
              help="Stop a dashboard scan that runs longer than this (guards "
                   "against targets whose tools never answer).")
@click.pass_context
def ui(ctx: click.Context, host: str, port: int, config_path: str | None,
       db: str | None, no_browser: bool, scan_timeout: float) -> None:
    """Start the local web dashboard."""
    from .config import ConfigError, load_config
    from .history import HistoryStore
    from .web.app import create_app, is_loopback, new_token

    targets = []
    if config_path:
        try:
            targets = load_config(config_path)
        except ConfigError as exc:
            raise click.ClickException(str(exc)) from None
    try:
        store = HistoryStore(db)
    except Exception as exc:
        raise click.ClickException(
            f"could not open history database: {exc}") from None

    interrupted = store.mark_interrupted()
    if interrupted:
        click.echo(f"note: marked {interrupted} unfinished scan(s) from a "
                   f"previous run as interrupted", err=True)

    if not is_loopback(host):
        click.echo(
            f"WARNING: listening on {host}, not localhost. Anyone on the "
            f"network who has the link below can run commands on this "
            f"machine. Only do this on a network you trust.", err=True)

    token = new_token()
    app = create_app(store=store, targets=targets, token=token, port=port,
                     config_path=config_path,
                     verbose=bool(ctx.obj.get("verbose")),
                     extra_hosts=() if is_loopback(host) else (host,),
                     scan_timeout=scan_timeout)
    display_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    if ":" in display_host:
        display_host = f"[{display_host}]"
    link = f"http://{display_host}:{port}/?token={token}"
    click.echo(f"mcp-attack-scanner dashboard: {link}")
    click.echo("Press Ctrl+C to stop.")
    if not no_browser:
        _open_browser_privately(link)

    import uvicorn

    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
