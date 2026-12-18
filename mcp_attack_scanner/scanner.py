"""The scan engine: one code path shared by the CLI and the web dashboard.

`run_scan()` is the single place that knows how a scan works:

  1. preflight — open and close one connection, so an unreachable target fails
     once with a clear message instead of once per attack module;
  2. run every attack module in order, turning a module that raises into an
     ERROR finding rather than losing what the others already confirmed;
  3. return one combined `ScanReport`.

Callers that want live progress (the dashboard) pass `on_event`, which is
called with small dicts like ``{"type": "module_started", "attack_id": ...}``.
The CLI passes nothing and just gets the report.

Nothing in here knows about click, HTTP routes or SQLite; it only knows about
`TargetConfig`, the attack modules and the report data model.
"""

from __future__ import annotations

import inspect
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from .attacks import (
    permission_escalation,
    prompt_injection_tool_output,
    tool_chain_exfil,
)
from .client import MCPClient, TargetConfig, Transport
from .reporting import Finding, Outcome, ScanReport, ToolInfo

# Attack modules run by a scan, in order. Each exposes
# `run(TargetConfig) -> list[Finding]` and opens its own connection to the
# target, so a module that fails to connect does not take the others down.
ATTACK_MODULES = (tool_chain_exfil, permission_escalation,
                  prompt_injection_tool_output)

# Human titles for the dashboard. Keyed by ATTACK_ID so adding a module without
# a title here still works (it falls back to the ATTACK_ID).
_MODULE_TITLES = {
    "tool_chain_exfil": "Tool-chaining data exfiltration",
    "permission_escalation": "Permission escalation (broken authorization)",
    "prompt_injection_tool_output": "Prompt injection via tool output",
}

EventCallback = Callable[[dict[str, Any]], "Awaitable[None] | None"]


class TargetUnreachable(Exception):
    """The preflight connection failed; no attack module was run."""


def module_info() -> list[dict[str, str]]:
    """Describe every attack module (for `/api/meta` and help text)."""
    info = []
    for module in ATTACK_MODULES:
        doc = inspect.getdoc(module) or ""
        first_paragraph = doc.split("\n\n", 1)[0].replace("\n", " ").strip()
        info.append({
            "attack_id": module.ATTACK_ID,
            "category": module.CATEGORY,
            "title": _MODULE_TITLES.get(module.ATTACK_ID, module.ATTACK_ID),
            "description": first_paragraph,
        })
    return info


def target_label(cfg: TargetConfig) -> str:
    """A short human label identifying the target, for report headers.

    Never includes header values, which may carry credentials, and strips any
    ``user:password@`` from URLs. Config-file targets use a label built before
    ``${VAR}`` expansion (see `config.NamedTarget.label`) for the same reason.
    """
    if cfg.transport is Transport.STDIO:
        return " ".join([cfg.command or "", *cfg.args]).strip()
    return _strip_userinfo(cfg.url or "")


def _strip_userinfo(url: str) -> str:
    from urllib.parse import urlsplit, urlunsplit

    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if "@" not in parts.netloc:
        return url
    host = parts.netloc.rsplit("@", 1)[1]
    return urlunsplit(parts._replace(netloc=host))


# Python 3.11 added BaseExceptionGroup as a builtin; on 3.10 we fall back to
# an empty tuple so the isinstance() check simply never matches.
try:
    _EXC_GROUP: tuple[type[BaseException], ...] = (BaseExceptionGroup,)
except NameError:  # pragma: no cover — 3.10 fallback
    _EXC_GROUP = ()


def unwrap(exc: BaseException) -> BaseException:
    """Peel single-element ExceptionGroups off an error.

    Anyio (used by the MCP SDK's transports) wraps errors in TaskGroups, so a
    plain "connection refused" comes back as "unhandled errors in a TaskGroup
    (1 sub-exception)". Unwrapping surfaces the underlying cause.
    """
    while _EXC_GROUP and isinstance(exc, _EXC_GROUP) and len(exc.exceptions) == 1:
        exc = exc.exceptions[0]
    return exc


def friendly_connect_error(exc: BaseException, cfg: TargetConfig) -> str:
    """Turn a low-level connect/handshake failure into a one-line message
    that names the likely cause instead of the raw exception type."""
    exc = unwrap(exc)
    if isinstance(exc, TargetUnreachable):
        return str(exc)
    # click.ClickException, without importing click into the engine.
    if hasattr(exc, "format_message"):
        return exc.format_message()
    if isinstance(exc, TimeoutError):
        return str(exc)
    if isinstance(exc, FileNotFoundError) and cfg.transport is Transport.STDIO:
        if cfg.cwd and exc.filename == cfg.cwd:
            return f"working directory {cfg.cwd!r} does not exist"
        return (f"could not spawn --command {cfg.command!r}: executable not "
                f"found on PATH")
    if isinstance(exc, NotADirectoryError) and cfg.transport is Transport.STDIO:
        return f"working directory {cfg.cwd!r} is not a directory"
    if isinstance(exc, PermissionError) and cfg.transport is Transport.STDIO:
        return (f"could not spawn --command {cfg.command!r}: permission "
                f"denied")
    if isinstance(exc, ConnectionError) and cfg.transport is Transport.HTTP:
        return f"could not connect to --url {cfg.url!r}: {exc}"
    return f"{type(exc).__name__}: {exc}"


async def preflight(cfg: TargetConfig) -> None:
    """Open and immediately close a connection to the target.

    Raises `TargetUnreachable` with a readable message if that fails.
    """
    try:
        async with MCPClient(cfg).connect():
            pass
    except Exception as exc:
        raise TargetUnreachable(friendly_connect_error(exc, cfg)) from exc


async def discover_tools(cfg: TargetConfig) -> list[ToolInfo]:
    """Connect and enumerate the tools the target exposes."""
    async with MCPClient(cfg).connect() as client:
        tools = await client.list_tools()
    return [ToolInfo.from_sdk(t) for t in tools]


async def _emit(on_event: EventCallback | None, event: dict[str, Any]) -> None:
    if on_event is None:
        return
    result = on_event(event)
    if inspect.isawaitable(result):
        await result


async def run_attacks(cfg: TargetConfig, *,
                      on_event: EventCallback | None = None) -> list[Finding]:
    """Run every attack module in turn and collect their findings.

    Modules run sequentially — each spawns its own copy of a stdio target, and
    running them concurrently would mean several live subprocesses racing on the
    same target state. A module that blows up is recorded as an ERROR finding
    rather than discarding what the other modules already confirmed.
    """
    findings: list[Finding] = []
    for module in ATTACK_MODULES:
        await _emit(on_event, {"type": "module_started",
                               "attack_id": module.ATTACK_ID})
        try:
            module_findings = list(await module.run(cfg))
        except Exception as exc:
            exc = unwrap(exc)
            module_findings = [Finding(
                attack_id=module.ATTACK_ID,
                category=module.CATEGORY,
                title=f"{module.ATTACK_ID} could not be completed",
                outcome=Outcome.ERROR,
                description=f"The module raised before reaching a verdict: {exc}",
                evidence={"error": f"{type(exc).__name__}: {exc}"},
            )]
        findings.extend(module_findings)
        await _emit(on_event, {"type": "module_finished",
                               "attack_id": module.ATTACK_ID,
                               "findings": len(module_findings)})
    return findings


async def run_scan(cfg: TargetConfig, *, label: str | None = None,
                   on_event: EventCallback | None = None) -> ScanReport:
    """Preflight the target, run every attack module, return the report.

    Raises `TargetUnreachable` if the target cannot be reached at all.
    """
    report = ScanReport(target=label or target_label(cfg))
    await _emit(on_event, {"type": "preflight"})
    await preflight(cfg)
    for finding in await run_attacks(cfg, on_event=on_event):
        report.add(finding)
    report.finished_at = datetime.now(timezone.utc).isoformat()
    return report
