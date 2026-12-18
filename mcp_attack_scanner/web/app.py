"""FastAPI backend for the local dashboard.

The dashboard can launch stdio targets, which means "run this command on this
machine". So it is locked down like a Jupyter server, in layers:

  * it listens on 127.0.0.1 unless you explicitly pass another --host;
  * every /api/ call must carry the random per-launch token printed in the
    terminal (``X-Scanner-Token`` header, compared in constant time). A custom
    header also stops cross-site form posts (CSRF): another website cannot set
    it without a CORS preflight, and this server grants no CORS;
  * the Host header must name localhost, so a malicious website cannot use DNS
    rebinding to make your browser talk to this server under its own domain;
  * pages ship a strict Content-Security-Policy (scripts only from this
    server, no inline script), and the frontend renders every string with
    textContent, because tool output and evidence are written by the MCP
    server being tested, i.e. potentially by an attacker;
  * HTTP header values from config targets are never sent to the browser,
    only their names.

Scans run as background asyncio tasks (at most `max_concurrent` at a time);
progress lives in memory and the result is written to the history database.
"""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import secrets
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .. import __version__
from ..client import DEFAULT_CONNECT_TIMEOUT, TargetConfig, Transport
from ..config import NamedTarget
from ..history import ACTIVE_STATUSES, STATUS_QUEUED, HistoryStore
from ..scanner import (
    TargetUnreachable,
    discover_tools,
    friendly_connect_error,
    module_info,
    run_scan,
    target_label,
)

STATIC_DIR = Path(__file__).parent / "static"
TOKEN_HEADER = "X-Scanner-Token"
_LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; "
       "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
       "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # The token is in the page URL; never leak it to another site.
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def new_token() -> str:
    return secrets.token_urlsafe(32)


def is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _host_header_name(value: str) -> str:
    """'localhost:8765' -> 'localhost', '[::1]:8765' -> '::1'."""
    if value.startswith("["):
        return value[1:].split("]", 1)[0]
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


class _ScanStopped(Exception):
    """Raised between attack modules once a scan was asked to stop."""


# ------------------------------------------------------------ request bodies


class TargetIn(BaseModel):
    """An ad-hoc target typed into the dashboard."""

    model_config = ConfigDict(extra="forbid")

    transport: Literal["stdio", "http"]
    command: str | None = Field(default=None, max_length=4096)
    args: list[str] = Field(default_factory=list, max_length=256)
    cwd: str | None = Field(default=None, max_length=4096)
    url: str | None = Field(default=None, max_length=4096)
    headers: dict[str, str] = Field(default_factory=dict, max_length=64)
    connect_timeout: float = Field(default=DEFAULT_CONNECT_TIMEOUT, ge=0.1,
                                   le=600)


class TargetRequest(BaseModel):
    """Either a config target by name, or an ad-hoc target."""

    model_config = ConfigDict(extra="forbid")

    target_name: str | None = Field(default=None, max_length=64)
    target: TargetIn | None = None
    name: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _exactly_one(self) -> "TargetRequest":
        if (self.target_name is None) == (self.target is None):
            raise ValueError("send exactly one of 'target_name' or 'target'")
        return self


# ---------------------------------------------------------------- the app


def create_app(*, store: HistoryStore, targets: list[NamedTarget],
               token: str, port: int = 8765, config_path: str | None = None,
               verbose: bool = False, extra_hosts: tuple[str, ...] = (),
               max_concurrent: int = 2,
               scan_timeout: float = 600.0) -> FastAPI:
    app = FastAPI(title="mcp-attack-scanner", version=__version__,
                  docs_url=None, redoc_url=None, openapi_url=None)
    by_name = {t.name: t for t in targets}
    # Loopback names always; plus whatever --host the user deliberately bound.
    allowed_hosts = _LOOPBACK_NAMES | {h.strip("[]") for h in extra_hosts if h}
    progress: dict[str, dict[str, Any]] = {}
    running: dict[str, asyncio.Task[None]] = {}
    stop_reasons: dict[str, str] = {}

    def request_stop(scan_id: str, reason: str) -> bool:
        """Ask a running scan to stop (user cancel or timeout)."""
        task = running.get(scan_id)
        if task is None or task.done():
            return False
        stop_reasons.setdefault(scan_id, reason)
        task.cancel()
        return True
    semaphore = asyncio.Semaphore(max_concurrent)

    # ----------------------------------------------------------- middleware

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = _host_header_name(request.headers.get("host", ""))
        if not (host in allowed_hosts or is_loopback(host)):
            response: Response = JSONResponse(
                {"detail": "requests must be addressed to localhost"},
                status_code=403)
        elif request.url.path.startswith("/api/") and not secrets.compare_digest(
                request.headers.get(TOKEN_HEADER, "").encode(), token.encode()):
            response = JSONResponse(
                {"detail": "missing or invalid session token"},
                status_code=401)
        else:
            response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # -------------------------------------------------------------- helpers

    def resolve(body: TargetRequest) -> tuple[str | None, TargetConfig, str]:
        """(name, config, display label) for a request body. The label of a
        config target is built from the file's unexpanded text, so ${VAR}
        secrets never reach history or the browser."""
        if body.target_name is not None:
            named = by_name.get(body.target_name)
            if named is None:
                raise HTTPException(404, f"no config target named "
                                         f"{body.target_name!r}")
            return (named.name,
                    dataclasses.replace(named.config, verbose=verbose),
                    named.label or target_label(named.config))
        t = body.target
        assert t is not None
        if t.transport == "http" and t.url is not None:
            parts = urlsplit(t.url)
            if parts.scheme not in ("http", "https") or not parts.netloc:
                raise HTTPException(400, "url must be an http:// or https:// "
                                         "address")
        for header_name in t.headers:
            if not header_name.strip() or any(c in header_name for c in
                                              ":\r\n"):
                raise HTTPException(400, f"invalid header name "
                                         f"{header_name!r}")
        cfg = TargetConfig(
            transport=Transport(t.transport),
            command=t.command or None,
            args=list(t.args),
            cwd=t.cwd or None,
            url=t.url or None,
            headers={k.strip(): v for k, v in t.headers.items()},
            verbose=verbose,
            connect_timeout=t.connect_timeout,
        )
        try:
            cfg.validate()
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        return (body.name or None), cfg, target_label(cfg)

    async def run_in_background(scan_id: str, cfg: TargetConfig,
                                label: str) -> None:
        """Run one scan and record the outcome. Whatever happens (target
        error, timeout, cancel, a database hiccup), the row must end up in a
        final state; a scan left 'running' would spin in the UI forever."""
        async def on_event(event: dict[str, Any]) -> None:
            # Checked before every module: a cancel or timeout that the
            # module swallowed (the SDK can turn cancellation into its own
            # errors) still stops the scan here, instead of the next module
            # starting.
            if scan_id in stop_reasons:
                raise _ScanStopped(stop_reasons[scan_id])
            state = progress.get(scan_id)
            if state is None:
                return
            if event["type"] == "module_started":
                state["current"] = event["attack_id"]
            elif event["type"] == "module_finished":
                state["completed"].append(event["attack_id"])
                state["current"] = None

        outcome: tuple[str, Any] = ("fail", "scan stopped unexpectedly")
        timer = None
        try:
            async with semaphore:
                await asyncio.to_thread(store.mark_running, scan_id)
                timer = asyncio.get_running_loop().call_later(
                    scan_timeout, request_stop, scan_id,
                    f"scan stopped: took longer than {scan_timeout:g}s "
                    f"(a tool call may be hanging)")
                report = await run_scan(cfg, label=label, on_event=on_event)
                outcome = ("complete", report)
        except asyncio.CancelledError:
            outcome = ("fail", stop_reasons.get(scan_id, "scan cancelled"))
            # Swallowed on purpose: this task is only ever cancelled by
            # request_stop, and the outcome must still be recorded below.
        except _ScanStopped as exc:
            outcome = ("fail", str(exc))
        except TargetUnreachable as exc:
            outcome = ("fail", f"could not connect to target: {exc}")
        except Exception as exc:
            outcome = ("fail",
                       f"scan failed: {friendly_connect_error(exc, cfg)}")
        finally:
            if timer is not None:
                timer.cancel()
            # A stop request overrides whatever error the interruption caused
            # (and a report that raced past it is discarded: the user asked
            # to stop, so the result is not trustworthy as complete).
            if scan_id in stop_reasons:
                outcome = ("fail", stop_reasons.pop(scan_id))
            try:
                if outcome[0] == "complete":
                    store.complete(scan_id, outcome[1])
                else:
                    store.fail(scan_id, outcome[1])
            except Exception:
                # Nothing more we can do; `ui` marks leftovers 'interrupted'
                # on its next start.
                pass
            progress.pop(scan_id, None)
            running.pop(scan_id, None)

    # --------------------------------------------------------------- routes

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        # Browsers ask for this unprompted; answer quietly instead of a 404.
        return Response(status_code=204)

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/api/meta")
    async def meta() -> dict[str, Any]:
        return {
            "version": __version__,
            "attack_modules": module_info(),
            "config_path": config_path,
            "db_path": str(store.path),
        }

    @app.get("/api/stats")
    async def stats() -> dict[str, Any]:
        return await asyncio.to_thread(store.stats)

    @app.get("/api/targets")
    async def list_targets() -> dict[str, Any]:
        return {"targets": [
            {
                "name": t.name,
                "transport": t.config.transport.value,
                "target": t.label or target_label(t.config),
                "header_names": sorted(t.config.headers),
            }
            for t in targets
        ]}

    @app.get("/api/scans")
    async def list_scans(limit: int = Query(50, ge=1, le=200),
                         offset: int = Query(0, ge=0),
                         target: str | None = Query(None, max_length=64)
                         ) -> dict[str, Any]:
        scans, total = await asyncio.to_thread(
            store.list, limit=limit, offset=offset, target_name=target)
        return {"scans": scans, "total": total}

    @app.post("/api/scans", status_code=202)
    async def start_scan(body: TargetRequest) -> dict[str, Any]:
        name, cfg, label = resolve(body)
        scan_id = await asyncio.to_thread(
            store.create, target=label,
            transport=cfg.transport.value, target_name=name, source="ui",
            status=STATUS_QUEUED)
        progress[scan_id] = {"current": None, "completed": []}
        running[scan_id] = asyncio.create_task(
            run_in_background(scan_id, cfg, label))
        return {"id": scan_id, "status": STATUS_QUEUED}

    @app.post("/api/scans/{scan_id}/cancel", status_code=202)
    async def cancel_scan(scan_id: str) -> dict[str, Any]:
        if not request_stop(scan_id, "scan cancelled"):
            raise HTTPException(409, "scan is not running")
        return {"id": scan_id, "status": "cancelling"}

    @app.get("/api/scans/{scan_id}")
    async def get_scan(scan_id: str) -> dict[str, Any]:
        scan = await asyncio.to_thread(store.get, scan_id)
        if scan is None:
            raise HTTPException(404, "scan not found")
        state = progress.get(scan_id)
        scan["progress"] = (
            {"current": state["current"], "completed": list(state["completed"])}
            if state is not None and scan["status"] in ACTIVE_STATUSES
            else None)
        return scan

    @app.delete("/api/scans/{scan_id}", status_code=204)
    async def delete_scan(scan_id: str) -> Response:
        scan = await asyncio.to_thread(store.get, scan_id)
        if scan is None:
            raise HTTPException(404, "scan not found")
        if scan_id in running or scan["status"] in ACTIVE_STATUSES:
            raise HTTPException(409, "scan is still running")
        await asyncio.to_thread(store.delete, scan_id)
        return Response(status_code=204)

    @app.post("/api/tools")
    async def preview_tools(body: TargetRequest) -> dict[str, Any]:
        _, cfg, label = resolve(body)
        try:
            tools = await asyncio.wait_for(discover_tools(cfg),
                                           timeout=cfg.connect_timeout + 30)
        except Exception as exc:
            message = ("target took too long to list its tools"
                       if isinstance(exc, asyncio.TimeoutError)
                       else friendly_connect_error(exc, cfg))
            raise HTTPException(400, f"could not list tools: {message}") \
                from None
        return {"target": label,
                "tools": [dataclasses.asdict(t) for t in tools]}

    return app
