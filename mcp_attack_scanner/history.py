"""Scan history: every scan saved to a local SQLite database.

Both the CLI (``scan`` saves by default, ``--no-save`` opts out) and the
dashboard write here, so the dashboard shows scans you ran from the terminal
too.

What is stored: the target's name and label (command line or URL), status,
timestamps, finding counts and the full JSON report. What is NOT stored: HTTP
header values or environment values from the target config, since those are
where credentials live. Reports can still contain sensitive evidence (the data
an exfiltration chain actually moved), so the database file is created
readable by the current user only.

Location: ``$MCP_ATTACK_SCANNER_DB`` if set, otherwise
``~/.mcp-attack-scanner/history.db``.

Every method opens its own short-lived connection. That keeps the store safe to
use from the web server's worker threads without sharing a connection between
them; SQLite's own locking handles concurrent writers.
"""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .reporting import Outcome, ScanReport

DB_ENV_VAR = "MCP_ATTACK_SCANNER_DB"

STATUS_QUEUED = "queued"
STATUS_RUNNING = "running"
STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"
STATUS_INTERRUPTED = "interrupted"
ACTIVE_STATUSES = (STATUS_QUEUED, STATUS_RUNNING)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id               TEXT PRIMARY KEY,
    target_name      TEXT,
    target           TEXT NOT NULL,
    transport        TEXT NOT NULL,
    status           TEXT NOT NULL,
    source           TEXT NOT NULL,
    started_at       TEXT NOT NULL,
    finished_at      TEXT,
    vulnerable_count INTEGER NOT NULL DEFAULT 0,
    error_count      INTEGER NOT NULL DEFAULT 0,
    error            TEXT,
    report_json      TEXT
);
CREATE INDEX IF NOT EXISTS scans_started ON scans (started_at DESC);
CREATE INDEX IF NOT EXISTS scans_target ON scans (target_name);
"""

_SUMMARY_COLUMNS = ("id", "target_name", "target", "transport", "status",
                    "source", "started_at", "finished_at", "vulnerable_count",
                    "error_count", "error")


def default_db_path() -> Path:
    env = os.environ.get(DB_ENV_VAR)
    if env:
        return Path(env).expanduser()
    return Path.home() / ".mcp-attack-scanner" / "history.db"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _counts(report: ScanReport) -> tuple[int, int]:
    vulnerable = sum(1 for f in report.findings
                     if f.outcome is Outcome.VULNERABLE)
    errors = sum(1 for f in report.findings if f.outcome is Outcome.ERROR)
    return vulnerable, errors


class HistoryStore:
    """SQLite-backed record of every scan run."""

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path).expanduser() if path else default_db_path()
        self._init()

    def _init(self) -> None:
        directory = self.path.parent
        if not directory.exists():
            directory.mkdir(parents=True, mode=0o700)
        if not self.path.exists():
            # Create the file 0600 before SQLite opens it, so the report
            # evidence is never briefly world-readable.
            fd = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd)
        with closing(self._connect()) as conn, conn:
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    # ----------------------------------------------------------------- writes

    def create(self, *, target: str, transport: str,
               target_name: str | None = None, source: str = "cli",
               status: str = STATUS_RUNNING) -> str:
        """Record a scan that is starting; returns its id."""
        scan_id = uuid.uuid4().hex[:12]
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT INTO scans (id, target_name, target, transport, "
                "status, source, started_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (scan_id, target_name, target, transport, status, source,
                 _now()),
            )
        return scan_id

    def mark_running(self, scan_id: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("UPDATE scans SET status = ? WHERE id = ?",
                         (STATUS_RUNNING, scan_id))

    def complete(self, scan_id: str, report: ScanReport) -> None:
        vulnerable, errors = _counts(report)
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE scans SET status = ?, finished_at = ?, "
                "vulnerable_count = ?, error_count = ?, report_json = ?, "
                "error = NULL WHERE id = ?",
                (STATUS_COMPLETED, report.finished_at or _now(), vulnerable,
                 errors, report.to_json(indent=None), scan_id),
            )

    def fail(self, scan_id: str, message: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE scans SET status = ?, finished_at = ?, error = ? "
                "WHERE id = ?",
                (STATUS_FAILED, _now(), message, scan_id),
            )

    def mark_interrupted(self) -> int:
        """Close out scans left 'queued'/'running' by a process that died.

        Called when the dashboard starts: nothing can still be running from a
        previous process, so those rows would otherwise spin forever.
        """
        with closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "UPDATE scans SET status = ?, finished_at = ?, error = ? "
                "WHERE status IN (?, ?)",
                (STATUS_INTERRUPTED, _now(),
                 "scanner stopped before this scan finished",
                 *ACTIVE_STATUSES),
            )
            return cur.rowcount

    def delete(self, scan_id: str) -> bool:
        with closing(self._connect()) as conn, conn:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cur.rowcount > 0

    # ------------------------------------------------------------------ reads

    def get(self, scan_id: str) -> dict[str, Any] | None:
        """One scan: the summary fields plus the parsed report (or None)."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                f"SELECT {', '.join(_SUMMARY_COLUMNS)}, report_json "
                f"FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        scan = {k: row[k] for k in _SUMMARY_COLUMNS}
        scan["report"] = (json.loads(row["report_json"])
                          if row["report_json"] else None)
        return scan

    def list(self, *, limit: int = 50, offset: int = 0,
             target_name: str | None = None) -> tuple[list[dict[str, Any]], int]:
        """Newest-first page of scan summaries, plus the total count."""
        where, params = "", []
        if target_name:
            where, params = "WHERE target_name = ?", [target_name]
        with closing(self._connect()) as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM scans {where}",
                                 params).fetchone()[0]
            rows = conn.execute(
                f"SELECT {', '.join(_SUMMARY_COLUMNS)} FROM scans {where} "
                f"ORDER BY started_at DESC LIMIT ? OFFSET ?",
                [*params, limit, offset]).fetchall()
        return [{k: r[k] for k in _SUMMARY_COLUMNS} for r in rows], total

    def stats(self) -> dict[str, Any]:
        """Totals for the dashboard's summary cards."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS total, "
                "SUM(status = 'completed') AS completed, "
                "SUM(status = 'failed') AS failed, "
                "COALESCE(SUM(vulnerable_count), 0) AS vulnerable, "
                "COUNT(DISTINCT COALESCE(target_name, target)) AS targets, "
                "MAX(started_at) AS last_scan FROM scans").fetchone()
            reports = conn.execute(
                "SELECT report_json FROM scans WHERE status = 'completed' "
                "AND vulnerable_count > 0").fetchall()
        by_category: dict[str, int] = {}
        for (report_json,) in reports:
            for finding in json.loads(report_json).get("findings", []):
                if finding.get("outcome") == Outcome.VULNERABLE.value:
                    category = finding.get("category") or "uncategorized"
                    by_category[category] = by_category.get(category, 0) + 1
        return {
            "total_scans": row["total"],
            "completed_scans": row["completed"] or 0,
            "failed_scans": row["failed"] or 0,
            "vulnerable_findings": row["vulnerable"],
            "targets_scanned": row["targets"],
            "last_scan_at": row["last_scan"],
            "by_category": by_category,
        }
