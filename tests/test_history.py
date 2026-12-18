"""Tests for scan history (history.py) and the CLI that uses it."""

from __future__ import annotations

import json
import os
import stat
import sys

import pytest
from click.testing import CliRunner

from mcp_attack_scanner.cli import main
from mcp_attack_scanner.history import HistoryStore
from mcp_attack_scanner.reporting import Finding, Outcome, ScanReport, Severity

from .conftest import TEST_LAB, lab_config


def _report(*outcomes: Outcome) -> ScanReport:
    report = ScanReport(target="python -m lab")
    for i, outcome in enumerate(outcomes):
        report.add(Finding(attack_id=f"a{i}", title="t", outcome=outcome,
                           severity=Severity.HIGH, category=f"cat-{i % 2}"))
    report.finished_at = report.started_at
    return report


def test_create_complete_get_list_delete(tmp_path):
    store = HistoryStore(tmp_path / "h.db")
    scan_id = store.create(target="python -m lab", transport="stdio",
                           target_name="lab")
    assert store.get(scan_id)["status"] == "running"

    store.complete(scan_id, _report(Outcome.VULNERABLE, Outcome.VULNERABLE,
                                    Outcome.ERROR))
    scan = store.get(scan_id)
    assert scan["status"] == "completed"
    assert scan["vulnerable_count"] == 2
    assert scan["error_count"] == 1
    assert len(scan["report"]["findings"]) == 3
    # The saved report round-trips back into the data model.
    assert ScanReport.from_dict(scan["report"]).findings[0].outcome \
        is Outcome.VULNERABLE

    scans, total = store.list()
    assert total == 1 and scans[0]["id"] == scan_id
    assert "report_json" not in scans[0]

    assert store.delete(scan_id) is True
    assert store.get(scan_id) is None
    assert store.delete(scan_id) is False


def test_fail_stats_filter_and_interrupted(tmp_path):
    store = HistoryStore(tmp_path / "h.db")
    a = store.create(target="t1", transport="stdio", target_name="one")
    store.complete(a, _report(Outcome.VULNERABLE, Outcome.VULNERABLE))
    b = store.create(target="t2", transport="http", target_name="two")
    store.fail(b, "could not connect")
    store.create(target="t3", transport="stdio", status="queued")

    stats = store.stats()
    assert stats["total_scans"] == 3
    assert stats["completed_scans"] == 1
    assert stats["failed_scans"] == 1
    assert stats["vulnerable_findings"] == 2
    assert stats["targets_scanned"] == 3
    assert stats["by_category"] == {"cat-0": 1, "cat-1": 1}

    scans, total = store.list(target_name="two")
    assert total == 1 and scans[0]["error"] == "could not connect"

    assert store.mark_interrupted() == 1
    assert store.list()[0][0]["status"] == "interrupted"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_database_is_private_to_the_user(tmp_path):
    store = HistoryStore(tmp_path / "private" / "h.db")
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(store.path.parent).st_mode) == 0o700


def _scan_args(package: str) -> list[str]:
    cfg = lab_config(package)
    return ["--transport", "stdio", "--command", cfg.command,
            *sum((["--arg", a] for a in cfg.args), [])]


def test_scan_saves_to_history_and_history_commands_read_it(tmp_path):
    db = str(tmp_path / "h.db")
    runner = CliRunner()
    result = runner.invoke(main, ["scan", *_scan_args("vulnerable_mcp_lab"),
                                  "--db", db, "--output", "json"])
    assert result.exit_code == 0, result.output

    listed = runner.invoke(main, ["history", "--db", db, "list",
                                  "--output", "json"])
    payload = json.loads(listed.output)
    assert payload["total"] == 1
    scan = payload["scans"][0]
    assert scan["status"] == "completed" and scan["vulnerable_count"] == 3
    assert scan["source"] == "cli"

    shown = runner.invoke(main, ["history", "--db", db, "show", scan["id"]])
    assert shown.exit_code == 0
    assert "tool_chain_exfil" in shown.output

    human = runner.invoke(main, ["history", "--db", db, "list"])
    assert scan["id"] in human.output

    deleted = runner.invoke(main, ["history", "--db", db, "delete", scan["id"]])
    assert deleted.exit_code == 0
    missing = runner.invoke(main, ["history", "--db", db, "show", scan["id"]])
    assert missing.exit_code != 0 and "no scan with id" in missing.output


def test_no_save_leaves_history_empty(tmp_path):
    db = str(tmp_path / "h.db")
    result = CliRunner().invoke(main, ["scan", *_scan_args("clean_mcp_lab"),
                                       "--db", db, "--no-save"])
    assert result.exit_code == 0, result.output
    assert not os.path.exists(db)


def test_unreachable_target_is_recorded_as_failed(tmp_path):
    db = str(tmp_path / "h.db")
    result = CliRunner().invoke(main, ["scan", "--command",
                                       "definitely-not-a-binary-xyz",
                                       "--db", db])
    assert result.exit_code != 0
    assert "could not connect to target" in result.output
    [scan], _ = HistoryStore(db).list()
    assert scan["status"] == "failed"
    assert "not found on PATH" in scan["error"]


def test_fail_on_findings_sets_the_exit_code():
    runner = CliRunner()
    vulnerable = runner.invoke(main, ["scan", *_scan_args("vulnerable_mcp_lab"),
                                      "--fail-on-findings"])
    assert vulnerable.exit_code == 1
    clean = runner.invoke(main, ["scan", *_scan_args("clean_mcp_lab"),
                                 "--fail-on-findings"])
    assert clean.exit_code == 0, clean.output


def _write_config(tmp_path) -> str:
    path = tmp_path / "targets.yaml"
    path.write_text(
        "targets:\n"
        f"  - name: vulnerable-lab\n    command: {json.dumps(sys.executable)}\n"
        "    args: ['-m', 'vulnerable_mcp_lab.server']\n"
        f"    cwd: {json.dumps(str(TEST_LAB))}\n"
        f"  - name: clean-lab\n    command: {json.dumps(sys.executable)}\n"
        "    args: ['-m', 'clean_mcp_lab.server']\n"
        f"    cwd: {json.dumps(str(TEST_LAB))}\n"
        "  - name: offline\n    transport: http\n"
        "    url: http://127.0.0.1:9/mcp\n    connect_timeout: 3\n"
    )
    return str(path)


def test_config_scans_every_target_and_reports_failures(tmp_path):
    db = str(tmp_path / "h.db")
    result = CliRunner().invoke(main, ["scan", "--config",
                                       _write_config(tmp_path), "--db", db,
                                       "--output", "json"])
    # One target is unreachable, so the run as a whole fails...
    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    by_name = {s["name"]: s for s in payload["scans"]}
    # ...but every reachable target was still scanned.
    assert len(by_name["vulnerable-lab"]["report"]["findings"]) == 3
    assert by_name["clean-lab"]["report"]["findings"] == []
    assert by_name["offline"]["status"] == "failed"
    assert by_name["offline"]["report"] is None

    scans, total = HistoryStore(db).list()
    assert total == 3
    assert {s["target_name"] for s in scans} == {"vulnerable-lab", "clean-lab",
                                                 "offline"}


def test_config_target_filter_and_conflicting_options(tmp_path):
    config = _write_config(tmp_path)
    runner = CliRunner()
    only_clean = runner.invoke(main, ["scan", "--config", config, "--target",
                                      "clean-lab", "--no-save"])
    assert only_clean.exit_code == 0, only_clean.output
    assert "=== clean-lab ===" in only_clean.output
    assert "vulnerable-lab" not in only_clean.output

    unknown = runner.invoke(main, ["scan", "--config", config, "--target",
                                   "nope"])
    assert unknown.exit_code != 0 and "no target named 'nope'" in unknown.output

    both = runner.invoke(main, ["scan", "--config", config, "--command", "x"])
    assert both.exit_code != 0 and "not both" in both.output

    stray = runner.invoke(main, ["scan", "--command", "x", "--target", "a"])
    assert stray.exit_code != 0 and "only applies with --config" in stray.output
