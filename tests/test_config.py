"""Tests for the YAML targets file (config.py)."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_attack_scanner.client import Transport
from mcp_attack_scanner.config import ConfigError, load_config, parse_config


def _parse(data, environ=None, base_dir=Path("/base")):
    return parse_config(data, base_dir=base_dir, environ=environ or {})


def test_parses_stdio_and_http_targets_with_defaults():
    targets = _parse({
        "defaults": {"connect_timeout": 12},
        "targets": [
            {"name": "lab", "command": "python", "args": ["-m", "lab"],
             "cwd": "test-lab"},
            {"name": "api", "transport": "http", "url": "https://x.test/mcp",
             "headers": {"Authorization": "Bearer abc"},
             "connect_timeout": 5},
        ],
    })
    lab, api = targets
    assert lab.name == "lab"
    assert lab.config.transport is Transport.STDIO
    assert lab.config.args == ["-m", "lab"]
    assert lab.config.cwd == str(Path("/base/test-lab").resolve())
    assert lab.config.connect_timeout == 12
    assert api.config.transport is Transport.HTTP
    assert api.config.headers == {"Authorization": "Bearer abc"}
    assert api.config.connect_timeout == 5


def test_env_vars_are_expanded_and_dollar_dollar_is_literal():
    [t] = _parse({"targets": [{
        "name": "api", "transport": "http", "url": "https://x.test/mcp",
        "headers": {"Authorization": "Bearer ${TOKEN}", "X-Price": "$$5"},
    }]}, environ={"TOKEN": "s3cret"})
    assert t.config.headers == {"Authorization": "Bearer s3cret",
                                "X-Price": "$5"}


def test_missing_env_var_is_an_error_not_an_empty_string():
    with pytest.raises(ConfigError, match="TOKEN is not set"):
        _parse({"targets": [{
            "name": "api", "transport": "http", "url": "https://x.test/mcp",
            "headers": {"Authorization": "Bearer ${TOKEN}"}}]})


@pytest.mark.parametrize("data, message", [
    ([], "mapping"),
    ({"targets": []}, "non-empty"),
    ({"targets": [{"name": "a", "command": "x"}], "extra": 1}, "unknown top-level"),
    ({"targets": [{"name": "a", "command": "x", "bogus": 1}]}, "unknown key"),
    ({"targets": [{"command": "x"}]}, "name is required"),
    ({"targets": [{"name": "bad name!", "command": "x"}]}, "name is required"),
    ({"targets": [{"name": "a", "transport": "ftp"}]}, "stdio' or 'http"),
    ({"targets": [{"name": "a"}]}, "requires --command"),
    ({"targets": [{"name": "a", "transport": "http"}]}, "requires --url"),
    ({"targets": [{"name": "a", "command": "x", "headers": {"A": "b"}}]},
     "only supported with HTTP"),
    ({"targets": [{"name": "a", "transport": "http", "url": "http://x",
                   "cwd": "/tmp"}]}, "only applies to stdio"),
    ({"targets": [{"name": "a", "command": "x"}, {"name": "a", "command": "y"}]},
     "duplicate"),
    ({"targets": [{"name": "a", "command": "x", "args": "-m x"}]},
     "args must be a list"),
    ({"targets": [{"name": "a", "command": "x", "connect_timeout": 0}]},
     ">= 0.1"),
])
def test_invalid_configs_are_rejected_with_a_clear_message(data, message):
    with pytest.raises(ConfigError, match=message):
        _parse(data)


def test_load_config_reads_yaml_relative_to_the_file(tmp_path):
    (tmp_path / "labs").mkdir()
    path = tmp_path / "targets.yaml"
    path.write_text("targets:\n  - name: lab\n    command: python\n"
                    "    cwd: labs\n")
    [t] = load_config(path)
    assert t.config.cwd == str((tmp_path / "labs").resolve())


def test_load_config_reports_missing_file_and_bad_yaml(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("targets: [unclosed\n")
    with pytest.raises(ConfigError, match="not valid YAML"):
        load_config(bad)


def test_yaml_tags_cannot_construct_python_objects(tmp_path):
    # safe_load must refuse arbitrary object construction.
    evil = tmp_path / "evil.yaml"
    evil.write_text("targets: !!python/object/apply:os.system ['echo pwned']\n")
    with pytest.raises(ConfigError, match="not valid YAML"):
        load_config(evil)
