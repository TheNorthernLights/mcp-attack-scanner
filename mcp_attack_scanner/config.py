"""YAML config file: a saved list of MCP servers to scan.

Lets you describe many targets once and scan them all (``scan --config``) or
pick them from a dropdown in the dashboard (``ui --config``). Example::

    defaults:
      connect_timeout: 30

    targets:
      - name: vulnerable-lab
        transport: stdio
        command: python
        args: ["-m", "vulnerable_mcp_lab.server"]
        cwd: ./test-lab            # relative to this file

      - name: internal-api
        transport: http
        url: https://mcp.internal.example/mcp
        headers:
          Authorization: "Bearer ${INTERNAL_MCP_TOKEN}"

Secrets do not belong in the file: any ``${VAR}`` inside ``url``, ``headers``,
``env``, ``command``, ``args`` or ``cwd`` is replaced with that environment
variable when the file is loaded, and a missing variable is an error rather
than an empty string. ``$$`` produces a literal ``$``.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .client import DEFAULT_CONNECT_TIMEOUT, TargetConfig, Transport
from .scanner import target_label

_TARGET_KEYS = {"name", "transport", "command", "args", "cwd", "env", "url",
                "headers", "connect_timeout"}
_DEFAULT_KEYS = {"connect_timeout"}
_TOP_KEYS = {"targets", "defaults"}
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# `$$`, a well-formed `${NAME}`, or a malformed `${` (an error, not literal).
_VAR_RE = re.compile(r"\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$\{")


class ConfigError(ValueError):
    """The config file is missing, malformed, or describes an invalid target."""


@dataclass
class NamedTarget:
    """One entry from the config file: a name plus how to reach it."""

    name: str
    config: TargetConfig
    # Display label built from the file's text *before* ${VAR} expansion, so
    # secrets pulled from the environment never appear in history, the
    # dashboard or downloaded reports.
    label: str = ""


def _expand(value: str, where: str, environ: dict[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        if match.group(0) == "$$":
            return "$"
        var = match.group(1)
        if var is None:
            raise ConfigError(
                f"{where} has a malformed ${{...}} reference (write ${{NAME}}, "
                f"or $$ for a literal $)"
            )
        if var not in environ:
            raise ConfigError(
                f"{where} references ${{{var}}} but environment variable "
                f"{var} is not set"
            )
        return environ[var]
    return _VAR_RE.sub(replace, value)


def _str(value: Any, where: str) -> str:
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise ConfigError(f"{where} must be a string")
    return str(value)


def _str_map(value: Any, where: str, environ: dict[str, str]) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a mapping of name: value")
    return {
        _str(k, f"{where} key"): _expand(_str(v, f"{where}.{k}"),
                                         f"{where}.{k}", environ)
        for k, v in value.items()
    }


def _timeout(value: Any, where: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or value < 0.1:
        raise ConfigError(f"{where} must be a number of seconds >= 0.1")
    return float(value)


def _parse_target(raw: Any, index: int, base_dir: Path,
                  default_timeout: float,
                  environ: dict[str, str]) -> NamedTarget:
    where = f"targets[{index}]"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a mapping")
    unknown = set(raw) - _TARGET_KEYS
    if unknown:
        raise ConfigError(f"{where} has unknown key(s): "
                          f"{', '.join(sorted(map(str, unknown)))}")

    name = raw.get("name")
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise ConfigError(
            f"{where}.name is required: 1-64 letters, digits, '.', '_' or '-'"
        )
    where = f"target {name!r}"

    transport_raw = raw.get("transport", "stdio")
    try:
        transport = Transport(transport_raw)
    except ValueError:
        raise ConfigError(f"{where}: transport must be 'stdio' or 'http'") \
            from None

    args_raw = raw.get("args") or []
    if not isinstance(args_raw, list):
        raise ConfigError(f"{where}: args must be a list")
    args = [_expand(_str(a, f"{where} args"), f"{where} args", environ)
            for a in args_raw]

    command = raw.get("command")
    if command is not None:
        command = _expand(_str(command, f"{where} command"),
                          f"{where} command", environ)

    cwd = raw.get("cwd")
    if cwd is not None:
        cwd_path = Path(_expand(_str(cwd, f"{where} cwd"), f"{where} cwd",
                                environ)).expanduser()
        if not cwd_path.is_absolute():
            cwd_path = base_dir / cwd_path
        cwd = str(cwd_path.resolve())

    url = raw.get("url")
    if url is not None:
        url = _expand(_str(url, f"{where} url"), f"{where} url", environ)

    cfg = TargetConfig(
        transport=transport,
        command=command,
        args=args,
        cwd=cwd,
        env=_str_map(raw.get("env"), f"{where} env", environ),
        url=url,
        headers=_str_map(raw.get("headers"), f"{where} headers", environ),
        connect_timeout=_timeout(raw["connect_timeout"],
                                 f"{where} connect_timeout")
        if "connect_timeout" in raw else default_timeout,
    )
    try:
        cfg.validate()
    except ValueError as exc:
        raise ConfigError(f"{where}: {exc}") from None

    # The label uses the unexpanded text: `${API_KEY}` stays `${API_KEY}`.
    raw_label = TargetConfig(
        transport=transport,
        command=str(raw["command"]) if raw.get("command") is not None else None,
        args=[str(a) for a in args_raw],
        url=str(raw["url"]) if raw.get("url") is not None else None,
    )
    return NamedTarget(name=name, config=cfg, label=target_label(raw_label))


def parse_config(data: Any, *, base_dir: Path,
                 environ: dict[str, str] | None = None) -> list[NamedTarget]:
    """Validate already-parsed YAML data and build the target list."""
    environ = dict(os.environ) if environ is None else environ
    if not isinstance(data, dict):
        raise ConfigError("config must be a mapping with a 'targets' list")
    unknown = set(data) - _TOP_KEYS
    if unknown:
        raise ConfigError(f"unknown top-level key(s): "
                          f"{', '.join(sorted(map(str, unknown)))}")

    defaults = data.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise ConfigError("defaults must be a mapping")
    unknown = set(defaults) - _DEFAULT_KEYS
    if unknown:
        raise ConfigError(f"defaults has unknown key(s): "
                          f"{', '.join(sorted(map(str, unknown)))}")
    default_timeout = (_timeout(defaults["connect_timeout"],
                                "defaults.connect_timeout")
                       if "connect_timeout" in defaults
                       else DEFAULT_CONNECT_TIMEOUT)

    targets_raw = data.get("targets")
    if not isinstance(targets_raw, list) or not targets_raw:
        raise ConfigError("config needs a non-empty 'targets' list")

    targets: list[NamedTarget] = []
    seen: set[str] = set()
    for index, raw in enumerate(targets_raw):
        target = _parse_target(raw, index, base_dir, default_timeout, environ)
        if target.name in seen:
            raise ConfigError(f"duplicate target name {target.name!r}")
        seen.add(target.name)
        targets.append(target)
    return targets


def load_config(path: str | os.PathLike[str], *,
                environ: dict[str, str] | None = None) -> list[NamedTarget]:
    """Read and validate a YAML config file."""
    import yaml

    file = Path(path).expanduser()
    try:
        text = file.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ConfigError(f"config file not found: {file}") from None
    except OSError as exc:
        raise ConfigError(f"could not read config file {file}: {exc}") \
            from None
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{file} is not valid YAML: {exc}") from None
    return parse_config(data, base_dir=file.resolve().parent, environ=environ)
