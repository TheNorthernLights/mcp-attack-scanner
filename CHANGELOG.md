# Changelog

All notable changes to `mcp-attack-scanner` are recorded here. This project is
early-stage — versioning follows [Semantic Versioning](https://semver.org),
and pre-1.0 releases may make breaking changes to the CLI or JSON schema
between minor versions.

## [Unreleased]

## [0.2.0] - 2026-12-18

### Added
- **Local web dashboard** (`mcp-attack-scanner ui`): start scans against saved
  or ad-hoc targets, preview a target's tools, watch each attack module run,
  read findings with full evidence, download reports as JSON, and browse
  history. FastAPI backend plus a dependency-free HTML/JS frontend. Locked
  down for a tool that can spawn processes: loopback-only by default,
  per-launch token on every API call, Host-header check against DNS
  rebinding, strict CSP, no CORS, all target-supplied data rendered as text,
  config header values never sent to the browser.
- **YAML config files and multi-target scans**: `scan --config targets.yaml`
  scans every target in the file (`--target NAME` to pick some). `${VAR}` in
  the file pulls secrets from environment variables; a missing variable is an
  error. One unreachable target no longer stops the rest. Example in
  `examples/targets.yaml`.
- **Scan history**: every scan (terminal or dashboard) is saved to a local
  SQLite database, created readable by the current user only, never storing
  header or env values. New `history list | show | delete` commands;
  `scan --no-save` opts out; `--db` / `MCP_ATTACK_SCANNER_DB` choose the file.
- Dashboard scans can be cancelled, and are stopped automatically after
  `ui --scan-timeout` seconds (default 600).
- `scan --fail-on-findings`: exit status 1 when a vulnerability is confirmed,
  for CI pipelines.
- `cwd` (working directory) support for stdio targets.
- Attack module **`prompt_injection_tool_output`**: inspects the content that
  the target's read-shaped tools return and reports a finding when that content
  carries an indirect prompt-injection payload — embedded instructions that
  reference at least one *other* tool on the same server by its exact name AND
  use imperative/directive language aimed at an agent. The module detects the
  payload by inspection only and never acts on it; both signals are required so
  descriptive documentation and instruction-shaped prose are not flagged.
- **HTTP authentication** via a repeatable `--header "Name: Value"` flag on
  `scan`, `list-tools`, and `call-tool`. Headers are threaded through the MCP
  SDK's streamable-HTTP client and sent with every request of the session
  (initialize handshake, `list_tools`, `call_tool`), covering Bearer tokens,
  API keys, and arbitrary custom headers without the scanner interpreting the
  auth scheme. Using `--header` with `--transport stdio`, or passing a header
  string without a colon, is rejected with a clear error.
- Test lab: `vulnerable_mcp_lab` now seeds `meeting-notes.md` with a realistic
  planted injection payload (naming `send_notification`, instructing an agent to
  exfiltrate `credentials.txt`); `clean_mcp_lab` seeds the same document with the
  payload removed, as the false-positive control.

### Changed
- The scan logic moved out of `cli.py` into a shared engine,
  `scanner.py` (`run_scan()`), used by both the CLI and the dashboard.
  Single-target `scan` output and JSON format are unchanged.
- `scan` now saves every scan to local history by default (`--no-save` to
  opt out).
- New runtime dependencies: `pyyaml`, `fastapi`, `uvicorn`.

### Fixed
- `prompt_injection_tool_output` evidence now keeps the whole paragraph that
  carries the payload. It previously kept only lines with a directive word or
  a tool name, which dropped the line naming the file to steal and the
  attacker's URL. Detection itself is unchanged.
- Test config sets `asyncio_default_fixture_loop_scope`, fixing a fresh-clone
  test failure with pytest-asyncio 1.x.
- `scan` now runs all three attack modules and merges their findings; the
  vulnerable lab yields 3 findings and the clean lab still yields 0.

## [0.1.0] — 2026-08-06

Initial public release. A working proof-of-concept, not a stable production
tool.

### Added
- `MCPClient`: a thin async wrapper over the official `mcp` SDK that connects
  to a target MCP server over **stdio** (spawn a subprocess) or **streamable
  HTTP** (connect to a remote endpoint) and performs the `initialize`
  handshake. Transport choice is confined to `connect()`, so everything above
  it is transport-agnostic.
- Attack module **`tool_chain_exfil`**: dynamically discovers read-shaped and
  send-shaped tools on the target, drives a `read → send` chain, and reports a
  finding only when the send call succeeded and carried the exact bytes the
  read call returned.
- Attack module **`permission_escalation`**: probes identity-scoped read tools
  (`get_user_record(user_id=…)` and similar) with two different identifiers
  and reports a finding only when both calls succeed with substantive,
  refusal-free responses that still differ once the identifiers themselves are
  stripped.
- CLI (`mcp-attack-scanner`) with three subcommands:
  - `list-tools` — enumerate the target's tools.
  - `call-tool` — invoke a single tool (debug helper).
  - `scan` — run every implemented attack module and render a combined report.
- Human (via `rich`) and machine-readable JSON output for every command.
- `--verbose` flag to surface the target subprocess's own stderr (off by
  default so a chatty server does not obscure findings).
- `--connect-timeout` flag (default 30s) bounding the initialize handshake.
- Preflight connection check in `scan`, so an unreachable target produces one
  clean error instead of one "module raised" entry per attack module.
- Friendly, non-traceback error messages for the common failure modes
  (missing `--command`/`--url`, unknown executable, connection refused,
  handshake timeout, unknown tool name, malformed `--arg`).
- Test lab: **`vulnerable_mcp_lab`** — a deliberately-vulnerable FastMCP
  server with two intentional flaws (one per attack category), fully
  sandboxed (path-traversal-safe file tools, simulated-only "send" tool,
  invented users with never-issued SSN-shaped values).
- Test lab: **`clean_mcp_lab`** — a defended counterpart with egress control
  on the send path and enforced identity scoping; the scanner reports 0
  findings against it (false-positive check).
- `serve_http.py` helper that runs either lab over streamable HTTP for
  transport-parity testing.
- Test suite: 52 tests covering the CLI, both attack modules' selection /
  confirmation heuristics, and end-to-end runs against both labs.

[0.1.0]: https://github.com/TheNorthernLights/mcp-attack-scanner/releases/tag/v0.1.0
