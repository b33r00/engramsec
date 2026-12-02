# Current project map (v1.0.1 baseline, as found in the code)

Code and tests are authoritative. README claims were checked against them, and discrepancies are
listed in `V2_BASELINE_AUDIT.md`.

## Process and initialization

- `server.py`: MCP entrypoint (`mcp = MCPServer("pentest-mcp")`, `mcp.run()` at the end).
  - It loads `.env` before anything else.
  - It wraps `mcp.tool` once (`_tool`, around line 105): credential arguments in `SECRET_ARGS` are
    registered in `redaction.py` before the tool body runs, and responses pass through
    `redaction.deep_redact_registered` + `redact_argv`.
  - Optional tool groups (`PENTEST_MCP_TOOL_GROUPS=htb,writeup,shell`) are gated by
    `_optional_tool`.
  - 101 decorator sites; 86 tools are registered by default.
- `cli.py`: the `ctf-recon` CLI, which calls the same core functions. `scripts/<area>/*.py` are
  thin wrappers.

## Policy and execution boundary

| Concern | Where |
|---|---|
| Central scope decision | `config.Config.scope_check` → `scope.py` (`active_policy`, `Policy.check`, `parse_target`, `resolve_host`). `Config.authorize` adds CTF hostname→address association. |
| Mode policy for subprocesses | `config.Config.policy_denial` (intrusive markers, nmap allowlist, explicit target + argv IPv4 literals, port/protocol, scope-file `forbid_tools`). Shared by `tools/runner.py` and `shell.py`. |
| Subprocess runner | `tools/runner.run_command`: argv only, timeout, secret registration, redacted activity log `logs/activity.ndjson`. |
| Web network policy | `tools/webcore.py`: `full_gate` (scope + CNAME), `fetch` (re-checks every redirect hop, method gate, rate limiter), `external_rate` (lease on the engagement rate budget, `ratelimit.py`), `scope_proxy.py` for browsers/katana. |
| Redaction | `redaction.py` (secret registry, patterns, `deep_redact`, `redact_argv`); `evidence.sanitize_cmd`, `evidence.redact_secrets`. |
| Dependency detection | `dependency_manager.py` + `tools_config.yml` (report-only by default; auto-install only with `PENTEST_MCP_AUTO_INSTALL=1` + sudo -n). |

## Engagement state, evidence and artifacts

| Store | Module | Location |
|---|---|---|
| Session / engagement pin | `session.py` (`engagement_dir`, `get_current_session`, per-process `_PIN`) | `sessions/<slug>/state.json`, `journal.ndjson`, `sessions/_current.json` |
| Evidence + findings | `evidence.py` (`store_evidence`, `store_evidence_file`, `add_finding`, candidate/verified status) | `sessions/<slug>/raw/`, `findings/` |
| Integrity hash chain | `evidence_integrity.py` | `integrity/manifest.jsonl`, reports, anchors |
| Execution trace | `trace.py` (`finalize_tool`, `record_op`, `list_events`) | `trace.ndjson` |
| Checkpoint / resume / hypotheses | `engagement.py` | `state/` |
| Artifact index (derived) | `artifact_index.py` (SQLite FTS5, contentless) | `state/artifact_index.sqlite` |
| Scan cache | `scan_cache.py` (fingerprint incl. binary identity, wordlist SHA-256, scope SHA-256) | per engagement |
| Web endpoint inventory | `inventory.py` | `web/inventory.json` |
| Service inventory | `service_inventory.py`, `tools/services/inventory_api.py` | per engagement |
| Metrics / output flags | `metrics.py`, `output_flags.py` | `metrics/` |

## Methodology and skills

- `methodology.py` + `methodology/`:
  - `catalog.yaml` indexes 25 skills (15 `ctf.*`, 10 `bugbounty.*`) and 9 decision trees in `trees/`;
  - frontmatter schema `schemas/skill.schema.json`; SKILL.md files are 4 KB max; references are paged.
- The engine evaluates declarative `triggers`/`prerequisites` against the engagement (`Context`,
  `evaluate`). It derives progress from the trace (`derive_progress`, 6 statuses) and stores manual
  marks in `sessions/<slug>/methodology/status.json`. It never executes anything
  (`executed: false`).
- `skills.py` + `methodology/native_skills.yaml`: 10 thin Claude Code skills in `.claude/skills/`
  (`skill_suggest`, `skill_context`, `context_report`). These are the host layer; methodology
  content stays in `methodology/`.
- Wordlists: `tools/web.py` (`_COMMON_WORDLISTS` fallback order, `_derived_wordlist`, scope
  filtering) plus the bundled `wordlists/web-small.txt` and `vhosts-small.txt`.
  `tools/web_surface.py` uses the vhost list.

## Tests

`tests/run_all.py` runs 20 suites against throwaway session stores (`PENTEST_MCP_SESSIONS_DIR`
temp) and fails if the real `sessions/` changes. Local labs: `tests/web_lab.py`, `dns_lab.py`,
`service_lab.py`.

## V2 / V2.1 additions (branch `v2-dev`, unreleased)

All V2 modules call the central policy above; none adds a store or an authorization path.

| Concern | Where |
|---|---|
| Wordlist catalog | `wordlist_manager.py` → `sessions/_wordlists/` (per-host metadata, not evidence). Tool `wordlist_catalog`. |
| Skill schema v2, routing, DAG workflows, AD knowledge patterns | `methodology_v2.py`, `methodology/capabilities.yaml`, `policy_gates.yaml`, `methodology/ad/knowledge/patterns.yaml`. Tool `methodology_route`. All 45 skills are schema v2: 25 migrated from v1, 17 added in V2 and 3 in V2.1. |
| v1 → v2 skill migration | `scripts/methodology/migrate_skill_v1_to_v2.py` (`--inventory`/`--apply`); `tests/fixtures/v21_routing_golden.json` |
| External tool adapters | `adapters/` (`base.py` contract, `projectdiscovery.py`, `nuclei_policy.py`; `child_env`, `secret_config`). Tool `adapter_run`. |
| Burp | `burp_bridge.py` (REST and `import_drop`), `integrations/burp-montoya/` (Java). Tool `burp_bridge`. |
| Platforms | `platforms.py` (scope import with snapshot and SHA-256, report drafts). Tool `platform`. |
| Execution boundary changes | `tools/runner.py`: the child is killed on cancellation. `tools/web.py`: `http_probe` identity-checks `httpx`. |
