# v1 → v2 skill migration (V2.1)

## What changed

The 25 v1 methodology skills now declare `schema_version: 2`. The migration is
**additive**: keys are inserted before the closing `---` of the frontmatter. Bodies, ids,
triggers, prerequisites, modes and categories are unchanged.

| Key | Source | Mechanical or manual |
|---|---|---|
| `schema_version: 2` | constant | mechanical |
| `negative_triggers: {always: false}` | v1 has no negative triggers, so this is a no-op | mechanical |
| `capabilities.required` / `optional` | Derived from the skill's v1 `tools`. A tool's capability is **required** only when it is the sole capability, it is available and it is mode-compatible; other compatible ones are optional. | mechanical, with an inventory review |
| `risk_gates` | Default `[]`. Manual overrides in `MANUAL_GATES`: business-logic-review and authorization-testing get `gate.state_change`. | **manual** |
| `completion` | `{notes: manual via methodology_mark (v1 semantics)}`: progress stays as in v1 | mechanical |
| `context_budget` | body bytes rounded up to 256 | mechanical |
| `provenance` | ORIGINAL (these files are the project's own) | mechanical |
| `version` / `last_reviewed` | minor version bump (1.0.0 → 1.1.0); the migration date | mechanical |

Tools without a capability mapping are listed by `--inventory` and contribute no capability:
- `endpoint_inventory`
- `session_note`
- `config_status`
- `session_start`
- `trace_list`
- the `shell_*` tools

## Tooling

```
.venv/bin/python scripts/methodology/migrate_skill_v1_to_v2.py --inventory   # report only
.venv/bin/python scripts/methodology/migrate_skill_v1_to_v2.py --apply [--only ID]
```

The script refuses to write a file larger than the 4 KB skill budget and skips files that are
already v2, so it is idempotent.

## Verification

Tests are in `tests/test_v21_ad_migration.py`.
- **Routing equivalence.** `tests/fixtures/v21_routing_golden.json` was recorded **before** the
  migration. It covers six engagement states across CTF and bug bounty: fresh, scanned,
  in-progress, and missing scope. The migrated skills must produce the same `methodology_next`
  routing and the same bodies.
- **Mutation check.** A deliberately firing negative trigger was caught by the golden test.
- **Backward compatibility.** A schema-v1 skill still validates (`validate_skill`).
- **Validator.** The v2 tool check accepts the optional shell-group tools, as the v1 check did.
