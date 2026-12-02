# V1.0.1 → V2 compatibility matrix

| Area | v1.0.1 | V2 | Compatible? |
|---|---|---|---|
| MCP tools (default) | 86 | 91: the same 86, unchanged names and parameters, plus `wordlist_catalog`, `methodology_route`, `adapter_run`, `burp_bridge`, `platform` | Yes (additive). Clients pinned to a tool count must update. |
| Optional groups | htb, writeup, shell (96 / 91 tools) | 101 / 96 | Yes (additive) |
| `web_dir_scan` | `wordlist` path; default order | Same parameters, plus `wordlist_profile`. The default selection is the exact v1 order. The result adds `wordlist` (id, sha256, profile) and `wordlist_why`. | Yes. Cache keys change once (the wordlist identity is resolved first), so the first V2 run of a scan cached in v1 re-executes. |
| `ffuf_fuzz` | `(url_with_fuzz, wordlist, extra_args)`, no gate or rate | The same positional parameters plus `wordlist_profile`, `wordlist_purpose`, `approve_state_change`, `max_words`. It is now scope- and CNAME-gated and rate-leased, and comments are stripped. | **Behaviour change.** Denied: `extra_args` that override the target, wordlist, rate, threads, output, proxy, request file or input command; Host-header fuzzing; FUZZ in the host; bodies and non-safe methods without approval. |
| wfuzz fallback | no rate flags | `-t 1 -s <1/rate>` when a rate is leased | Yes (stricter) |
| Methodology skills | 25 (schema v1), 4 KB file budget | 45, all schema v2 and within the 4 KB per-file budget: the 25 v1 skills migrated in V2.1 (additive frontmatter only; ids, bodies and routing unchanged, golden-tested), plus 17 V2 and 3 V2.1 AD packs. | Yes. Skill ids and `status.json` records are unchanged. Schema-v1 files are still accepted by the validator. A v2 node mark adds a `nodes` key inside the existing record. |
| `methodology_next` output | recommendations, blocked, missing_prerequisites, excluded_out_of_scope | `recommendations` still holds only the mode's own `ctf.*`/`bugbounty.*` skills. Added: `shared_recommendations` (V2 packs), `not_applicable_now`, `unavailable`, and per-recommendation `requires_approval`, `never_offered` and `workflow` | Yes (additive keys) |
| `methodology_list` output | the mode's skills | The same rows (mode's own pack only), plus `shared: {count, list}`. `mode='shared'` lists the V2 packs applicable to the current mode. L1 stays under 6 KB. | Yes (additive) |
| `methodology_show` | the full frontmatter | v2 skills hide routing-only keys behind `_routing_metadata`; v1 skills are unchanged | Yes |
| Native skills (`.claude/skills`) | 10 | The same 10, with one-line V2 pointers. The registry maps the V2 methodology ids. | Yes |
| Stores | sessions/<slug>/… | Unchanged. New global metadata `sessions/_wordlists/` (catalog and roots; skipped by `session_list`). Report drafts go in `sessions/<slug>/reports/drafts/`. Platform scope candidates go in `output/platform-scope/`. | Yes |
| Scope engine | central | Unchanged. Every V2 component calls it; nothing in V2 adds authorization. | Yes |
| Evidence and trace schemas | v1 | Unchanged. Adapters record under the tool label `adapter_run` (args carry the adapter name); Burp under `burp_bridge`. | Yes |
| Config and env | v1 | New optional variables only (see `ENGRAMSEC_V2.md`) | Yes |
| Python | 3.14 venv (reused) | Same. No new dependencies. `jsonschema` (already imported by the v1 validator and installed via `mcp`) is now listed explicitly in `requirements.txt`. | Yes |
| `methodology_route` (V2.1) | — | New `query` parameter and `action='patterns'` (AD knowledge patterns; L1 rows, or one pattern by exact id with gate status and sources) | Yes (additive) |
| `adapter_run` nuclei (V2.1) | — | **Behaviour change vs V2:** requires `PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS`. Tags are resolved by EngramSec to validated files; any rejected explicit template refuses the run. | V2-internal (not in v1) |
| `adapter_run` interactsh (V2.1) | — | The token is passed via a temporary 0600 `-config` file instead of `-token`. `PENTEST_MCP_INTERACTSH_TOKEN_FILE` added. | V2-internal |
| `burp_bridge` (V2.1) | — | `import_drop` action. In bug-bounty mode `scan_launch` requires `scan_configuration`. Imported issues carry Burp ids. | V2-internal (additive, stricter) |
| `platform` scope_import (V2.1) | — | Writes `<out>.snapshot.json` and adds `source`/`snapshot` to the result. `out_path` must be `.yaml`/`.yml`. | V2-internal (additive) |
| `http_probe` (V2.1) | resolves any `httpx` on PATH | A binary named `httpx` must pass the ProjectDiscovery identity check, otherwise the curl fallback is used | **Behaviour change** (fix: the Python httpx CLI was being run) |
| `run_command` cancellation (V2.1) | the child could outlive a cancelled call | The child is killed and reaped on cancellation; logged as `cancelled` | Yes (fix) |
