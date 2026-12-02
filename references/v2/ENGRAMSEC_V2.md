# EngramSec V2: what was added and how to use it

V2 extends v1.0.1 in place. It adds no new authorization path, no second store and no automatic
execution. Every V2 component routes through the v1 policy:
- the central scope: `Config.scope_check`, `Config.authorize`, `webcore.full_gate`, and the scope
  proxy for crawlers and scanners;
- the runner: `tools/runner.run_command`;
- the rate budget: `webcore.external_rate`;
- redaction: `redaction.py`;
- the existing evidence, trace, finding, inventory and methodology-status stores.

## 1. Wordlist Intelligence Manager (`wordlist_manager.py`)

- **Discovery.** It reads the configured roots:
  - the bundled `wordlists/`;
  - `/usr/share/seclists`, `/usr/share/wordlists`, `/usr/share/dirb/wordlists` and
    `/usr/share/dirbuster/wordlists`;
  - the `PENTEST_MCP_WORDLIST_ROOTS` environment variable;
  - roots added by the operator with `wordlist_catalog(action='add_root')`.

  The walk is bounded (depth 10, 60,000 files) and does not follow symlinks. Symlinks and
  overlapping roots that escape the configured roots are skipped and reported. Files are
  deduplicated by their resolved path.
- **Catalog.** Stored in `sessions/_wordlists/catalog.json`. It holds metadata only, never list
  contents: stable `wl-` ids, SHA-256, a streamed entry count, comment and blank counts,
  encoding, format, collection, license, purpose classification and tech tags. Cached entries are
  revalidated by size, mtime and inode. Files over 8 MB are hashed lazily. The catalog is
  refreshed when a root's mtime changes or after 6 h.
- **Selection.** `wordlist_catalog(action='select', profile=..., purpose=...)` picks a list
  deterministically and returns the reason.
  - Profiles: `default` (the exact v1.0.1 order), `small`, `medium`, `large`, `api`,
    `technology:<tech>`, `custom`.
  - Purposes: `web_content`, `dns`, `parameters`, `backup_config`, `extensions`, `api`.
  - Credential and payload lists are never selected by a profile. An explicit path or `wl-` id
    always overrides the profile, with a warning if the list looks like credentials.
- **Execution.**
  - `web_dir_scan(wordlist_profile=...)` and `ffuf_fuzz(wordlist_profile=..., wordlist_purpose=...)`
    record the wordlist id, path, SHA-256, profile and reason.
  - The list is resolved **before** the cache key is computed, so a changed list invalidates
    cached results (v1 pre-existing issue 2).
  - Lists are streamed; a sanitized copy is made only when the list contains comments, blank
    lines, CRLF line endings or overlong lines.
- **`ffuf_fuzz` hardening** (v1 pre-existing issue 1):
  - the URL is scope- and CNAME-gated, and FUZZ is never allowed in the host;
  - the run holds a rate lease and passes `-rate`;
  - comments are stripped from the wordlist and `-ic` is set;
  - `extra_args` cannot override the target, wordlist, rate, threads, output, proxy,
    request-file or input-command flags;
  - Host-header fuzzing is refused (use `vhost_enum` instead);
  - bodies and non-safe methods need `approve_state_change`;
  - the wfuzz fallback now gets rate flags.
- **Install.** `wordlist_catalog(action='install', install={collection, ref, sha256, dest_root})` downloads only on
  explicit request. It requires a pinned commit or tag and an out-of-band SHA-256. The archive is
  checked for path traversal, links and devices, then installed atomically. It never overwrites
  an existing collection, and nothing is downloaded automatically.

## 2. Universal skill layer (`methodology_v2.py`, `methodology/`)

- **Schema.** `methodology/schemas/skill.schema.json` is one schema covering both versions;
  `schema_version: 2` turns on the v2 checks. Version-2 skills add:
  - `negative_triggers`, `capabilities` (required and optional), and
    `requires_artifacts`/`produces_artifacts`;
  - `auth`, and `workflow` (a DAG of tool, skill, manual, decision and gate nodes);
  - `completion`, `stop_conditions`, `escalation` and `risk_gates`;
  - `context_budget`, `deprecated` and `provenance`.

  All 25 v1 skills remain valid, unchanged, with the same status ids.
- **Registries.**
  - `methodology/capabilities.yaml`: skills request capability ids, never binaries. Each
    capability has a status: available, v2, planned or unsupported.
  - `methodology/policy_gates.yaml` defines three gate kinds:
    - *approval*: `gate.active_scan`, `gate.active_scan_bugbounty`, `gate.state_change`,
      `gate.race_condition`, `gate.third_party_query`;
    - *config*: `gate.oob_interaction`;
    - *unsupported*: credential attacks, relay/coercion, lateral movement, post-exploitation,
      exploitation automation, destructive tests, credentialed collection.
- **Routing.** `methodology_next` keeps the mode's own pack in `recommendations` (the v1 mode-separation
  contract) and puts V2 shared skills in `shared_recommendations`. It also reports:
  - `not_applicable_now` (a negative trigger matched, or the skill is deprecated);
  - `unavailable` (a required capability is planned or unsupported);
  - `requires_approval` and `never_offered` gates on each recommendation.

  Nothing is executed.
- **Workflows.** `methodology_route(action='workflow', skill_id=...)` returns each node's state:
  - tool nodes are derived from the trace;
  - skill nodes from the referenced skill's status;
  - manual nodes are set with `methodology_route(action='mark_node', ...)` and stored inside the
    existing `status.json` record.

  The result lists runnable nodes and the gate nodes waiting for the operator.
- **Packs (17 schema-v2 skills, all original text).**
  - `core.engagement.{kickoff, roe-and-gates, ethical-escalation}`
  - `validation.finding.finding-gate`, `validation.evidence.evidence-hygiene`
  - `reporting.finding.{report-draft, retest}`
  - `web.input.{injection-verification, file-and-path-handling}`, `web.client.cors-csrf-framing`,
    `web.ssrf.ssrf-verification`, `web.tokens.jwt-oauth`, `web.logic.race-condition-assessment`
  - `ad.engagement.ad-methodology`, `ad.adcs.pki-assessment`, `ad.analysis.attack-paths` (this
    one is routed as *unavailable* because its capability is only planned)
  - `network.fingerprint.service-correlation`

  `methodology/taxonomy/wstg.yaml` maps the 12 WSTG categories to their owning skills, using
  ids and links only.
- **Progressive loading.** `methodology_list` only counts shared packs at L1 (`mode='shared'` lists
  them). `methodology_show` hides routing-only metadata. The workflow state is available on demand.
  Every SKILL.md, v1 or v2, stays within 4 KB.

## 3. Adapter contract (`adapters/`)

`adapter_run(adapter, targets, options, approve)` (`adapter='status'` for health) covers:
- `subfinder`, `dnsx`, `naabu` (TCP connect scan), `httpx` (ProjectDiscovery);
- `katana`, `nuclei` (trusted-root templates only, content-validated; V2.1), `interactsh` (operator-owned
  server; the token goes through a 0600 config file, never argv or env; V2.1);
- `ffuf` (delegates to `ffuf_fuzz`).

The contract is documented in `adapters/base.py`. Key points:
- **Scope.** Every target is authorized before it is written to a list file (v1 pre-existing
  issue 3); out-of-scope inputs are dropped and reported. URL tools run through the scope proxy.
- **Binaries.** Identity is verified, so the Python `httpx` CLI is refused (pre-existing
  issue 4). `-duc` is passed everywhere, and nothing is installed or updated.
- **Rate.** The rate comes from the engagement lease.
- **Output.** Output is redacted. Discovered hosts, CNAMEs, redirects and IPs are annotated
  with a scope decision and never authorized.
- **Stores.** Results feed the existing service inventory, endpoint inventory and candidate
  observations.
- **Cache.** Results are cached on adapter, binary, targets, options, pinned-template hash and
  scope hash.
- **nuclei template policy (V2.1, `adapters/nuclei_policy.py`).** One policy covers tags and
  explicit paths.
  - **Roots:** templates come only from `PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS`; none configured
    means refused.
  - **File checks:** traversal and symlinks are refused, and so are malformed YAML and files over
    256 KB.
  - **Content allowed:** http only, with GET/HEAD/OPTIONS on `{{BaseURL}}` paths.
  - **Content refused:**
    - payloads, fuzzing, bodies, raw `unsafe` and race;
    - OAST placeholders;
    - forbidden tags;
    - non-http protocols: code, headless, javascript, file, network, dns, ssl, websocket, whois
      and workflows.
  - **Tag selection:** EngramSec walks the root itself and passes only the validated files with
    `-t`. It never passes `-tags` or a directory. The audit record lists the selected files, the
    rejected ones and their SHA-256.
- **Child environment (V2.1).** Credential-looking `PENTEST_MCP_*` and `HTB_*` variables are
  stripped from every adapter's environment.

## 4. Burp bridge (`burp_bridge.py`, tool `burp_bridge`)

- Uses Burp Professional's REST API on loopback only. The API key is registered as a secret.
- Phases 1–2: `health`, `issue_definitions`, `scan_status` and `import_issues`.
  - Imported issues become candidates, with sanitized request/response evidence.
  - Out-of-scope issues are listed and never imported.
- Phase 3: `scan_launch`.
  - Requires `approve=True`.
  - Every URL is scope- and CNAME-gated, and Burp's scope `include` is limited to exactly those
    URLs.
  - Refused where the scope says `allow_state_change: false` or forbids Burp.
- `import_issues` keeps Burp's `task_id`, `serial_number` and `type_index`. Re-import is
  deduplicated on the sanitized URL.
- **Bug-bounty mode:** `scan_launch` requires a named (throttled) `scan_configuration`. Its gate is
  `gate.active_scan_bugbounty`.
- **`import_drop` (V2.1)** consumes files from the Montoya extension (`integrations/burp-montoya/`)
  in `$PENTEST_MCP_BURP_DROP`. Each file is manifest-verified (fail closed), scope-checked per
  item and re-redacted. Imported items are CANDIDATES. Processed files are archived by SHA-256,
  never deleted.
- The extension compiles against the real Montoya API but has **not** been loaded into a running
  Burp. See `BURP_MONTOYA_DESIGN.md`.

## 5. Platforms (`platforms.py`)

- **`platform(action='scope_import', platform, program, out_path, from_file)`.** Supports HackerOne (API,
  the operator's credentials from `PENTEST_MCP_H1_USERNAME`/`PENTEST_MCP_H1_TOKEN`) and Bugcrowd
  (public target-groups JSON or an offline file).
  - GET requests only.
  - Writes an **inactive** candidate scope YAML with a review banner. Asset types EngramSec cannot
    express are listed rather than guessed.
  - The current engagement scope is never touched. Next step: `scope_validate` →
    `session_start(scope_file=...)`.
  - **Provenance (V2.1).**
    - The raw API response is saved next to the YAML as `<out>.snapshot.json`, and its SHA-256
      is written into the YAML header and the result, along with the source URL and retrieval time.
    - HTTP 429/503 responses honour `Retry-After` for up to 3 retries, each capped at 60 s.
    - Hitting the page cap is reported as `truncated`.
    - Existing files are never overwritten.
- **`platform(action='report_draft', finding_id, platform)`.** Verified findings only. Writes a local
  Markdown draft shaped like the platform's report form. It is **never submitted**.

## Environment variables (all optional)

| Variable | Used by |
|---|---|
| `PENTEST_MCP_WORDLIST_ROOTS` | extra wordlist roots (`:`-separated) |
| `PENTEST_MCP_BIN_<ADAPTER>` | absolute path override for an adapter binary |
| `PENTEST_MCP_INTERACTSH_SERVER`, `PENTEST_MCP_INTERACTSH_TOKEN` | operator-owned interactsh server (token redacted; passed via a 0600 config file) |
| `PENTEST_MCP_INTERACTSH_TOKEN_FILE` | preferred over the env token: absolute, regular file, owned by you, mode 0600/0400 (V2.1) |
| `PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS` | trusted nuclei template roots (`:`-separated absolute dirs); required for nuclei (V2.1) |
| `PENTEST_MCP_BURP_DROP` | drop directory shared with the Montoya extension (absolute, yours, not group/world-writable) (V2.1) |
| `PENTEST_MCP_BURP_URL`, `PENTEST_MCP_BURP_API_KEY` | Burp REST API (loopback only; key redacted) |
| `PENTEST_MCP_H1_USERNAME`, `PENTEST_MCP_H1_TOKEN` | HackerOne read-only API (token redacted) |
