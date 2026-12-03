# Changelog

All notable changes to EngramSec are documented here. Versions follow
[Semantic Versioning](https://semver.org/).

## [2.0.0] — unreleased

First official V2 release. The release date is set when the `v2.0.0` tag is created. V2 is a
substantial, **additive** evolution of the V1 core: all 86 v1 tools keep their names and
parameters (86 + 5 new = 91), every active operation still goes through `Config.scope_check` and
`tools/runner.py`, and there is no second store or authorization engine. Details:
`references/v2/ENGRAMSEC_V2.md`; compatibility: `references/v2/COMPATIBILITY_MATRIX.md`; open
items: `references/v2/V2_GAP_REPORT.md`.

**Release summary.**
- **Methodology library grows to 51 native schema-v2 skills** across new domains (LLM/agentic/MCP,
  mobile, CI/CD supply-chain, smart-contract) alongside the existing web/API/AD/network/CTF packs,
  served through one resolver with progressive disclosure.
- **Four reference namespaces** behind `methodology_show`/`methodology_route`: `native:`,
  imported `upstream:` (16, verbatim-with-omissions), adapted `adapt:` (30 + 15 mapped resources),
  and an **optional local-only `private:`** library the operator configures on their own machine
  (not distributed, not tracked by Git). Routing is mode-aware (CTF vs bug-bounty do not cross).
- **Wordlist Intelligence Manager**, adapter contract, read-only platform importers, and a Burp
  Montoya extension (see the per-area entries below).
- **Scope, evidence integrity, secret redaction and the read-only posture are unchanged** and
  enforced in both modes.
- **Token efficiency:** metadata-first routing, on-demand skill bodies, references loaded only when
  named, bounded per-host private reference lists, wordlist **paths** (never contents) to tools,
  and compact evidence summaries. Byte figures are measured; token figures remain labelled
  estimates (~4 bytes/token) — no authoritative model-token counts are claimed.

**Verified vs. not-yet-live-tested** (do not read the latter as production-tested):
- **Verified for real:** 51 native skills validate; `upstream:`/`adapt:` importer `--check` locks
  match on every hash; `ffuf` runs against a 127.0.0.1 fixture through `web_dir_scan`/`ffuf_fuzz`/
  `adapter_run`; the private resolver + Wordlist Manager end-to-end on localhost; the Wordlist
  Manager against a real local wordlist tree. Full suite: **2,979 passed, 0 failed, 11 skipped**.
- **Mock / fake-binary only (not live-tested):** the Burp REST bridge (mock transport); the
  HackerOne/Bugcrowd importers (mock transport — imports are inactive candidates that never
  authorize); ProjectDiscovery tools dnsx/naabu/httpx/katana/nuclei/interactsh (fake-binary tests
  where the real binary is absent).
- **Compiles + round-trips in tests, not yet loaded in a running Burp:** the Montoya extension.

Licensing/provenance questions recorded in `references/THIRD_PARTY_PROVENANCE.md` (PolyForm Shield
interaction with CC-BY-SA/MIT components; the OWASP Smart Contract Top 10 CC-BY-NC-SA citation)
remain **open for human review** and are not resolved by this release.

The detailed, dated development log for this release follows.

### Added
- **Wordlist Intelligence Manager** (`wordlist_manager.py`):
  - Bounded, symlink-safe discovery of local roots, and a metadata-only catalog (id, SHA-256,
    entry counts, license, purpose).
  - Deterministic profiles that explain their choice, with the v1.0.1 default order preserved.
  - An explicit pinned and checksummed install workflow.
  - New MCP tool `wordlist_catalog` (install is its explicit `action='install'`); CLI `ctf-recon wordlists`.
- **Skill schema v2** in one schema (`schema_version: 2`):
  - Negative triggers, capability requests, DAG workflows, completion and stop conditions,
    risk gates, context budget, deprecation and provenance.
  - `methodology/capabilities.yaml` and `methodology/policy_gates.yaml`.
  - `methodology_next` keeps the mode's own pack in `recommendations` (v1 contract) and adds
    `shared_recommendations`, `not_applicable_now`, `unavailable` and per-recommendation gates;
    `methodology_list` counts shared packs at L1 (`methodology_list(mode='shared')` lists them).
  - New MCP tool `methodology_route` (capabilities, workflow, mark_node, validate).
- **17 original schema-v2 skills** in the packs core, validation, reporting, web, ad and network;
  a WSTG category index (ids and links only); native skills point to them.
- **Adapter contract** (`adapters/`):
  - Adapters: subfinder, dnsx, naabu, ProjectDiscovery httpx, katana, nuclei, interactsh and ffuf.
  - Per-target scope checks before list files, verified binary identity, rate lease, scope proxy
    for URL tools, and discovered assets never authorized.
  - MCP tool `adapter_run` (`adapter='status'` for health); CLI `ctf-recon adapter`.
- **Burp bridge** (`burp_bridge.py`, MCP `burp_bridge`): loopback REST health, issue definitions,
  scan status, and candidate issue import with sanitized evidence; gated scan launch. The Montoya
  extension was designed only in V2 (source added in V2.1).
- **Platform integration** (`platforms.py`): read-only HackerOne/Bugcrowd scope import into an
  inactive candidate scope file ; verified-only, never-submitted
  report drafts (one MCP tool `platform`, actions `scope_import` and `report_draft`).

### Changed
- `ffuf_fuzz` is hardened:
  - scope and CNAME gate, rate lease, comment-free wordlist with `-ic`;
  - `extra_args` deny list; Host-header fuzzing refused;
  - bodies and non-safe methods need `approve_state_change`.
  
  **Behaviour change**: `extra_args` containing `-w`, `-u`, `-x`, `-o`, `-rate`, `-t`, `-request`,
  `-input-cmd` and similar flags is now denied.
- `web_dir_scan` resolves the wordlist before computing the cache key, so a changed list
  invalidates cached results. Wordlists are streamed instead of read whole.
- The wfuzz fallback now receives rate flags.
- Default MCP registration grows from 86 to 91 tools. Descriptions stay at most 250 characters,
  and tool metadata stays at least 40% below the v1 baseline (40.2%: little headroom left).

### V2.1 hardening, completion and verification pass (unreleased)

Details: `references/v2/V2_HARDENING_REPORT.md`.

#### Security
- **interactsh token never on argv or in the child's environment.** It is written to a 0600
  `-config` file in a private 0700 temp dir, which is removed on success, failure, timeout and
  cancellation. `PENTEST_MCP_INTERACTSH_TOKEN_FILE` (owner-only file) is preferred over the env
  variable; tokens with whitespace or control characters are refused.
- **nuclei: one trusted-template policy** (`adapters/nuclei_policy.py`) for tags and explicit paths.
  - Operator-configured roots (`PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS`).
  - Traversal and symlink refusal, YAML content validation, and safe-method http only.
  - Tag selection is resolved by EngramSec into validated files (`-t` only).
  - The audit record lists every selected and rejected template.
  - **Behaviour change:** nuclei without configured roots is refused.
- Adapter child processes no longer inherit credential-looking `PENTEST_MCP_*`/`HTB_*` variables.
- `run_command` kills and reaps the child when the calling task is cancelled.
- `http_probe` no longer runs a non-ProjectDiscovery `httpx` (e.g. the Python httpx CLI). It uses
  the identity check and falls back to curl.

#### Added
- AD packs `ad.reference.attack-classes`, `ad.validation.ad-finding-validation` and
  `ad.reporting.ad-report-fields`.
- `methodology/ad/knowledge/patterns.yaml`: 16 sourced AD knowledge patterns, with preconditions,
  indicators, evidence, interpretation, confidence limits and gates. Not an exploitation catalogue,
  and validated against exploit-tool strings. Queried via `methodology_route(action='patterns', query=...)`
  and `ctf-recon methodology patterns`.
- The 25 v1 methodology skills are migrated to schema v2 (`scripts/methodology/migrate_skill_v1_to_v2.py`,
  additive frontmatter only). A routing-equivalence golden test is recorded before the migration.
- Burp Montoya extension source (`integrations/burp-montoya/`, offline Gradle build against the local
  Burp jar) and `burp_bridge(action='import_drop')`. It compiles and passes its tests but has
  **not been loaded into a running Burp**.
- Platform scope import saves a raw snapshot with its SHA-256, the source URL and the retrieval
  time, honours `Retry-After` on 429/503 (bounded), and reports truncation.
- The Burp issue import keeps the Burp task/serial/type ids and deduplicates on the sanitized URL.
  In bug-bounty mode a scan launch requires a named `scan_configuration`.
- The wordlist catalog reports identical-content files (`same_content_as`, `duplicate_content_groups`)
  and per-row confidence.
- Tests: `test_v21_hardening.py`, `test_v21_ad_migration.py` and `test_v21_local_validation.py`
  (real wordlists, real ffuf on 127.0.0.1, real javac/java).
- `jsonschema` is listed in `requirements.txt` (it was already imported).

#### Release-readiness audit (2026-12-02)
- AD pattern sources verified online. Corrections:
  - delegation and S4U are cited to MS-SFU and MS-ADA2 (not MS-KILE or MS-ADTS);
  - flag names now match the spec (`ADS_UF_*`).
- The README documents the V2 setup: wordlist roots, optional ProjectDiscovery tools, and building
  and loading the Burp extension.
- Decision record: `references/v2/V2_RELEASE_READINESS.md`.

#### Stabilization before commit (2026-12-02)
- **Fix: `web_dir_scan` could silently lose ffuf results.** With concurrent worker threads, ffuf 2.1.0 sometimes
  omits a result from its `-o` JSON file, while its per-result stdout stream stays complete. This was reproduced
  in isolation: 8 of 80 runs at `-t 50` lost one result; 0 of 80 at `-t 1`; the request was always served and
  ffuf logged no error. It was the cause of the intermittent `test_p6_web` "found /admin, /backup.zip,
  /config.php.bak, /.git/HEAD" failure, and in real scans it could drop discoveries. ffuf now also runs with
  `-json`, and `_parse_scan_output` merges the stdout records with the file, deduplicated by URL. The raw `-o` file
  is still stored unchanged as evidence; normalized results carry the full set. A deterministic parser check was
  added to `tests/test_p6_web.py`; no assertion was relaxed.
- **Licence correction:** OWASP Smart Contract Top 10 is CC BY-NC-SA 4.0 (its `LICENSE.md`), not CC BY-SA. The
  catalog `source_registry` and the `web3.contract.smart-contract-review` attribution were corrected. The host cites
  it by title and link only. `THIRD_PARTY_NOTICES.md` now lists the four OWASP standards and the MCP spec cited
  by the V2 domain hosts, and states that the CC BY-SA label on OWASP-citing native files is a project choice
  for its own wording.

#### Skill integration batch 1 (2026-12-02)
- Five existing skills deepened (2.0.0 → 2.1.0), each with one on-demand `references/*.md`. No new skills and
  no MCP tool changes:
  - `validation.finding.finding-gate`: layer-ordering control, primitive vs. impact, retraction record, verdict mapping, minimal reproduction;
  - `validation.evidence.evidence-hygiene`: three evidence data classes; Burp MCP output is not evidence;
  - `reporting.finding.report-draft`: proven-claims-only wording, cold-start steps, remediation with CWE/ASVS ids;
  - `web.input.injection-verification`: one-variable differential discipline, encoded reflection, WSTG-ERRH-01;
  - `web.ssrf.ssrf-verification`: out-of-band-only confirmation, Collaborator as an unrecorded operator option.
- `references/v2/BURP_MCP_INTEGRATION.md`: official Burp MCP server tools, the scope and evidence boundary, the
  capability mapping, and coexistence with the EngramSec extension.

#### Upstream skill ADAPT batch — Domain 4: CI/CD, MCP, agentic, LLM, mobile, Web3, token + resources (2026-12-02)
- Same `adapt:` namespace, importer and lock; IMPORT batch and Domains 1–3 byte-identical (importer rewrote none of
  their outputs). **7 references imported, 1 skill deferred, 15 non-skill resources hash-pinned and mapped/adopted.**
- **6 new EngramSec-authored native hosts** (schema v2, modes ctf + bugbounty, each ≤ 4 KB, references on demand):
  `ai.llm.llm-application-review`, `ai.agentic.agentic-app-review`, `ai.mcp.mcp-server-review`,
  `supplychain.cicd.pipeline-review`, `mobile.app.mobile-app-review`, `web3.contract.smart-contract-review`.
  OWASP-citing hosts declare `CC-BY-SA-4.0` (project convention for its own wording; no OWASP text reproduced),
  the MCP host `LicenseRef-pentest-mcp-original`;
  registered in `methodology/native_skills.yaml` (LLM/agentic/MCP/mobile/Web3 under `api-security`, CI/CD under
  `web-enumeration`). The skill schema's id pattern gains the `ai|mobile|web3|supplychain` prefixes (additive); the catalog source
  registry gains OWASP LLM Top 10, MCP spec, OWASP CI/CD Top 10, OWASP MASVS and OWASP Smart Contract Top 10.
- References (`claude-bug-bounty`@82f4512, MIT): `cicd-security`, `mcp-server-audit`, `agentic-app-audit`,
  `llm-redteam`, `mobile-pentest` (Android-focused), `web3-audit`, `meme-coin-audit`.
- **Policy omissions** (26, marked + hashed): CI/CD exfil/command payloads, runner takeover + metadata credential
  theft, malicious package publishing, role assumption, exfil chains, workflow-run triggering; MCP `rm -rf` example
  and PoC wording; agentic metadata-fetch example and completed-destructive-action proofs; LLM corpus-runner rows,
  jailbreak persona corpus, guardrail/filter-evasion techniques; mobile pinning-bypass tooling and hooks, use of
  discovered keys/passwords, attacker-hosted deeplink and JS-bridge token theft, signer hooking/reimplementation;
  Web3/token PoC templates reframed to local fork/fixture only.
- **Mode separation:** new manifest keys `modes`, `mode_notes` (per-mode procedure differences, surfaced by
  `resolve` as `mode_note` and by `methodology_show` as `mode_notes`) and `capabilities` (validated against
  `capabilities.yaml`); the resolver honours per-entry `modes`. New unsupported gate `gate.onchain_transaction`;
  new policy intents: on-chain broadcast/drain, secret exfiltration, SSL-pinning/root-detection bypass (not
  offered), flood/stress-test (destructive).
- **Resources:** `ADAPT_MANIFEST.yaml` `resources:` + `ADAPT_LOCK.json` `resources` (audit unit hash + per-file
  hashes, nothing copied): `pentest-skills` `schemas/` and `templates/` mapped
  (`references/v2/ADAPT_RESOURCE_MAPPINGS.md`); `webapp-testing-checklist` `evals/` README + 12 cases re-expressed as
  deterministic guardrail tests (`tests/test_adapt_resources.py`, added to `tests/run_all.py`).
- **Deferred:** `web-pentest-sample` (audit: concept only, already adopted natively; text drives rejected scripts).
- Tests: `tests/test_adapt_import.py` adds `test_domain4` (routing in both modes, per-mode notes, negative triggers,
  prohibited-intent flags, chains, on-demand loading) and Domain 4 removed-text assertions; the native-skill count
  assertions in `test_adapt_import.py` and `test_upstream_import.py` move from 45 to 51 (the 6 new hosts).
- Docs: `references/v2/ADAPT_SKILL_IMPORT.md`, `SKILL_COVERAGE_MATRIX.md`, `ADAPT_RESOURCE_MAPPINGS.md`,
  `THIRD_PARTY_NOTICES.md`, `references/THIRD_PARTY_PROVENANCE.md`.

#### Upstream skill ADAPT batch — Domain 3: Active Directory (2026-12-02)
- Same `adapt:` namespace and deterministic importer; IMPORT batch + Domain 1/2 untouched. **3 references, 0 deferred.**
- All from `claude-active-directory`@`444b2a0` (MIT, Evaluris Solutions Group), attached to the **native ctf-mode
  AD hosts** (distinct from the four batch-1 `upstream:` AD skills — no duplication):
  - `ad-recon` → `ctf.active-directory.ad-read-only-enumeration`: DNS/DC SRV, forest/trust posture, LDAP channel
    posture, the LDAP filter cookbook (SPN / pre-auth / unconstrained-constrained-RBCD delegation / gMSA /
    group-membership *candidate identification*), SMB signing, BloodHound collection choice;
  - `ad-pentest` → `ad.engagement.ad-methodology`: ROE-first engagement workflow, critical rules, skill map,
    hybrid-identity note, reporting standards;
  - `ad-cs-pki` → `ad.adcs.pki-assessment`: enterprise-CA inventory, template permissions, the ESC1–ESC11
    conceptual matrix, per-ESC evidence bundle (redacted), redaction hygiene, reporting.
- **Policy omissions** (marked + hashed): `ad-recon`'s Kerberoast "TGS + offline crack" line → candidate
  identification; `ad-pentest`'s credential-access/escalation/lateral phase cells (reframed to read-only
  identification), its A→B→C crack/spray/coerce/ticket-abuse escalation playbook, and its offensive tooling
  table (NetExec/CrackMapExec/Impacket/Rubeus/ntlmrelayx/mitm6); `ad-cs-pki`'s ESC8 "relay prerequisites you
  demonstrated" evidence line → relay-surface posture identification only. No credential theft, spraying,
  cracking, coercion/relay, lateral movement, post-exploitation, ticket abuse or domain-takeover automation is
  imported or enabled; prohibited AD intents (dcsync/spray/relay) are flagged against `policy_gates.yaml` and
  never routed to an executor.
- AD hosts are ctf-mode, so AD references resolve in ctf mode and are excluded in bugbounty mode (verified).
- Tests: `tests/test_adapt_import.py` → 347 checks (adds `test_ad_domain`: 11 ctf routing scenarios, mode gating,
  prohibited-intent flags, chaining, on-demand loading). The policy BANNED set now also covers AD offensive tools.
- Docs: `references/v2/ADAPT_SKILL_IMPORT.md`, `references/v2/SKILL_COVERAGE_MATRIX.md`.

#### Upstream skill ADAPT batch — Domain 2: authentication, API, authorization, client-side (2026-12-02)
- Continues the `adapt:` namespace and the deterministic slice-aware importer (no second system; the IMPORT
  batch and Domain 1 are untouched). **12 new served references + 2 deferred.**
- **Dedicated references** (host in parens):
  - authorization: `web2-idor-bola`, `web2-broken-auth` (bugbounty.authorization.authorization-testing);
  - tokens / SSO: `web2-oauth-oidc`, `web2-saml-sso` (web.tokens.jwt-oauth);
  - API: `web2-api-misconfig` (mass assignment, JWT none / alg-confusion, prototype pollution, CORS) and
    `graphql-audit` (bugbounty.api.api-security-review);
  - authentication: `web2-ato`, `web2-mfa-bypass` (bugbounty.authentication.authentication-testing);
  - JavaScript/client recon: `jsmax` (bugbounty.web.web-surface-mapping);
  - chaining (impact correlation of verified findings): `bug-chaining`, `vuln-chaining`
    (validation.finding.finding-gate; prerequisite finding:verified);
  - research methodology: `pentest-research` (network.fingerprint.service-correlation).
  - The seven new `web2-vuln-classes` auth/API slices are carved from the same 82f4512 source (14 slices now).
- **Deferred, with reasons** (recorded + hashed, not distributed): `web2-recon` (duplicates native recon and is
  an active-scan/VCS-dumping/`php://filter`/cron pipeline EngramSec runs only through its own scoped tools) and
  `client-reverse` (reversing client-side request-signing + defeating anti-bot tokens = evasion, which EngramSec
  forbids). The Claude-BugHunter `web2-recon` copy (UNKNOWN licence, U-2) was not used — only the clean upstream
  MIT copy.
- **Policy splitting** keeps detection / verification / impact-correlation and removes: OTP / reset-token
  brute force, a race PoC, GraphQL batching OTP-brute + depth-bomb + WAF bypass + the autonomous sweep script,
  `bug-chaining` cloud post-exploitation / lateral / supply-chain patterns (D, F, L, N, O) and its SQLi→RCE
  ladder (`INTO OUTFILE` / `xp_cmdshell`), the chaining skills' exploit-development hand-offs (re-pointed to
  finding-gate), `pentest-research`'s exploit-framework source row, and `jsmax`'s exploitation phase. Each
  omission is marked inline and hashed in `ADAPT_LOCK.json`.
- `methodology_route(action='resolve')` keeps merging IMPORT + ADAPT; the shared entrypoint now routes the
  work-order examples (GraphQL/BOLA/JWT/OAuth/SAML/ATO/MFA/JS-recon/chaining). The importer now records
  `status: deferred` entries (verified + hashed, no served file).
- Tests: `tests/test_adapt_import.py` extended to 292 checks (Domain-2 routing, deferred handling, chaining,
  policy). One existing native assertion in `tests/test_native_skills.py` was updated (not weakened): the API
  host now also offers the GraphQL / API-misconfig references *by name*, so the exact-match on its reference
  list became a presence + names-only check.
- Docs: `references/v2/ADAPT_SKILL_IMPORT.md`, `references/v2/SKILL_COVERAGE_MATRIX.md`.

#### Upstream skill ADAPT batch 1 — web injection & input handling (2026-12-02)
- The ADAPT-class entries in `references/v2/SKILL_IMPORT_MATRIX.csv` are adapted (not copied whole):
  a source that mixes in-policy methodology with out-of-policy material, or one file covering many
  vulnerability classes, is split. This batch covers the web injection / input-handling gap.
- **8 adapted references** in `third_party/adapt/<repo>/<name>.md`, each attached to a native host skill:
  - seven **dedicated per-vulnerability-class** slices carved from `upstream-claude-bug-bounty`
    `web2-vuln-classes` @`82f4512`: XSS, SQL injection, SSTI, CSS injection, insecure deserialization
    (hosts `web.input.injection-verification`), file upload and LFI / path traversal
    (host `web.input.file-and-path-handling`);
  - one whole-file umbrella, `pentest-skills` `vuln-hunting` @`0776970` (per-endpoint discovery), attached
    to `web.input.injection-verification` and `bugbounty.input-validation.input-handling-review`.
- Policy splitting keeps detection, root-cause, fingerprint/triage tables, where-to-test and read-only
  verification; it removes weaponisation (RCE/gadget payloads, exfil payloads, LFI→RCE chains, exploit-tool
  invocations, WAF-evasion tooling, credential-attack blocks, attacker-hosted pages) as marked
  `[EngramSec omission ...]`. Each slice records a slice SHA-256; each omission records the removed text's
  SHA-256. Hashes in `third_party/adapt/ADAPT_LOCK.json`.
- A new `adapt:` namespace runs alongside the IMPORT batch's `upstream:` namespace; the IMPORT batch
  (`third_party/skills/`), its manifest, lock and tests are untouched.
- `adapt_skills.py` provides serving (`methodology_show(host, reference='adapt:<id>')`, untrusted banner +
  provenance + slice + harness map; modified file refused), registry validation (in
  `methodology_route(action='validate')`), and a resolver. `methodology_route(action='resolve', query=...)`
  now merges IMPORT and ADAPT routing into one ranked answer (`adapt_skills.merge_resolved`). Host and
  `skill_context` reference listings include the adapted refs. Native SKILL.md files are unchanged.
- `scripts/import_adapt_skills.py` regenerates the files from pinned clones (slice + omission anchors are
  exact and unique; any mismatch aborts); `--check` detects drift.
- Tests: `tests/test_adapt_import.py` (12 areas incl. per-class routing, on-demand loading, chaining, policy).
- Design: `references/v2/ADAPT_SKILL_IMPORT.md`.

#### Upstream skill import batch 1 (2026-12-02)
- The 17 IMPORT-class skills from `references/v2/SKILL_IMPORT_MATRIX.csv` were reviewed. **16 are imported** as
  third-party, on-demand references in `third_party/skills/<repo>/<skill>.md`, each attached to a native host skill.
  **1 is deferred by policy:** `poc-building` (it produces standalone exploit scripts and depends on upstream
  exploit-development).
- The text is verbatim upstream MIT text, except for 28 marked policy omissions in 8 files. The omissions cover
  credential attacks, weaponisation and chaining handoffs, WAF bypass, DoS tests, AD lateral movement and
  persistence, and banned tool names. Each file carries a provenance header, and each repository directory keeps
  its `LICENSE`. Hashes are recorded in `third_party/skills/IMPORT_LOCK.json`.
- Registry: `third_party/skills/MANIFEST.yaml` records each skill's hosts, triggers, negative triggers,
  taxonomy, prerequisites, related skills, risk level and omissions. `scripts/import_upstream_skills.py`
  regenerates the files from pinned clones; `--check` detects drift.
- `upstream_skills.py` provides:
  - serving through `methodology_show(host, reference='upstream:<id>')`, with an untrusted-content banner,
    provenance and a harness map; a modified file is refused;
  - registry validation, included in `methodology_route(action='validate')`;
  - a resolver, `methodology_route(action='resolve', query=...)`. It ranks references and their hosts, filters
    by mode, honours negative triggers, reports prerequisites against the engagement state, flags out-of-policy
    intents against `policy_gates.yaml`, and executes nothing.
- Host and `skill_context` reference listings include the upstream refs. Native SKILL.md files are unchanged.
- Fixed a bug that predates this batch: `methodology_route()` with its default `capabilities` action raised a
  NameError (`get_config` undefined).
- Tests: `tests/test_upstream_import.py`.
- Design: `references/v2/UPSTREAM_SKILL_IMPORT.md`.

## [1.0.1] — 2026-12-01

Security and reliability hotfix from the first external validation (a HackMyVM lab).
This is not V2 development: no new integrations, wordlists or skill trees.

### Security (P0)
- **CTF scope is now enforced** (it was only a label). This is a breaking change for
  CTF users:
  - `scope_check` returned `allowed: true` for any host and port, including the
    neighbouring IP. CTF now fails closed like bug bounty: no engagement scope means
    nothing is authorized.
  - Rules are exact hosts (no implied subdomains). A `host:port` entry means TCP on
    that port; `/udp` or `protocols:` opt into UDP. Exclusions always win.
  - An explicit `session_start(scope=[...])` list is now the whole scope. The bare
    target is no longer added silently, and the target must be covered by the list.
    Invalid entries are refused instead of being dropped.
  - Resuming without `scope=` keeps the persisted scope.
  - Scope hostnames are resolved once at `session_start` and recorded. At execution a
    hostname must resolve, and only to the recorded or in-scope addresses. Resolution
    never adds authorization.
  - Every execution boundary re-checks scope, at the real ports and protocols:
    runner, service gates, web gates, SSH adapter and shell.
  - CTF `dns_resolve`/`subdomain_enum` no longer resolve out-of-scope names.
- **Secret-aware redaction before every persistent write** (new `redaction.py`):
  - Covered surfaces: trace, raw evidence (registered secrets plus command argv),
    findings, journal, `state.json`, checkpoints, the activity log, MCP responses and
    exception text.
  - An ephemeral, memory-only secret registry: MCP credential arguments are registered
    before the tool runs, and `secret_register` is new.
  - New patterns: `sshpass -p`, `SSHPASS=`/`*_PASSWORD=`, key-value pairs, URL
    userinfo, `--password`, `smbclient -U u%p`, `curl -u u:p`, `mysql -pX`.
  - Port false positives are fixed: `nmap -p 5000`, `ssh -p 5000` and `ffuf -u URL`
    are no longer masked.
- **The local tmux shell (`shell_*`) is opt-in:** `PENTEST_MCP_TOOL_GROUPS=shell`. The
  default registration drops from 89 to 86 tools: the 5 shell tools are gone, and
  `secret_register` and `ssh_authenticated_enum` are added.

### Added (P1)
- **`ssh_authenticated_enum`**, a dedicated, read-only authenticated SSH adapter:
  - scope-gated, with a strict operator-confirmed host-key fingerprint;
  - credentials from a password file (0600), a password or an identity file, delivered
    via a private askpass helper and never on argv or in any store;
  - a fixed check catalog with no free-form commands; `sudo` is only `sudo -n -l`;
  - evidence, trace and service linkage.
  - See `references/SSH_INTEGRATION.md`.
- **Canonical service identity:**
  - Services are keyed by resolved endpoint + protocol + port. Hostnames become
    aliases, taken from the session_start association or the nmap XML `user`
    hostname, with no new DNS lookup.
  - `evidence_capture` attaches evidence to the canonical record.
  - `service_inventory(action="duplicates")` is a read-only report. Historical records
    are never merged automatically.
- **Methodology state derived from successful runs:**
  - Statuses are `not_started`, `in_progress`, `partially_completed`, `completed` and
    `blocked`.
  - Only a skill's primary operations count, matched to its targets through canonical
    identity. Manual terminal marks still win.
  - Completed work is not recommended again. On port-restricted scopes, `nmap_scan` on
    the authorized ports is suggested instead of a full scan.
- `scope_check(protocol=, resolve=)`.

### Fixed
- **False `SCOPE CHANGED` on resume:**
  - A first scope after a scope-less checkpoint is now `scope_established`, not a
    change.
  - The scope identity hashes the canonical entry list. A v1.0.0 checkpoint hash of the
    same entries is recognised.
  - A disappearing scope is reported as `SCOPE MISSING`. Genuine changes are still
    reported.
- **Shell:**
  - The pane offset no longer skips output that fills previously blank rows, or output
    after `clear`.
  - `wait_for` is multiline and matches only new output.
  - The pane registry stores a line hash, never pane text.

- **IPv4 literal detection in command lines is strict:** valid octets only, and never
  a fragment of a longer dotted number. SNMP OIDs such as `1.3.6.1.2.1.1.1.0` were
  read as the IP `1.3.6.1`. The bug was latent while CTF scope was not enforced.

### Tests
- Full regression: 1522 passed, 0 failed, 6 skipped, with the real `sessions/` untouched.
  The v1.0.0 count was 1334/0/6.
- New `tests/test_v101_hotfix.py` (178 checks). It uses a real local sshd and real tmux, injected
  name resolution, and makes no external traffic.
- Existing suites now authorize their local labs explicitly instead of relying on the
  old operator-trusted CTF behaviour.

## [1.0.0] — 2026-12-01

First official release. EngramSec is a local-first, Claude Code-native penetration-testing
platform built on MCP, for authorized CTF and bug-bounty work. Licensed under
PolyForm Shield 1.0.0 (source-available, not OSI open source).

### Core architecture
- **Local-first engagement storage.** Every engagement lives under
  `sessions/<engagement>/`: immutable evidence, findings, trace, inventory, state and
  metrics. Nothing leaves the machine except through explicitly opt-in lookups.
- **Claude Code native skill integration.** 10 native skills in `.claude/skills/` and a
  compact `CLAUDE.md`. `skill_suggest` and `skill_context` give progressive disclosure, and
  methodology detail is loaded on demand.
- **MCP execution and orchestration.** 89 MCP tools by default, with schemas loaded on
  demand. The same core is exposed through the `ctf-recon` CLI and standalone scripts.
  HackTheBox and writeup tools are an optional tool group.
- **Engagement state and checkpoint/resume.** `engagement_summary`, a checkpoint under
  4 KB, hypotheses, and a read-only `engagement_resume` with scope-hash verification.
- **SQLite FTS5 artifact intelligence.** A derived, rebuildable artifact index with search,
  relations and integrity-checked reads.
- **Execution trace.** An append-only trace with replay and resume.
- **Evidence integrity.** A SHA-256 hash chain over evidence, findings, capsules and the
  trace, with tamper detection and exportable anchors.
- **Context-efficient artifact retrieval.** Compact tool responses, selective
  `artifact_read` (field, grep, ranges), and large output kept on disk.

### Tooling
- **Nmap and HTTP reconnaissance:** `scan_quick`/`scan_tcp`/`scan_udp`/`nmap_scan` with
  scanner fallbacks, and `http_probe`.
- **DNS and subdomain enumeration:** `dns_lookup`, `dns_resolve`, `dns_zone_transfer`,
  `subdomain_enum`.
- **Web enumeration:** `web_dir_scan` (ffuf/feroxbuster/gobuster/dirsearch), `ffuf_fuzz`,
  `vhost_enum`, `sitemap_build`, `endpoint_inventory`, `http_repeat`, `http_diff`,
  `jwt_analyze`, `screenshot_capture` (through a scope-enforcing proxy) and `nikto_scan`.
- **Service enumeration:** SMB, FTP, SNMP, SSH, SMTP, LDAP and RDP enumerators,
  `service_inventory`, and optional cached `cve_enrich` (results are unverified candidates).
- **Scope enforcement:** one central scope policy covering YAML scope files, exclusions
  that always win, and URL/port/scheme/path rules, plus a per-request proxy for browsers.
- **CTF and bug-bounty modes.** Bug-bounty mode fails closed and refuses intrusive commands.

### Reliability
These items come from Step 8 stabilization after a real two-session Claude Code validation.
- **Persistent CTF effective scope.** The supplied target (/32 or /128) is persisted and
  applies in every process. Matching evidence and inventory are labelled `in_scope`, and a
  fresh resume no longer reports a false scope change. Bug-bounty mode never falls back to
  stored scope.
- **Correct wordlist parsing.** Comment and blank lines are never requested, and
  extensions apply only to real entries (ffuf also gets `-ic`).
- **Finding deduplication.** A finding has a stable identity: origin, normalized path and
  finding type (`finding_add(finding_type=…)`). Reports of the same resource merge their
  evidence and keep their own title and notes without rewriting history.
- **Evidence field collision protection.** Reserved record keys can no longer be
  overwritten by payload fields, which had caused false tamper alarms.
- **Cache correctness.** Identical repeat scans are served from the cache and send zero
  requests to the target.
- **Test isolation.** Every suite uses a throwaway session store, and the test runner fails
  if the real `sessions/` directory changes.
- **Complete regression validation:** **1,334 passed, 0 failed, 6 skipped**
  (`tests/run_all.py`). The skips are 5 uninstalled-scanner integration checks and 1 opt-in
  live Claude Code check.
- **Metrics.** Skill loads are classified by outcome, native skill-context bytes are
  reported, and the transcript and metrics byte counts are reconciled.

### Known limitations
- Integrity does not establish authenticity without an independently stored external
  anchor (`evidence_anchor`).
- Burp Suite integration is not included.
- An expanded wordlist manager is planned for V2.
- Additional bug-bounty platform API integrations are planned for V2.
- Historical findings from the local validation engagement remain unverified candidates,
  not verified vulnerabilities. That engagement data is not part of the release.
