# Changelog

All notable changes to EngramSec are documented here. Versions follow
[Semantic Versioning](https://semver.org/).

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
