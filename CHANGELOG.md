# Changelog

All notable changes to EngramSec are documented here. Versions follow
[Semantic Versioning](https://semver.org/).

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
