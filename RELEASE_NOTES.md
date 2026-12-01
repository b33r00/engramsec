# EngramSec v1.0.0

First official release of **EngramSec**, a local-first, Claude Code-native
penetration-testing platform built on the Model Context Protocol (MCP). It is for
**authorized** CTF labs and bug-bounty programs only.

## Overview

The division of labour is simple: Claude Code reasons, EngramSec executes, and the disk
remembers.
- EngramSec runs real local tools behind a central scope policy.
- Raw output is stored as immutable, hash-chained evidence under `sessions/<engagement>/`.
- Claude gets compact summaries and artifact ids instead of large scanner dumps.

EngramSec performs read-only enumeration only. It never sprays, brute-forces, cracks,
relays, exploits, moves laterally, escalates or evades WAF/EDR. Scanner hits are always
recorded as unverified *candidates*.

## Major capabilities

- **Claude Code integration:**
  - 10 native skills (`.claude/skills/`) and a compact `CLAUDE.md`;
  - progressive disclosure through `skill_suggest` / `skill_context` / `methodology_show`;
  - 89 MCP tools by default, with schemas loaded on demand.
- **Engagement memory:**
  - local-first storage;
  - checkpoints under 4 KB;
  - a read-only `engagement_resume` with scope-hash verification;
  - hypotheses;
  - an append-only execution trace with replay and resume.
- **Artifact intelligence:**
  - a derived SQLite FTS5 index with search and relations;
  - selective, integrity-checked `artifact_read` (field, grep, ranges);
  - a shared scan-reuse cache.
- **Evidence integrity:**
  - a SHA-256 hash chain over evidence, findings, capsules and the trace;
  - tamper detection;
  - exportable anchors.
- **Reconnaissance and enumeration:**
  - Nmap with scanner fallbacks, and HTTP probing;
  - DNS and subdomain enumeration;
  - web enumeration: directory/file discovery, ffuf fuzzing, vhosts, sitemap and crawl,
    endpoint inventory, request replay and diff, JWT inspection, scope-proxied screenshots,
    nikto;
  - SMB, FTP, SNMP, SSH, SMTP, LDAP and RDP enumeration;
  - service inventory;
  - optional, unverified CVE enrichment.
- **Scope and modes:**
  - CTF mode: the supplied target is the effective scope;
  - bug-bounty mode: YAML scope files, exclusions that always win, URL/port/scheme/path
    rules, fail-closed enforcement and no intrusive commands.
- **Methodology engine:** 25 methods and 9 decision trees, used for guidance only. It
  never executes anything.

## Security and reliability improvements

- **Persistent CTF effective scope.** The scope is correct in every process. Evidence and
  inventory are labelled `in_scope`, and a fresh resume no longer reports a false scope
  change. Bug-bounty mode never falls back to stored scope.
- **Correct wordlist parsing.** Comments and blank lines are never requested.
- **Stable finding identity.** A finding is identified by origin, path and type. Duplicate
  reports merge their evidence without rewriting history.
- **Evidence field collision protection.** Payload fields can no longer overwrite record
  metadata, which had caused false tamper alarms.
- **Scan-cache correctness.** Identical repeats send zero requests to the target.
- **Test isolation.** Every suite uses a throwaway store, and the runner fails if the real
  `sessions/` directory changes.
- **Accurate metrics.** Skill loads are classified by outcome, and the transcript and
  metrics byte counts are reconciled.

## Test results

`.venv/bin/python tests/run_all.py`: **1,334 passed, 0 failed, 6 skipped**.

The real `sessions/` directory was untouched. The skips are 5 integration checks for
scanners that were not installed (feroxbuster, dirsearch, katana, gowitness, gau) and
1 opt-in live Claude Code check.

## Installation

```bash
git clone https://github.com/b33r00/engramsec.git
cd engramsec
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python cli.py --version          # EngramSec 1.0.0
claude mcp add --scope user pentest-mcp -- "$PWD/.venv/bin/python" "$PWD/server.py"
```

Requirements:
- Linux and Python. Tested on Python 3.14; older versions are untested.
- The `mcp` SDK 2.x.
- Claude Code.
- External scanners (nmap, ffuf, …) are optional and reported with install hints when
  missing.

The MCP server id remains `pentest-mcp`, for compatibility. See `README.md` for
configuration, the CTF quick start and bug-bounty scope setup.

## License

EngramSec is licensed under the **PolyForm Shield License 1.0.0** (see `LICENSE`). It is
**source-available, not OSI-approved open source**: any use is permitted except providing a
product that competes with the software. Methodology files declaring `CC-BY-SA-4.0` keep
that license (see `THIRD_PARTY_NOTICES.md`).

## Known limitations

- **Integrity is not authenticity.** Without an independently stored external anchor
  (`evidence_anchor`), a full rebuild of the hash chain by someone with write access cannot
  be detected.
- **CTF mode is operator-trusted.** Enforcement happens in bug-bounty mode.
- **`shell_*` runs with local privileges.** Its scope check is a tripwire, not a sandbox.
- **Findings stay candidates until you verify them.** Historical findings from the local
  validation engagement are unverified candidates, and that data is not part of this
  release.

## Not included in v1.0.0

- Burp Suite integration.
- The expanded wordlist manager and the other planned V2 functionality.
- Additional bug-bounty platform API integrations.
