# EngramSec v1.0.1

Security and reliability hotfix. v1.0.1 hardens the areas that the first external
validation (an authorized HackMyVM lab) exposed. It adds no new product scope: no new
integrations, wordlists or skill trees. Internal identifiers (`pentest-mcp` MCP server
id, module and tool names, the `ctf-recon` CLI) are unchanged, so existing Claude Code
configurations keep working.

**Upgrade note (breaking for CTF users):** CTF scope is now enforced and fails closed.
An engagement with no scope authorizes nothing; start one with
`session_start(target=…, scope=[…])`. See the migration note at the end.

## Security and scope

- **CTF scope now fails closed.** Both modes are enforced by one policy engine. With no
  engagement scope, nothing is authorized.
- **Explicit host, resolved IP, port and protocol authorization.** Hosts are exact (no
  implied subdomains). `host:5000` means TCP/5000; UDP must be stated (`host:5000/udp`).
  Exclusions always win. Scope hostnames are resolved once at `session_start` and
  recorded; at execution a hostname must still resolve to a recorded or in-scope
  address. Resolution only ever restricts — it never adds authorization.
- **Scope is re-checked at every execution boundary:** the subprocess runner, service
  enumerators, the web stack, the browser scope proxy, the SSH adapter and the local
  shell, at the real ports and protocols a command will touch.
- **Scope persistence and resume corrected.** An explicit scope list is the whole scope
  and must cover the target; resuming never silently broadens it. The false
  `SCOPE CHANGED` on resume is fixed (a first scope is "established", and a v1.0.0
  checkpoint hash of the same scope is recognised); a disappeared scope is reported as
  `SCOPE MISSING`.
- **Bug-bounty fail-closed behaviour is preserved**, including its historical inline
  domain-plus-subdomains semantics.

## Credential handling

- **New `redaction.py`:** one redaction implementation for every persistent write.
- **Ephemeral, in-memory secret registry.** Credential arguments of any MCP tool are
  registered before the tool runs; `secret_register` registers one explicitly. Values
  are never written anywhere.
- **Redaction before persistent writes, MCP responses and errors:** the execution
  trace, raw evidence, findings, journal, state, checkpoints, the activity log, tool
  responses and exception text. Pattern coverage includes `sshpass -p`, `SSHPASS=` /
  `*_PASSWORD=`, URL userinfo, `--password`, `smbclient -U u%p`, `curl -u u:p`,
  `mysql -pX` and Bearer tokens.
- **Port numbers and ordinary flags are preserved:** `nmap -p 5000`, `ssh -p 5000`,
  `ffuf -u http://host:80/…`, `PasswordAuthentication yes`.
- **The local tmux shell is opt-in** (`PENTEST_MCP_TOOL_GROUPS=shell`); it is a local
  shell with your privileges, not a sandbox. Default tools: **86**.

## SSH

- **New `ssh_authenticated_enum`:** a dedicated, read-only authenticated SSH adapter,
  separate from the local shell.
- **Fixed read-only enumeration catalog** (identity / basic / system / home / full); no
  free-form commands; `sudo` is only ever `sudo -n -l`.
- **Host-key fingerprint confirmation:** the operator-supplied SHA256 fingerprint must
  match; the key is pinned per engagement and `StrictHostKeyChecking=yes` is used.
- **Password delivery through a private askpass helper** (0700 dir, 0600 file, deleted
  after the run); the password never appears on argv, in results or in any store.
- **No plaintext credentials in ordinary evidence or execution logs.**
- See `references/SSH_INTEGRATION.md`.

## Engagement intelligence

- **Canonical service identity** keyed by resolved IP, protocol and port, with hostname
  **aliases** (from the session-start association or an nmap `user` hostname, with no new
  DNS lookup). `service_inventory(action="duplicates")` reports older duplicate records;
  history is never rewritten.
- **Methodology progress derived from successful execution history:** statuses
  `not_started`, `in_progress`, `partially_completed`, `completed`, `blocked`. A skill
  completes only when every one of its operations has succeeded for its targets; manual
  terminal marks still win; completed work is not recommended again.
- **Better checkpoint and resume behaviour** (see scope persistence above).

## Reliability

- **Shell output handling:** output after `clear`, and output filling previously blank
  screen rows, is no longer dropped; the pane registry stores only a line hash.
- **Multiline `wait_for`** that matches only new output.
- **Strict IPv4 literal detection** in command lines (SNMP OIDs are no longer read as IP
  addresses).
- **Tests:** a new `tests/test_v101_hotfix.py` (178 checks, including a real isolated
  local sshd and a real tmux shell; no external traffic). Full regression:
  **1,522 passed, 0 failed, 6 skipped**, with the real `sessions/` untouched (v1.0.0 was
  1,334).

## Known limitations

- An arbitrary password that was never registered cannot always be recognised in free
  text; register it (`secret_register`) or pass it through a tool's credential parameter.
- SSH password authentication was verified with a mocked transport; key authentication
  was verified end to end against a local sshd.
- Windows host enumeration has no dedicated WinRM implementation and still references the
  opt-in local shell.
- Pre-existing duplicate service records are reported, not merged automatically.
- Integrity is not authenticity: detecting a rebuilt hash chain needs an independent
  external anchor (`evidence_anchor`).

## Migration

- Start CTF engagements with an explicit scope, or rely on the supplied target as the
  default scope: `session_start(engagement, target, scope=["host:port"])`.
- To re-enable the local interactive shell, set `PENTEST_MCP_TOOL_GROUPS=shell` and
  restart the MCP server.

---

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
