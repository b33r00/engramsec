# EngramSec v1.0.0 — Historical Release

> **Historical document.** This describes EngramSec **v1.0.0** as released from the `v1.0.0`
> tag. It is kept for the record and as the description for that GitHub Release. The current
> project is **V2** (in development on `v2-dev`, unreleased) and is a substantial architectural
> evolution — see the main [`README.md`](../../README.md). Nothing below should be read as a
> description of V2.

- **Version:** 1.0.0 (first official release)
- **Tag:** `v1.0.0` · **Commit:** `14b75023ecac987cd7f4ef6e2e19255f890a2d4b`
- **Release date:** 2026-12-01 (from the annotated tag; not invented)
- **License:** PolyForm Shield 1.0.0 (source-available, not OSI open source)

## 1. What EngramSec v1.0.0 was

A local-first, Claude Code-native penetration-testing platform built on the Model Context
Protocol (MCP), for **authorized** work only — CTF labs and bug-bounty programs whose scope the
operator holds. The division of labour: **Claude Code reasons, EngramSec executes, the disk
remembers.** There is no built-in LLM loop and no provider abstraction; the MCP host (Claude Code)
is the reasoning engine, and EngramSec supplies real local tool execution, scope enforcement and
persistent memory.

## 2. Design goals

- **Local-first.** Nothing leaves the machine except through explicitly opt-in lookups (NVD CVE
  enrichment, crt.sh subdomain lookups, gau archives, and the optional HackTheBox API group).
- **Read-only enumeration by design.** It never sprays, brute-forces, cracks, relays, exploits,
  moves laterally, escalates or evades WAF/EDR. Recommendations are never executed automatically;
  scanner output is a *candidate*, never a verified finding.
- **Context-efficient.** Raw output is stored as immutable evidence; tools return compact
  summaries plus artifact ids; Claude reads selectively and reuses earlier scans through a
  fingerprinted cache.
- **Two operating modes** from the start: CTF and bug-bounty.

## 3. Main capabilities

- **Reconnaissance:** `scan_quick`/`scan_tcp`/`scan_udp`/`nmap_scan` with scanner fallbacks;
  `http_probe`; DNS (`dns_lookup`, `dns_resolve`, `dns_zone_transfer`, `subdomain_enum`).
- **Web enumeration:** `web_dir_scan` (ffuf/feroxbuster/gobuster/dirsearch), `ffuf_fuzz`,
  `vhost_enum`, `sitemap_build`, `endpoint_inventory`, `http_repeat`, `http_diff`, `jwt_analyze`,
  `screenshot_capture` (through a scope-enforcing proxy), `nikto_scan`.
- **Service enumeration:** SMB, FTP, SNMP, SSH, SMTP, LDAP and RDP enumerators.
- **Evidence & findings:** immutable evidence with a candidate-findings lifecycle and stable ids.
- **Methodology engine:** 25 methodology methods and 9 decision trees that guide and never execute.
- **State:** `engagement_summary`, checkpoints (< 4 KB), hypotheses, and read-only
  `engagement_resume` with scope-hash verification.
- **Optional tool groups:** HackTheBox API and writeup-guided solving (`htb,writeup`); interactive
  `shell_*` (requires `tmux`).

## 4. Architecture

```
Claude Code ── native skills (.claude/skills, 10) ── CLAUDE.md (level-1 guide)
     │  MCP (stdio, server id "pentest-mcp", 89 tools by default, schemas on demand)
     ▼
server.py ─┬─ scope.py ............ central scope policy (CTF effective scope / bug-bounty files)
           ├─ tools/ .............. nmap, DNS, web, P7 service enumerators
           ├─ evidence.py ......... immutable evidence + candidate findings
           ├─ evidence_integrity.py SHA-256 hash chain, capsules, anchors
           ├─ trace.py ............ append-only execution trace, replay/resume
           ├─ engagement.py ....... summary, checkpoint, resume, hypotheses
           ├─ artifact_index.py ... derived SQLite FTS5 index (search, relations)
           ├─ scan_cache.py ....... shared scan-reuse cache
           ├─ methodology.py ...... methodology engine (25 methods, 9 decision trees)
           └─ metrics.py .......... usage and context-efficiency metrics
     ▼
sessions/<engagement>/ (local, gitignored)
```

The same core is exposed three ways: MCP tools, the `ctf-recon` CLI (`cli.py`), and standalone
scripts (`scripts/`).

## 5. MCP integration

- Served over stdio as MCP server id `pentest-mcp`; **89 tools by default**, schemas loaded on
  demand to keep tool metadata compact.
- **10 native Claude Code skills** in `.claude/skills/` with a compact `CLAUDE.md`;
  `skill_suggest`/`skill_context` provide progressive disclosure, and methodology detail loads on
  demand via `methodology_show`.

## 6. Scope enforcement and security boundaries (as shipped in v1.0.0)

- **Scope enforced in both modes.** In CTF mode the engagement's effective scope (exact
  hosts/IPs, explicit ports/protocols) must authorize every target; with no scope, nothing is
  authorized. Hostname resolution only restricts, never authorizes.
- **Secret redaction** before every persistent write (a password never registered cannot be
  recognised in free text — use `secret_register` or a credential parameter).
- **Evidence integrity:** a SHA-256 hash chain detects modification; an exported anchor
  (`evidence_anchor`) is needed to detect a full-chain rebuild. Integrity is not authenticity.
- **`shell_*` is opt-in** (`PENTEST_MCP_TOOL_GROUPS=shell`), runs with local privileges, and its
  scope check matches IPv4 literals only.

## 7. Installation

```bash
git clone https://github.com/b33r00/engramsec.git
cd engramsec
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env          # optional: only for the HTB API group or auto-install
.venv/bin/python cli.py --version
```

Then register the MCP server with Claude Code (see the v1.0.0 "Claude Code configuration"
section of the tagged README).

## 8. Requirements and supported environment

- **Linux** (developed and tested on Arch Linux; package hints for pacman, apt, xbps, apk, emerge).
- **Python 3.14** (older versions untested).
- Python packages from `requirements.txt`: `mcp` SDK **2.x**, `httpx`, `PyYAML`, `python-dotenv`.
- **Claude Code** as the MCP host.
- External scanners are all optional; each reports what is missing with an install hint and falls
  back where possible (core: `nmap`, `ffuf`/`gobuster`/`feroxbuster`/`dirsearch`,
  `nikto`/`whatweb`, `curl`; service enumeration: `smbclient`, `ssh`, `snmpwalk`, `dig`; `tmux`
  for `shell_*`). The full test suite also needs `named`, `smbd`, `sshd`, `snmpd` for its labs.

## 9. Testing and verification (v1.0.0)

`.venv/bin/python tests/run_all.py` — every suite runs against throwaway session stores and local
labs on 127.0.0.1, and the runner fails if anything under the real `sessions/` changes.

**v1.0.0 result: 1,334 passed, 0 failed, 6 skipped.** The 6 skips were 5 integration checks for
scanners not installed (feroxbuster, dirsearch, katana, gowitness, gau) and 1 opt-in live Claude
Code check.

## 10. Known limitations (v1.0.0)

- No Burp Suite integration, no expanded wordlist manager, and no bug-bounty platform API
  integrations (these are V2 work).
- `ports`/`extra_args` translation between nmap and its fallbacks (rustscan, masscan) is
  best-effort — verify `result.cmd`.
- No Docker-container dependency fallback; no AUR-helper fallback for Arch packages.
- `logs/activity.ndjson` grows unbounded (rotate periodically).
- `shell.py` requires `tmux`; its scope guard regex-matches IPv4 literals only.
- Findings are candidates until verified.

## 11. License and third-party attribution

- **Project license:** PolyForm Shield 1.0.0 (source-available; not OSI open source). You may use,
  modify and distribute it for any purpose *except* providing a competing product.
- **Methodology content:** files that cite OWASP standards (WSTG 4.2, API Security Top 10 2023,
  ASVS 4.0.3) declare `CC-BY-SA-4.0` and are distributed under that license with attribution; see
  `THIRD_PARTY_NOTICES.md`. Other public references (NIST SP 800-115, RFCs, vendor docs) are cited
  by identifier only.
- v1.0.0 bundled **no imported or adapted third-party skill files** (the `third_party/` reference
  libraries are a V2 addition). The project license does not replace any component's own license.

## 12. Historical status and transition to V2

v1.0.0 is a complete, self-contained historical release. **V2** (unreleased, `v2-dev`) builds on
the same local-first, scope-enforced core and adds — among other things — a Wordlist Manager,
adapter orchestration, a Burp Montoya extension, read-only platform importers, four methodology
reference namespaces (`native:`/`upstream:`/`adapt:`/ optional local `private:`), and additional
MCP tools. V2 is an evolution, not a patch; this document should not be read as describing it.

---

## GitHub Release body (paste-ready)

> Paste the block below into the GitHub Release description for the `v1.0.0` tag. It invents no
> date, tag or commit — it uses the real tag metadata above.

**EngramSec v1.0.0** — first official release.

A local-first, Claude Code-native penetration-testing platform on MCP, for **authorized** CTF and
bug-bounty work. Claude Code reasons; EngramSec executes and remembers. Read-only enumeration by
design — it never sprays, brute-forces, exploits, relays, moves laterally or evades controls, and
scanner output is always a candidate, never a verified finding.

Highlights:
- 89 MCP tools (schemas on demand) + 10 native Claude Code skills; also a `ctf-recon` CLI and scripts.
- Scope enforced in CTF and bug-bounty modes; fail-closed with no scope.
- Immutable evidence with a SHA-256 hash chain, exportable anchors, and a candidate-findings lifecycle.
- SQLite FTS5 artifact index, append-only execution trace with replay/resume, checkpoint/resume.
- Methodology engine: 25 methods and 9 decision trees that guide, never execute.
- Context-efficient: compact tool responses, selective artifact reads, scan-reuse cache.

Requirements: Linux, Python 3.14, `mcp` 2.x; external scanners optional with fallbacks.
Tests: 1,334 passed, 0 failed, 6 skipped (local labs on 127.0.0.1).
License: PolyForm Shield 1.0.0 (source-available). OWASP-citing methodology files are CC BY-SA 4.0.

See the full historical notes in `releases/v1.0.0/README.md`.
