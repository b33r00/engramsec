# V2 baseline audit (Phase 0)

Date: 2026-12-02.

## Paths and baseline

| Item | Value |
|---|---|
| V2 workspace | `/home/b3r0/Dokumentumok/engramsec-v2`: a `git worktree` of `engramsec-clean`, branch `v2-dev`, created from tag `v1.0.1` |
| Baseline | `engramsec-clean` @ `d6f5e03eed55424d31f61c098cbca71a09a0833c` = annotated tag `v1.0.1` ("release: EngramSec v1.0.1"), author/committer B3r0 noreply; working tree clean (only ignored `sessions/`, `logs/`, `output/`, `__pycache__/`) |
| Version | `version.py` → `EngramSec 1.0.1` |
| Clean V1 repo | `/home/b3r0/Dokumentumok/engramsec-clean`: not modified, except that git records the new worktree/branch (`.git/worktrees/engramsec-v2`, `refs/heads/v2-dev`). That is the isolated V2 workspace the work order allows. |
| Legacy repo | `/home/b3r0/Dokumentumok/pentest-mcp`: not modified. It still holds the uncommitted v1.0.1 tree, which is already synced to `engramsec-clean`. Its `.venv` interpreter is used read-only to run the V2 tests. |
| Remote | `origin git@github.com:b33r00/engramsec.git`. Unchanged; nothing pushed. |
| Existing V2 state | None. No V2 branch, worktree or files existed before this work. |
| Research inputs | `~/Dokumentumok/engramsec-research/sources/` (8 checkouts at the commits in `SOURCE_LOCK.tsv`, verified; clean). The expected `engramsec-research/package/` does **not** exist. The research package is at `~/Dokumentumok/pentest-mcp-obsidian/v2/` (`SOURCE_REVIEW.md`, `CLAUDE_INTEGRATION_PROMPT.md`). The fetch script is `~/Dokumentumok/fetch_sources.sh`. It was read; it was not re-run, because all checkouts were present. |

## Starting test result

```
cd /home/b3r0/Dokumentumok/engramsec-v2
/home/b3r0/Dokumentumok/pentest-mcp/.venv/bin/python tests/run_all.py
TOTAL  PASS=1522  FAIL=0  SKIP=6        real sessions/ untouched: True
```

This equals the recorded v1.0.1 result. The skips are the 5 scanner integration checks for tools
that are not installed (feroxbuster, dirsearch, katana, gowitness, gau) and 1 opt-in live Claude
Code check.

## Host tool availability (affects which adapter tests can be live)

Installed: `nmap`, `ffuf`, `gobuster`, `subfinder`, `amass`, `nikto`, `whatweb`, `java`.
Missing: `dnsx`, `naabu`, ProjectDiscovery `httpx`, `katana`, `nuclei`, `interactsh-client`,
`feroxbuster`, `dirsearch`, `gowitness`, `gau`, `waybackurls`, ZAP, Burp Suite.
Wordlist roots present: `/usr/share/wordlists` (dirb, dirbuster, amass, john.lst, fasttrack.txt,
fern-wifi). Absent: `/usr/share/seclists`, `/usr/share/dirb/wordlists`,
`/usr/share/dirbuster/wordlists`.

## Known constraints

- No commits, tags, pushes or remote changes; the owner commits manually as B3r0 (noreply).
- No scans against external targets. Adapters are tested with fixtures, fake binaries and the
  local labs on 127.0.0.1 only.
- No API keys or credentials for HackerOne, Bugcrowd or Burp are available. Those adapters are
  built and tested against mocked HTTP transports.
- Burp Suite is not installed, so the Montoya extension cannot be built or run here.
- Python 3.14 (from the reused venv); other versions are untested.

## Pre-existing V1 issues found during the preflight (fixed in V2 where in scope)

1. `tools/web.py:ffuf_fuzz` sends wordlist comment/blank lines to ffuf (no `-ic`, no
   sanitizing). It also takes free-form `extra_args` with no rate lease and no cache key, and it
   checks scope only through `run_command(target=…)`.
2. `web_dir_scan` with `wordlist=None` computes its cache key **before** resolving the default
   wordlist (`wordlist_sha256 = None`). A changed or newly installed default list therefore does
   not invalidate cached results.
3. `config.policy_denial` scope-checks only `target` plus IPv4 literals in argv. Targets that a
   tool reads from a file (`-l list.txt`) are invisible to it, so multi-target adapters must
   authorize every target themselves (done by the V2 adapter base).
4. A Python `httpx` CLI exists in the venv (`.venv/bin/httpx`). A bare `httpx` on `PATH` may
   therefore be the wrong program. The V2 PD-httpx adapter verifies the binary's identity.
5. Documentation drift: `README.md` says "Version 1.0.0" in its header line while `version.py`
   says 1.0.1. The `methodology.py` module docstring lists 5 statuses; the code has 6
   (`partially_completed`).
