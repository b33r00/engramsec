# EngramSec V2.1: hardening, completion and verification report

Date: 2026-12-02. Worktree `/home/b3r0/Dokumentumok/engramsec-v2`, branch `v2-dev`. Baseline
`../engramsec-clean` (v1.0.1) is clean and unmodified. **Nothing was committed, tagged or pushed.**
V2 is **not released**.

"Verified" below means exercised for real on this host. "Mock" and "fake binary" results are
labelled as such and are not live compatibility claims.

## A. Workspace and baseline

| Check | Result |
|---|---|
| Worktree / branch | `engramsec-v2` on `v2-dev`; uncommitted V2 work preserved (the owner commits manually) |
| Baseline | `engramsec-clean` on tag `v1.0.1`, `git status` empty before and after this pass. Read-only commands only (`PYTHONDONTWRITEBYTECODE=1`). |
| `pentest-mcp` (v1 working repo) | Pre-existing uncommitted modifications untouched |
| Previous report claims | Re-verified against files and runs. Corrections: the methodology catalog has **45** skills (not 54); before this pass the interactsh token **was** on argv; and `http_probe` could run the Python httpx CLI (found here). |

## B. Security (P0)

| Item | Change | Evidence |
|---|---|---|
| interactsh token | Never in argv or in the child env. It goes in a 0600 `config.yaml` inside a 0700 `mkdtemp`, passed as `-config` (goflags merges config-file values; there is no env var upstream). The file is removed in `finally` on success, failure, timeout and cancellation. `PENTEST_MCP_INTERACTSH_TOKEN_FILE` is preferred; it must be absolute, a regular non-symlink file, owned by the user and without group/world bits. Tokens with whitespace or control characters, or over 512 characters, are refused. | `test_v21_hardening.py`: the fake client inspects its own argv, `/proc/self/cmdline` and environ. Logs, trace and evidence contain no token. Temp dir gone after timeout, failure and cancel. Mutation (re-adding `-token`) is caught. |
| nuclei templates | One policy, `adapters/nuclei_policy.py`, for tags and explicit paths. | About 30 checks in `test_v21_hardening.py` plus `test_v2_adapters.py`. Mutation (weakening the tag policy) is caught. |
| Adapter child env | Credential-looking `PENTEST_MCP_*`/`HTB_*` variables are stripped. | `test_v21_hardening.py` |
| Cancellation | `run_command` kills and reaps the child on `CancelledError` and logs `cancelled`. | The test checks the child PID is gone. |
| List-file injection | Targets with whitespace or control characters are denied before list files are written. This is defence in depth: `scope_check` already refused them, and no bypass was found. | `test_v21_hardening.py` |
| `http_probe` (v1 tool) | A binary named `httpx` must pass the ProjectDiscovery identity check, otherwise curl is used. Before this fix, the venv's Python httpx CLI could be executed. | `test_v21_local_validation.py` B4, using the real venv binary |
| Burp drop import | Requirements: an absolute, owned, non-writable-by-others, non-symlink drop dir; a manifest that matches (fail closed); scope per item; re-redaction. Processed files are archived, never deleted. | `test_v2_integrations.py`: no secret anywhere in the engagement state |

Details of the nuclei policy:
- **Roots:** only operator roots in `PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS`; none configured means
  refused.
- **File checks:** traversal and symlinks below the root are refused, and so are files over
  256 KB and malformed YAML.
- **Required fields:** `id`, `info.name` and `info.severity`.
- **Protocols:** http only. Code, headless, javascript, file, network, dns, ssl, websocket, whois,
  workflows, flow and multiprotocol are refused.
- **Requests:** GET, HEAD or OPTIONS on `{{BaseURL}}`/`{{RootURL}}` paths only. Payloads,
  fuzzing, bodies, raw `unsafe`, race and `{{interactsh` are refused.
- **Tags:** forbidden tags are refused (intrusive, dos, fuzz, rce, sqli, xss, lfi, ssrf, oast,
  takeover, …).
- **Selection:** explicit templates are all-or-nothing. Tags are resolved by EngramSec (bounded
  walk, `followlinks=False`) into validated files. Only `-t <validated file>` is passed, never
  `-tags` or a directory. Unknown tags are reported, and at most 500 templates are selected.
- **Audit record:** files, rejected files and a SHA-256 over the selection.

General review notes:
- No `shell=True` was found in V2 code.
- All V2 subprocesses go through `tools/runner.py` (argv only, central policy).
- Secrets are registered in `redaction.py` before use.

## C. AD completion (P1)

- **New packs** (schema v2, CTF-only, ≤ 4 KB, gated, never executing):
  - `ad.reference.attack-classes` (3952 B);
  - `ad.validation.ad-finding-validation` (4019 B);
  - `ad.reporting.ad-report-fields` (3587 B).
- **`methodology/ad/knowledge/patterns.yaml`.** 16 patterns covering kerberos, ldap, smb,
  delegation, acl, trust, adcs, graph and validation.
  - Each pattern has: id, technique/category, preconditions, indicators, evidence, interpretation,
    confidence limits, skills and gates.
  - Sources carry url and license. The MIT upstream entry is pinned to commit `444b2a0cfd4b`,
    retrieved 2026-12-01. The Microsoft, SpecterOps and MITRE entries are cited by link with
    `retrieved: null`, because no online review was done.
  - The validator rejects exploit-tool strings (impacket, rubeus, mimikatz, certipy req,
    secretsdump, ntlmrelayx, hashcat, …), so this is not an exploitation catalogue.
- **Access:**
  - `methodology_route(action='patterns', query=...)`: L1 rows at about 456 B, or one full pattern
    by exact id at about 1.9 KB, with gate status and sources;
  - `ctf-recon methodology patterns`;
  - native skill `active-directory` step 6.

## D. v1 → v2 skill migration (P2)

- All 25 v1 skills are now schema v2, applied by `scripts/methodology/migrate_skill_v1_to_v2.py`
  (25 files, +225/−50 lines). The changes are additive frontmatter only, plus a version bump and
  `last_reviewed`.
- The inventory distinguishes mechanical keys from manual ones (`risk_gates`). See
  `SKILL_MIGRATION.md`.
- A routing golden file was recorded **before** migration over six CTF and bug-bounty states, and
  equivalence holds. A schema-v1 input still validates. The test suite is `test_v21_ad_migration.py`.
- Totals: 45 skills, all schema v2 (25 migrated, 17 V2, 3 V2.1), all ≤ 4096 B. The largest is 4080 B.

## E. Local validation: wordlists and binaries (P3, P4)

**Wordlists (real filesystem, read-only, nothing downloaded):**
- **Roots present.** `/usr/share/wordlists`, which contains SecLists (capital S), dirb, dirbuster,
  amass and rockyou. **Absent:** `/usr/share/seclists`, `/usr/share/wordlists/seclists`,
  `/usr/share/dirb/wordlists` and `/usr/share/dirbuster/wordlists`. These are reported as missing
  and not claimed.
- **Real refresh.** 6280 entries in 11.6 s, 0 skipped, not truncated.
  - Collections: SecLists 6066, wordlists 146, dirb 46, amass 11, dirbuster 7, bundled 4.
  - 68 identical-content groups. These are now reported (`same_content_as`,
    `duplicate_content_groups`).
- **Independent recount.** 40 random files (and 30 more in the test) were recounted, excluding
  comments and blank lines, and their SHA-256 recomputed. **0 mismatches.**
- **Classification is plausible but heuristic.**
  - SecLists `Discovery/Web-Content` is classified as web_content, technology, extensions, api,
    backup_config and parameters.
  - `Passwords/*` and `rockyou.txt` are classified as credentials (confidence 0.95); they are never
    profile-selected (tested for 5 profiles).
  - `Fuzzing/User-Agents` (4499) is classified as fuzzing_payloads.
- **rockyou.txt (> 8 MB).** Lazy: no entries or SHA-256 until it is inspected.
- **Edge cases tested.** An unreadable directory, a symlink escaping the root, comment and blank
  handling, a content change changing the identity, and an explicit path overriding the profile.

**Binaries:**

| Tool | Installed | Result |
|---|---|---|
| ffuf | yes | **Verified live** on a 127.0.0.1 fixture. Checked: findings, wordlist id/SHA-256 recorded, evidence stored, cache hit, cache invalidated by a content change, `-rate` from a configured limit, out-of-scope denied, proxy override refused, trace recorded, nothing auto-verified. Paths covered: `web_dir_scan`, `ffuf_fuzz`, `adapter_run('ffuf')`. |
| subfinder | yes | Identity and version are real. Not run, because it queries third parties. `adapter_run` requires approval (`gate.third_party_query`). |
| dnsx, naabu, PD httpx, katana, nuclei, interactsh-client | **no** | Reported unavailable ("never installs"). **Fake-binary tests only; no live claim.** |
| Python httpx CLI (venv) | yes (impostor) | Refused by `adapter_run` and `http_probe`. |

## F. Integrations (P5, P6)

**Burp REST (mock transport only; unverified live):**
- loopback only, with the API key redacted;
- issue import keeps task, serial and type ids, deduplicates on the sanitized URL and is
  associated with the engagement;
- scan launch requires approval, scope and CNAME checks, and Burp-side include rules;
- in bug-bounty mode, a named throttled `scan_configuration` is required (gate
  `gate.active_scan_bugbounty`);
- rate and concurrency are Burp-side (by configuration). EngramSec does not pace Burp's own
  requests; this is documented.

**Cancelling a Burp scan:** not implemented. The cancel endpoint is unverified.

The REST endpoint and field names cannot be checked offline: the jar's REST code is obfuscated
and Burp was not launched.

**Burp Montoya:** source implemented in `integrations/burp-montoya`. What was verified:
- it compiles with `-Werror` against the real Montoya API from the local Burp jar;
- the offline Gradle build produces the jar;
- 17 Java tests pass;
- the Java → Python drop round trip passes.

**Not verified inside a running Burp.** Scope sync is not implemented. See
`BURP_MONTOYA_DESIGN.md`.

**HackerOne / Bugcrowd (mock transport only):**
- pagination (`links.next`) and the page cap, with `truncated` reported;
- 429/503 `Retry-After` (at most 3 retries, each capped at 60 s; anything longer is an error);
- API errors are surfaced without credentials;
- source URL and retrieval timestamp recorded;
- raw snapshot plus SHA-256 saved;
- output is always inactive candidate YAML; files are never overwritten;
- `.yaml` suffix required.

Live API behaviour is unverified, including the enum values and rate-limit headers, which are not
documented in the parts read.

## G. Documentation, static analysis and context budgets (P7, P8)

- **Docs updated:**
  - README (header 1.0.1; V2 marked **unreleased**; status table);
  - `ENGRAMSEC_V2.md` (new env vars);
  - `COMPATIBILITY_MATRIX.md`;
  - `V2_GAP_REPORT.md`;
  - `CURRENT_PROJECT_MAP.md`;
  - `BURP_MONTOYA_DESIGN.md`;
  - `SKILL_MIGRATION.md`;
  - `CHANGELOG.md`.
- **`requirements.txt`:** `jsonschema>=4.18` is now explicit. It was already imported and is
  installed through `mcp`.
- **Static analysis:**
  - no linter is installed, and none was installed;
  - `python -m compileall` is clean;
  - an AST unused-import/redefinition check over all V2-touched files found 1 issue (an unused
    `stat` import in a test), now fixed;
  - Java: `javac -Xlint:all -Werror` is clean. The `serial` lint is excluded only for the
    full-API build, because it fires on Burp's bundled API sources.
- **Context budgets (measured with `context_report`):**

| Budget | Requirement | Measured |
|---|---|---|
| MCP tool metadata | at least 40% below the 59547 B baseline | **35678 B, 40.1% below** (limit 35728 B; 50 B headroom). 91 default tools. |
| L1 resident (CLAUDE.md + native skill metadata) | — | 6475 B (v1.0.1 baseline: 6481 B) |
| `methodology_route` capabilities L1 | < 6 KB | 5857 B |
| AD patterns L1 search | small | 456 B for "kerberos"; one full pattern 1892 B (the 17 KB file is never resident) |
| Methodology skill files | ≤ 4096 B | max 4080 B (45 files) |
| Native skill bodies | ≤ budget | max 2093 B body / 2519 B file |

Lazy loading is unchanged: tool schemas are deferred by the host, and methodology files, patterns
and references load on demand.

## H. Tests and remaining gaps (P9)

**Full regression** (`tests/run_all.py`, 2026-12-02): **2104 pass / 0 fail / 11 skip**; the real
`sessions/` directory was untouched. V2 had 1808/0/6, and the v1.0.1 baseline 1522/0/6.

The 11 skips:
- 6 pre-existing v1 skips: `test_p6_closeout` 5 and `test_native_skills` 1;
- 5 in `test_v21_local_validation`, one per ProjectDiscovery tool that is not installed (dnsx,
  naabu, katana, nuclei, interactsh).

| V2.1 suite | Result |
|---|---|
| `test_v21_hardening.py` | 55 / 0 |
| `test_v21_ad_migration.py` | 163 / 0 |
| `test_v21_local_validation.py` (real host) | 51 / 0 / 5 skip |
| `test_v2_adapters.py` | 60 / 0 |
| `test_v2_integrations.py` | 72 / 0 |
| `test_v2_skills.py` | 81 / 0 |
| `test_v2_wordlists.py` | 100 / 0 |
| Java `ExtensionTests` (javac/java) | 17 / 0 |

**No test was weakened.** One V2 assertion, "v1 skills untouched (still schema v1)", was
deliberately superseded by "the 25 v1 skills keep their ids and are schema v2" (commented in the
test), because the migration was requested. Mutation checks confirmed that the new tests fail when
these protections are removed:
- the interactsh `-token` fix;
- the nuclei tag policy;
- negative-trigger routing.

**Remaining gaps (not claimed done):**
- Live validation of dnsx, naabu, PD httpx, katana, nuclei and interactsh-client. They are not
  installed.
- Live Burp REST: endpoint and field names, and scan cancellation (not implemented).
- The Montoya extension inside a running Burp; scope sync.
- Live HackerOne/Bugcrowd API behaviour.
- ~~Online review of the cited AD pattern sources~~: done in the release-readiness audit (2026-12-02).
- Tool metadata headroom is about 50 B, so any further tool or description growth needs trimming
  elsewhere.
