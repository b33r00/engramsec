# EngramSec V2: release-readiness audit

Date: 2026-12-02. Worktree `/home/b3r0/Dokumentumok/engramsec-v2`, branch `v2-dev` (HEAD `d6f5e03`,
the v1.0.1 release commit; all V2 work is uncommitted). The audit started with 46 modified and
27 untracked entries; the owner commits manually.

## A. Executive result

**BLOCKED — ENVIRONMENT OR DEPENDENCIES UNAVAILABLE.**

No known code defect remains, and every release-critical security fix is verified by tests. V2
advertises integrations that have never run against the real product:
- Burp REST;
- the Burp Montoya extension inside Burp;
- six ProjectDiscovery binaries;
- the HackerOne and Bugcrowd APIs.

Each of these needs something this host or this audit cannot provide: a running Burp
Professional, the tool binaries, or platform credentials.

There are two ways forward, and the owner chooses:
1. Run the operator checklist (F), then re-audit.
2. Ship 2.0.0 with those integrations explicitly labelled *experimental / unverified*. That is a
   documentation change, not a code change.

## B. Verified components

Key:
- **Unit**: unit-tested.
- **Mock**: tested against a mock or fake binary.
- **Identity**: the real binary's identity was checked.
- **Localhost**: integration-tested against a localhost fixture.
- **Real runtime**: run inside the real application.

| Component | Implemented | Unit | Mock | Identity | Localhost | Real runtime | Not verified |
|---|---|---|---|---|---|---|---|
| Central scope, evidence and trace (v1 core) | yes | yes | — | — | yes (v1 labs) | yes (v1.0.1) | — |
| Wordlist Manager | yes | yes | — | — | yes | **yes**: real `/usr/share/wordlists` (6280 files) and real ffuf | `/usr/share/seclists` (absent on this host) |
| ffuf (`web_dir_scan`, `ffuf_fuzz`, `adapter_run`) | yes | yes | yes | yes (2.1.0) | **yes** (127.0.0.1) | — | — |
| subfinder | yes | yes | yes (fake) | yes (2.17.0) | no: it queries third parties, so it is approval-gated and never run | — | live run |
| dnsx, naabu, PD httpx, katana | yes | yes | yes (fake) | **not installed** | no | — | everything real |
| nuclei | yes | yes (template policy, about 30 checks) | yes (fake) | **not installed** | no | — | flags and behaviour of the real binary |
| interactsh-client | yes | yes (token handling) | yes (fake) | **not installed** | no | — | real client |
| Python httpx impostor refusal | yes | yes | — | yes (real venv CLI refused) | yes (`http_probe` falls back to curl) | — | — |
| Skill schema v2 / routing / 45 skills | yes | yes (golden routing) | — | — | — | — | — |
| AD packs and `patterns.yaml` | yes | yes (validator) | — | — | — | — | Sources: **verified online 2026-12-02** (see below) |
| Burp REST bridge | yes | yes | **mock only** | — | — | **no** | endpoint and field names, `Location` task id, scan cancel (not implemented) |
| Burp Montoya extension | yes | yes (17 Java tests) | — | compiles against Montoya API 2026.2.127 | Java→Python drop round trip | **no** (Burp not running) | load, context menu, real proxy items |
| `burp_bridge import_drop` | yes | yes | — | — | yes (real Java producer) | — | real Burp-produced files |
| HackerOne scope import | yes | yes | **mock only** | — | — | **no** | live API, enum values, rate headers |
| Bugcrowd scope import | yes | yes | **mock only** (+ offline file) | — | — | **no** | the live JSON format is undocumented |
| Report drafts | yes | yes (verified-only; candidate refused; never submitted) | — | — | — | — | — |

**Montoya extension.**
- Source: `integrations/burp-montoya`.
- API: Montoya **2026.2.127**, from `montoya-api.jar` inside the local Burp jar (Burp build 47134).
- Compiler checks: `-Xlint:all -Werror` is clean against the standalone API jar. Against the
  full Burp jar, `-serial` is excluded because it fires on Burp's own sources.
- Reproducible build: two clean offline Gradle builds produced byte-identical jars
  (SHA-256 `b0de7b330495b424…`, 5 classes; the test fixture is excluded).
- Registration: a public no-argument `BurpExtension`, which is what the API requires. It
  registers one context-menu provider, and Burp removes that registration on unload. There is no
  listener, no thread and no network access.
- Drop files: format `engramsec-burp-drop/1`, mode 0600, atomic rename, `.sha256` manifest written
  last. Limits are 50 items and 256 KB per message, with truncation flagged. A missing or
  symlinked drop directory is refused.

**Wordlists (rechecked in this audit).**
- Two independent refreshes produced the same 6280 paths, with identical ids, SHA-256 values and
  classifications, and 68 duplicate groups each time.
- Profile `small` → `/usr/share/wordlists/SecLists/Discovery/Web-Content/common.txt`
  (`wl-4fe7f0da6d0e`, 4752 entries, SHA-256 recorded). Real ffuf against 127.0.0.1 found the
  fixture paths `/admin` and `/robots.txt`.
- The cache hit and its invalidation on a content change were also checked; see the local
  validation run in E.

**AD sources (checked online 2026-12-02).**
- MS-ADTS rev 70.0, MS-KILE rev 50.0, SpecterOps "Certified Pre-Owned" (Schroeder and Christensen,
  2021-06-17) and MITRE ATT&CK v20.1 were all reachable, and the cited claims are supported.
- Corrections made in `patterns.yaml`:
  - S4U and constrained delegation are specified in **MS-SFU**, not MS-KILE. Added MS-SFU rev 25.0.
  - `msDS-AllowedToDelegateTo` and `msDS-AllowedToActOnBehalfOfOtherIdentity` are defined in
    **MS-ADA2**, not MS-ADTS. Added MS-ADA2 rev 34.0.
  - Flag names now match the spec: `ADS_UF_DONT_REQUIRE_PREAUTH`, `ADS_UF_TRUSTED_FOR_DELEGATION`
    and `ADS_UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION`.
  - The user-SPN pattern no longer cites MS-KILE, because its ticket-key claim was not located
    there. It now cites the upstream concept plus ATT&CK T1558.003.
  - Each source records the exact sub-pages that were verified.
- RBCD is not named as such in any Microsoft spec that was checked. Only the attribute is
  specified; this is recorded in the source note.
- The file remains a reference resource: the validator rejects exploit-tool strings, and every
  pattern is gate-bound.

## C. Remaining blockers

| # | Severity | Component | Reason | Required action | Prevents 2.0.0? |
|---|---|---|---|---|---|
| 1 | High | `burp_bridge` REST (`burp_bridge.py`) | Endpoint and field names (`issue_type_id`, `typical_severity`, `Location`) were tested only against a mock. Burp's REST implementation is obfuscated, so they can't be checked offline. | F.2 against a running Burp Pro | Yes, unless labelled experimental |
| 2 | High | Montoya extension (`integrations/burp-montoya`) | Never loaded into Burp | F.1 | Yes, unless labelled experimental |
| 3 | Medium | `adapter_run` nuclei and interactsh | Real binaries absent. Flags `-disable-redirects`, `-nmhe`, `-etags`, `-config` and `-psf` are unverified on current releases. These two are security-sensitive. | F.3 | Yes for these adapters (they can be marked experimental) |
| 4 | Medium | `adapter_run` dnsx, naabu, PD httpx, katana | Real binaries absent | F.3 | No if labelled experimental |
| 5 | Medium | `platform scope_import` (H1, Bugcrowd) | Mock only. The Bugcrowd format is undocumented. | F.4 with the operator's own read-only credentials | No if labelled experimental (output is inactive candidates by design) |
| 6 | Low | Release metadata | `version.py` is 1.0.1, and the CHANGELOG has V2 under `[Unreleased]` | G | Yes (mechanical) |
| 7 | Low | Context budget | 50 B of tool-metadata headroom (35678 / 35728 B) | none now; any change must trim elsewhere | No |
| 8 | Low | Wordlist catalog | Extensionless files are valid list names, so SecLists' `LICENSE` is catalogued (`misc`, confidence 0.3; never profile-selected) | optional exclusion rule later | No |
| 9 | Low | Dependencies | A fresh install resolves mcp 2.3.0 and httpx 0.29.0. Five suites passed on it (see E); the full suite was run only on the dev venv. | Optional: run the full suite on a fresh venv before tagging | No |

## D. Security assessment

All the V2.1 fixes are verified by tests and were rerun in this audit (see E).

| Area | Verified |
|---|---|
| interactsh | No token in argv, `/proc/<pid>/cmdline`, the child environment, the result, trace, evidence or logs. Config is 0600 in a 0700 directory and removed after success, failure, timeout and cancellation. Token files that are symlinked, group/world-readable, over-long or contain whitespace are refused. |
| nuclei | Explicit roots are required. Traversal, symlinks, malformed YAML and forbidden content are refused. Tag and explicit-path selection use one policy. Only validated files are passed with `-t`. There is an audit record. |
| adapters | Credential environment variables are stripped. Cancellation kills the child. List files contain only authorized targets. Discovered hosts, CNAMEs, IPs and redirects are never authorized. Rate comes from the lease. URL tools go through the scope proxy. |

Residual risks and their mitigations:
- **interactsh config window.** During a run, the config file can be read by processes running as
  the same user. Mitigation: the run is short-lived and other users are excluded. This is
  inherent to the upstream client (no stdin or fd option).
- **Drop-file manifest.** It detects corruption and partial writes; it does not prove
  authenticity. Another process running as the same user could plant a matching pair.
  Mitigations: the drop directory must be owner-only; every item is scope-checked and
  re-redacted; imports are candidates only.
- **nuclei template policy is static.** It has not been tested against current nuclei template
  semantics (blocker 3). Roots are operator-chosen, and the policy refuses anything outside safe
  http GET/HEAD/OPTIONS.
- **Burp scans.** Rate and concurrency are enforced by Burp's named configuration, not by
  EngramSec. Mitigations: in bug-bounty mode a named configuration is required, scans are gated by
  approval, and the include rules are exactly the authorized URLs.
- **ffuf `extra_args` is a deny list**, so an unknown future ffuf flag is not blocked. The target,
  wordlist, rate, threads, output, proxy, request and input flags are denied; the scope gate and
  rate lease still apply.

No unresolved High security defect is known.

## E. Regression results

Final full regression (after this audit's changes: `patterns.yaml` citations and README):

```
cd /home/b3r0/Dokumentumok/engramsec-v2 && rm -rf tests/logs && \
  /home/b3r0/Dokumentumok/pentest-mcp/.venv/bin/python tests/run_all.py
```

Result: **`TOTAL PASS=2104 FAIL=0 SKIP=11`**, exit 0, `real sessions/ untouched: True`. Every
suite reported `FAIL=0`.

The skips are explained as follows:
- **6 v1 skips** (unchanged since v1.0.1): `test_p6_closeout` 5 and `test_native_skills` 1.
- **5 V2 skips**, all in `test_v21_local_validation` real-binary runs: dnsx, naabu, katana, nuclei
  and interactsh-client are not installed.

**Targeted runs in this audit:**

| Run | Result |
|---|---|
| `tests/test_v21_local_validation.py` | 51 / 0 / 5 |
| `test_v21_ad_migration`, `test_v2_skills`, `test_p8_methodology` (after the source corrections) | 163/0, 81/0, 95/0 |
| Clean venv (`pip install -r requirements.txt` in a scratch venv): `test_v2_skills`, `test_v2_integrations`, `test_v21_hardening`, `test_native_skills`, `test_local_first` | 81/0, 72/0, 55/0, 126/0/1, 22/0 (all imports OK; 91 tools) |
| Java `ExtensionTests` | 17 / 0 |

V2.1 reference: 2104/0/11. v1.0.1 baseline: 1522/0/6.

**Context budgets (measured):**

| Budget | Value | Limit | Headroom |
|---|---|---|---|
| Tool metadata | 35678 B, 40.1% below baseline | 35728 B | 50 B |
| Capabilities list | 5857 B | 6144 B | 287 B |
| Largest skill file | 4080 B | 4096 B | 16 B; 0 of 45 files over the limit |

## F. Operator checklist (needs your access)

1. **Montoya in Burp.**
   ```
   cd integrations/burp-montoya
   gradle --offline jar -PburpJar=$HOME/Burpsuite-Professional/burpsuite_pro_v2026.jar
   mkdir -m 700 ~/engramsec-drop
   PENTEST_MCP_BURP_DROP=$HOME/engramsec-drop <start Burp as you normally do>
   ```
   Then:
   1. In Burp: Extensions → Installed → Add → type Java →
      `integrations/burp-montoya/build/libs/engramsec-burp-montoya.jar`. Expect the Output tab to
      show "EngramSec drop loaded; drop directory: configured".
   2. Run `python3 -m http.server 8000 --bind 127.0.0.1` in a scratch directory.
   3. Send `GET http://127.0.0.1:8000/` through Repeater. Add a test header such as
      `Authorization: Bearer test123`.
   4. Right-click → Extensions → "Send to EngramSec (1 selected)". Expect exactly one
      `engramsec-*.json` and its `.sha256`, both 0600, in the drop directory, with no `test123`
      in either file.
   5. In EngramSec, start a CTF session with scope `127.0.0.1:8000`, then run
      `burp_bridge(action='import_drop')`. Expect `imported: 1`, the file moved to
      `processed/<sha256>.json`, and a candidate observation.
   6. Unload the extension and confirm Burp logs no errors.
2. **Burp REST** (same Burp; enable the REST API in Burp's settings, bound to 127.0.0.1, with an API key; the menu location varies by Burp version).
   Set `PENTEST_MCP_BURP_URL=http://127.0.0.1:1337` and `PENTEST_MCP_BURP_API_KEY=…`, then run:
   1. `burp_bridge(action='health')`;
   2. `burp_bridge(action='issue_definitions')`;
   3. `burp_bridge(action='scan_launch', urls=['http://127.0.0.1:8000/'], approve=True)`;
   4. `scan_status` and `import_issues` with the returned task id.

   Report any field-name mismatch.
3. **Optional ProjectDiscovery tools.** Install them yourself, e.g. `go install
   github.com/projectdiscovery/{dnsx,naabu,httpx,katana,nuclei,interactsh-client}/...@latest` or
   your distro's packages. Put nuclei templates in a directory and export
   `PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS`. Then:
   1. `adapter_run(adapter='status')`, expecting `identity_ok` for each;
   2. `.venv/bin/python tests/test_v21_local_validation.py`, whose skips should disappear;
   3. for interactsh, an operator-owned server via `PENTEST_MCP_INTERACTSH_SERVER`.
4. **HackerOne (optional).** With your own API token, run
   `platform(action='scope_import', platform='hackerone', program='<a program you are in>',
   out_path='/tmp/h1-scope.yaml')`. Review the inactive YAML, the snapshot and the hash. Nothing
   is submitted.

## G. Release checklist (before tagging 2.0.0)

1. Close blockers 1–5 (F.1–F.4), or decide to label those integrations *experimental /
   unverified* in the README and CHANGELOG.
2. Bump `version.py` to `2.0.0`, update the README header, and move CHANGELOG `[Unreleased]` to
   `[2.0.0] — <date>`.
3. Optional: run the full regression on a fresh venv (`pip install -r requirements.txt`).
4. Run the full regression once more on the final tree, and `evidence_verify` on any demo
   engagement.
5. Owner: commit, tag and push manually. Keep `integrations/burp-montoya/build/` out of the
   repository (it is in `.gitignore`).

## H. Git and baseline integrity

| Check | Result |
|---|---|
| V1.0.1 baseline `../engramsec-clean` | `git status` empty, tag `v1.0.1`, HEAD `d6f5e03`; it was only read (`PYTHONDONTWRITEBYTECODE=1`) |
| Commits, tags and pushes | None. V2 HEAD is still `d6f5e03`, with no stash. Git config and remotes untouched. |
| Existing modifications | Preserved. The V2 worktree's set of changed paths is identical to the audit start (46 M / 27 ??), and edits stayed inside those paths. `pentest-mcp` still has its 45 pre-existing entries (HEAD `62b9f7c`) and was not touched. |
| Real `sessions/` | Untouched (`run_all.py` check). Every run used throw-away `PENTEST_MCP_SESSIONS_DIR` directories. |
| Location of work | Only the V2 worktree. Build outputs, the clean venv and the API extraction live in the session scratchpad; no `build/`, `.gradle/` or bytecode is untracked in the repository. |
| External activity | No scans. Only localhost fixtures were used. The network was used only for public documentation pages (the source review) and PyPI (the clean-venv install check). |
