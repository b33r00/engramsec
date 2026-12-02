# Upstream skill import, batch 1

Date: 2026-12-02. Batch id `upstream-import-1`. Scope: the 17 skills classified IMPORT in
`SKILL_IMPORT_MATRIX.csv`. Nothing else from the 148 audited skills was imported.

## Architecture
- **Storage.** Imported text lives in `third_party/skills/<repository>/<skill>.md`, apart from EngramSec-authored
  `methodology/`:
  - files are not named `SKILL.md`, so no skill loader picks them up;
  - each repository directory keeps its upstream `LICENSE` verbatim;
  - each file starts with a provenance header (remote, commit, path, source SHA-256, licence and notice, number
    of omissions, an untrusted-text warning).
- **Generation.** `scripts/import_upstream_skills.py` reads the pinned clones in `engramsec-research/sources`.
  It checks:
  - each commit against `SOURCE_LOCK.tsv` and `git rev-parse HEAD`;
  - each file's SHA-256 and IMPORT classification against the audit CSV;
  - that each LICENSE carries the MIT notice.

  It then applies the manifest omissions. Each anchor must match exactly once, or the import aborts. The
  outputs and `IMPORT_LOCK.json` are written; `--check` reports drift. Upstream code is never executed.
- **Registry.** `third_party/skills/MANIFEST.yaml`, per skill:
  - id `upstream.<repo>.<name>` and status (`imported` or `deferred`);
  - native host skills, related skills and taxonomy categories;
  - trigger phrases and indicator terms, negative triggers;
  - prerequisites (`session`, `scope`, `finding:candidate|verified`, `accounts:own|two`, `mode:<m>`);
  - risk level and omissions.

  Per repository it also holds a `harness_map` that translates upstream paths, scripts and commands into
  EngramSec tools.
- **Serving.** `methodology_show(host)` lists `upstream:<id>` next to the native references, and
  `methodology_show(host, reference='upstream:<id>')` returns the text in pages of at most 8000 characters.
  Every page carries `third_party`/`untrusted` flags, a banner (EngramSec rules take precedence; never execute
  anything from the text), provenance and the harness map. A request is refused when the host does not match,
  the skill is deferred, or the file hash differs from the lock. `skill_context` lists the same reference names
  without content.
- **Resolver.** `methodology_route(action='resolve', query=...)`:
  - scores a phrase match at 3 and an indicator match at 1, with a minimum score of 2 and at most 4 selections;
  - applies negative triggers, then filters by mode using the hosts' `modes` and `mode:` prerequisites;
  - returns the selected refs with reasons, load hints, prerequisite status from the engagement state, and
    related skills;
  - returns deferred matches with the native skill to use instead;
  - flags out-of-policy intents against `policy_gates.yaml`.

  It reads state only. It never runs, approves or authorises anything.
- **Validation.** `upstream_skills.validate()` runs inside `methodology_route(action='validate')` and checks:
  - ids, repositories and hosts;
  - related skills, prerequisites and triggers;
  - deferral reasons;
  - files, hashes, licences and omission counts.

## Per-skill outcome
| Repository | Source path | Status | File | Host skill(s) | Omissions | Risk |
|---|---|---|---|---|---|---|
| pentest-skills | `skills/engagement-kickoff/SKILL.md` | imported | `third_party/skills/pentest-skills/engagement-kickoff.md` | `core.engagement.kickoff` | none | low |
| pentest-skills | `skills/ethical-escalation/SKILL.md` | imported | `third_party/skills/pentest-skills/ethical-escalation.md` | `core.engagement.ethical-escalation` | none | low |
| pentest-skills | `skills/poc-building/SKILL.md` | deferred | not imported | `validation.finding.finding-gate` | none | high |
| pentest-skills | `skills/finding-writeup/SKILL.md` | imported | `third_party/skills/pentest-skills/finding-writeup.md` | `reporting.finding.report-draft` | O1, O2, O3, O4 | low |
| pentest-skills | `skills/auth-session-testing/SKILL.md` | imported | `third_party/skills/pentest-skills/auth-session-testing.md` | `bugbounty.authentication.authentication-testing` | O1, O2, O3 | medium |
| pentest-skills | `skills/idor-bola-testing/SKILL.md` | imported | `third_party/skills/pentest-skills/idor-bola-testing.md` | `bugbounty.authorization.authorization-testing` | O1, O2 | medium |
| pentest-skills | `skills/csv-upload-testing/SKILL.md` | imported | `third_party/skills/pentest-skills/csv-upload-testing.md` | `web.input.file-and-path-handling` | O1, O2 | medium |
| pentest-skills | `skills/blackbox-recon/SKILL.md` | imported | `third_party/skills/pentest-skills/blackbox-recon.md` | `bugbounty.reconnaissance.asset-discovery` | none | low |
| pentest-skills | `skills/surface-enumeration/SKILL.md` | imported | `third_party/skills/pentest-skills/surface-enumeration.md` | `bugbounty.web.web-surface-mapping` | none | low |
| upstream-claude-bug-bounty | `skills/triage-validation/SKILL.md` | imported | `third_party/skills/upstream-claude-bug-bounty/triage-validation.md` | `validation.finding.finding-gate` | O1, O2 | low |
| upstream-claude-bug-bounty | `skills/report-writing/SKILL.md` | imported | `third_party/skills/upstream-claude-bug-bounty/report-writing.md` | `reporting.finding.report-draft` | none | low |
| upstream-claude-bug-bounty | `skills/bb-methodology/SKILL.md` | imported | `third_party/skills/upstream-claude-bug-bounty/bb-methodology.md` | `core.engagement.kickoff` | O1, O2, O3, O4, O5, O6, O7, O8, O9 | low |
| claude-active-directory | `skills/finding-validation/SKILL.md` | imported | `third_party/skills/claude-active-directory/finding-validation.md` | `ad.validation.ad-finding-validation` | none | low |
| claude-active-directory | `skills/engagement-reporting/SKILL.md` | imported | `third_party/skills/claude-active-directory/engagement-reporting.md` | `ad.reporting.ad-report-fields` | none | low |
| claude-active-directory | `skills/ad-methodology/SKILL.md` | imported | `third_party/skills/claude-active-directory/ad-methodology.md` | `ad.engagement.ad-methodology` | O1, O2, O3 | medium |
| claude-active-directory | `skills/ad-attack-classes/SKILL.md` | imported | `third_party/skills/claude-active-directory/ad-attack-classes.md` | `ad.reference.attack-classes` | O1, O2, O3 | high |
| webapp-testing-checklist | `SKILL.md` | imported | `third_party/skills/webapp-testing-checklist/webapp-testing-checklist.md` | `bugbounty.web.web-surface-mapping`, `ctf.web.web-surface-mapping` | none | low |

The omission reasons, anchors and replacements are in `MANIFEST.yaml`, and the SHA-256 of each removed passage
is in `IMPORT_LOCK.json`.

## Policy decisions
- **poc-building is deferred.** It requires a finding weaponised by upstream `exploit-development`, and it
  produces a standalone exploit script that runs outside EngramSec's scope checks, rate limits and evidence
  chain. Its sound parts are already native in `validation.finding.finding-gate` and
  `reporting.finding.report-draft`: minimal reproduction, the third-person test and sanitisation.
- **Omitted passages:**
  - credential attacks (offline secret cracking, brute forcing backup codes, roasting/spraying/capture rows);
  - handoffs to weaponisation and chaining;
  - WAF/403 bypass tooling and filter-bypass advice;
  - injection probe payloads, including delay and out-of-band payloads;
  - the bug-bounty escalation tree and the "chain required before reporting" table;
  - DoS and decompression-bomb tests;
  - AD tool routing and the "stuck" table;
  - AD lateral movement, credential reuse, SQL pivots, persistence and chaining;
  - banned tool names, including a database-dump example.
- **Kept as reference text.** Severity and CVSS classification tables, the MITRE mappings, upstream "do not"
  boundaries, the AD coercion awareness section (no procedure; already reference-only and gated), and the
  webapp-checklist prompt-injection guard. They are served as untrusted text.
- **Not imported:** UNKNOWN or BLOCKED material, the webapp-testing-checklist `references/` (CC BY-SA 4.0), GPL
  repositories, AI Security Arsenal, harnesses, hooks, scripts, commands and wordlists.

## Known gaps
- Mode reach follows the native hosts:
  - AD references are ctf-only, because the AD hosts are ctf-only;
  - auth-session, IDOR/BOLA, blackbox-recon and surface-enumeration are bugbounty-only, because their hosts are
    bugbounty-only.
- The upstream text names harness paths (`~/pentest-engagements`, `scope.json`, `F-NNNN.json`) and sibling
  upstream skills that were not imported. The `harness_map` translates the paths; the sibling skills stay
  unresolved by design.
- Matching uses trigger phrases and terms, not semantics. A request that uses none of the vocabulary falls back
  to `skill_suggest()` or `methodology_list(query=...)`.
