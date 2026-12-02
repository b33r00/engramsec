# Upstream skill import audit (file level)

Date: 2026-12-02 · Scope: the 8 checkouts pinned in `engramsec-research/sources/SOURCE_LOCK.tsv` ·
Status: **inventory and licensing audit only. Nothing was copied, imported or registered.**
Companion files: `SKILL_IMPORT_MATRIX.csv` (one row per unit) and `SKILL_COVERAGE_MATRIX.md`.

This is not legal advice. Where the licence terms need a lawyer's reading (ShareAlike, conflicting
licence claims, rights in third-party material), this audit records the question and does not answer it.

## 1. Method
- **Generator:** `engramsec-research/audit/_scripts/build_import_audit.py`. It is stdlib-only, run with
  `python3 -I`, and treats every upstream file as text: it never imports or executes upstream code.
  - Inputs: `git ls-files` for every repository, so every tracked file is covered.
  - Per file: a SHA-256, and assignment to exactly one *unit*.
  - Per skill: frontmatter, headings, bundled files, tool mentions, risk-term flags and agent-steering phrases.
  - Per unit: a licence rule.
  - Then: a keyword taxonomy match and pairwise comparison of same-named skills (`difflib`).
- **Reproduce:**
  `python3 -I build_import_audit.py ~/Dokumentumok/engramsec-research/sources ~/Dokumentumok/engramsec-v2 <out_dir>`.
  This rewrites `SKILL_IMPORT_MATRIX.csv` (SHA-256 `ef9f7966…` for this edition).
- **Units:**
  - One unit per `SKILL.md` directory: the skill plus everything bundled under it.
  - One per slash-command, agent or rule prompt file.
  - Otherwise one per top-level (or second-level) directory: engines, tests, docs, hooks and so on.
- **Read in full for licensing and provenance:** every root licence file; `Claude-BugHunter/NOTICE`,
  `LICENSE-CONTENT`, `docs/credits.md` and the licence clause of `CONTRIBUTING.md`;
  `webapp-testing-checklist/LICENSE-CONTENT.md`; the nested `FONT-LICENSE.txt`; the head of
  `netflix-privacy-analysis/sources/privacy_statement_raw.md`; a sample of `docs/disclosed-reports/`; the context
  of every agent-steering hit.
- **Not read line by line:** skill bodies, beyond what classification needed. Decisions on bodies rest on
  metadata plus the rules below. Every IMPORT/ADAPT candidate still needs a full read before it is actually
  imported.

## 2. Repository verification
All 8 checkouts are at the locked commit, have the locked `origin` remote and a clean working tree, and none
was modified. Every clone is **shallow (depth 1)**, so per-file authorship and history cannot be recovered
locally. This limits several provenance questions (§8).

| Repository (dir) | Commit | Tracked files | SKILL.md | Units |
|---|---|---|---|---|
| Claude-BugHunter (elementalsouls) | `04abf749b2d0` | 411 | 85 | 131 |
| upstream-claude-bug-bounty (shuvonsec/claude-bug-bounty) | `82f4512ec432` | 454 | 26 | 119 |
| ai-security-arsenal (hardw00t) | `a1a68f7010a9` | 343 | 12 | 14 |
| claude-active-directory (Evaluris-Solutions) | `444b2a0cfd4b` | 98 | 9 | 49 |
| pentest-skills (ahmdobeidat) | `0776970614c8` | 82 | 14 | 26 |
| webapp-testing-checklist (AccessITGroup) | `d79e59434bb7` | 55 | 1 | 18 |
| web-pentest-sample (strobes-security) | `101c3fd96e2f` | 34 | 1 | 7 |
| awesome-bugbounty-tools (vavkamil) | `1a45a1269c8e` | 10 | 0 | 6 |
| **Total** | | **1,487 (all accounted)** | **148** | **370** |

Units by type: 148 skills, 72 command prompts, 17 agent prompts, 5 rules, 34 doc groups, 20 script/code
groups, 14 eval groups, 11 repo-CI groups, 7 licence/notice files, 5 wordlist/data groups, 5 asset groups,
4 hook groups, 4 test groups, 1 schema group, 1 template group and 22 other groups.

## 3. Licence findings
### Root and nested licence files
| Repository | Files found | Applies to |
|---|---|---|
| Claude-BugHunter | `LICENSE` (MIT, © 2026 Sachin Sharma), `LICENSE-CONTENT` (CC BY 4.0), `NOTICE`, `docs/credits.md`, `CONTRIBUTING.md` (contributions under MIT), `skills/offensive-osint/scripts/assets/FONT-LICENSE.txt` (OFL-1.1) | `NOTICE`: code under MIT, documentation and skill content under CC BY 4.0. `credits.md` "License notes": original work is MIT. These conflict (U-2). The font asset is OFL-1.1. |
| upstream-claude-bug-bounty | `LICENSE` (MIT, © 2026 Claude Bug Bounty Hunter Contributors) | The whole repo, **except** `netflix-privacy-analysis/` (a verbatim third-party document plus PDFs). Some Solidity snippets carry `SPDX: MIT` and three are `UNLICENSED`. |
| claude-active-directory | `LICENSE` (MIT, © 2026 Evaluris Solutions Group), README licence section | The whole repo. The harness (`agent.py`, `tools/`, `commands/`…) resembles shuvonsec's harness without attribution (U-3, unproven). |
| pentest-skills | `LICENSE` (MIT, © 2026 Ahmad Shadi Obeidat (l0mb4rd)); `AUTHORIZED-USE.md` is a usage policy, not a licence | The whole repo. |
| webapp-testing-checklist | `LICENSE` (MIT, © 2026 AccessIT Group), `LICENSE-CONTENT.md` | `SKILL.md`, README and evals are MIT. **`references/` is CC BY-SA 4.0**, derived from the OWASP WSTG (© OWASP Foundation). |
| web-pentest-sample | `LICENSE` (MIT, © 2026 Strobes Security) | The whole repo. Bundled credential wordlists are excluded on policy grounds, not licence. |
| awesome-bugbounty-tools | `LICENSE` (CC0 1.0) | The catalogue. |
| ai-security-arsenal | **none** (whole tree searched; the only hit is a workflow named `license_audit.md`) | All rights reserved by default. |

### Counts
Skills (148) by applicable licence:

| Licence | Skills | Notes |
|---|---|---|
| MIT | 51 | AD 9, pentest-skills 14, upstream 26, web-pentest-sample 1, webapp-testing-checklist 1 |
| CC BY 4.0 / MIT, conflicting claims (U-2) | 77 | Claude-BugHunter original or community content |
| MIT upstream + local modifications (U-2) | 8 | Claude-BugHunter vendored foundation skills |
| No licence (all rights reserved) | 12 | ai-security-arsenal |

All 370 units by licence:

| Licence | Units |
|---|---|
| MIT | 219 |
| CC BY 4.0 / MIT conflict | 102 (+3 mixed code/content groups) |
| Vendored MIT + modifications | 20 (8 skills + 12 commands) |
| None | 14 |
| CC0-1.0 | 6 |
| Third-party verbatim (Netflix) | 5 |
| CC BY-SA 4.0 | 1 (`webapp-testing-checklist/references/`, 13 files) |
| OFL-1.1 | 1 font file, inside a CC BY/MIT unit |

### Interaction with EngramSec's licence
EngramSec is PolyForm Shield 1.0.0. Third-party obligations stay separate and explicit, and none of them is
replaced by the project licence:
- **MIT.** Redistribution and sublicensing are permitted if the copyright and permission notice is kept. The
  imported files should stay marked MIT, with the notice in `THIRD_PARTY_NOTICES`.
- **CC BY 4.0.** It requires attribution, a licence link and an indication of changes. It also forbids
  "additional or different terms" that restrict recipients' use of the licensed material (§2(a)(5)(B)), so
  the material would have to stay under CC BY 4.0, not PolyForm. **Needs legal review** before any import.
- **CC BY-SA 4.0** (WSTG-derived): ShareAlike applies to adaptations. EngramSec already keeps OWASP-citing
  methodology files separately marked `CC-BY-SA-4.0`. Whether that separation suffices for the overall
  distribution **needs legal review**.
- **No licence, or third-party verbatim text:** no redistribution right.

## 4. Mixed licensing, derivations and third-party material
| ID | Finding | Effect |
|---|---|---|
| D-1 | Claude-BugHunter vendors 8 skills and 12 commands from shuvonsec/claude-bug-bounty (MIT). All 8 skills differ from the upstream copies at `82f4512e`: bugcrowd-reporting 8 changed lines, web3-audit 56, meme-coin-audit 102, report-writing 106, bug-bounty 180, triage-validation 193, bb-methodology 214, web2-recon 481, security-arsenal 857. | Use the clean upstream MIT copy. The local changes are under U-2. |
| D-2 | Claude-BugHunter credits 7 skills with community additions (@sseshachala, PR #30 → #58): hunt-jwt-crypto, hunt-oauth, hunt-ssrf, hunt-graphql, hunt-llm-ai, hunt-websocket, supply-chain-attack-recon. It also claims 20 "community-contributed skills (v3)" without listing them (U-4). `CONTRIBUTING.md` states contributions are MIT. | Per-skill authorship unknown. Depth-1 clones cannot settle it. |
| D-3 | Claude-BugHunter `hunt-*` skills are "curated from disclosed HackerOne reports", scaffolded with shuvonsec/public-skills-builder (MIT). The sampled `docs/disclosed-reports/` file is the author's own summaries citing public sources (RFCs, PortSwigger Research), not report text. | Rights in any quoted report text are not established by the repo licence (U-5). Check for quotations before any adaptation. |
| D-4 | `upstream-claude-bug-bounty/netflix-privacy-analysis/` contains Netflix's privacy statement verbatim, plus generated PDFs including "…_Verbatim.pdf". | **BLOCKED.** The repo's MIT licence cannot license Netflix's text. Unrelated to EngramSec. |
| D-5 | `webapp-testing-checklist/references/` is WSTG-derived (CC BY-SA 4.0, © OWASP); the rest of that repo is MIT. | Mixed-licence repo. Keep the licence boundary when importing. |
| D-6 | Upstream `bugcrowd-reporting` is 98.8% line-identical to Claude-BugHunter's, which `credits.md` lists as BugHunter **original** work. | Copy direction unknown (U-8). The upstream file is classified UNKNOWN, not IMPORT. |
| D-7 | Root `SKILL.md` vs `skills/bug-bounty/SKILL.md` (upstream): line ratio 0.84. AD root `SKILL.md` vs `skills/ad-pentest`: ratio 0.76. | Internal duplicates. Pick one per repo. |
| D-8 | Citations of external corpora: PayloadsAllTheThings / swisskyrepo, HackTricks, PortSwigger Web Security Academy, SecLists, MITRE ATT&CK, OWASP. | Citations and links only, as far as observed. Copying was **not verified** line by line. HackTricks and PortSwigger Academy content carry their own terms: re-check any section that reproduces them before import. |
| D-9 | Some files contain prompt-injection example strings ("ignore previous instructions"): `hunt-llm-ai`, `web2-vuln-classes`, the CI/CD sections of BugHunter's `bug-bounty` and `bb-local-toolkit`. `webapp-testing-checklist/SKILL.md` contains a defensive rule *against* such text. | Descriptive test strings, not aimed at an operator. If imported, they must stay quoted and fenced, inside reference material served as untrusted. |

## 5. Classification rules
| Class | Rule applied |
|---|---|
| IMPORT | Clear permissive licence (MIT; CC BY-SA only for the WSTG references, with the legal-review flag), no unresolved provenance, in policy, and a clear EngramSec home. *Import* means carrying the text with its notice, normally as an on-demand reference of an existing or new EngramSec skill. |
| ADAPT | Licence permits it, but the content mixes in-policy and out-of-policy material, needs splitting, targets a domain without EngramSec tooling, or only its structure is useful (schemas, templates, evals). |
| REFERENCE_ONLY | Licence may permit it, but: an EngramSec policy exclusion (exploitation, credential attacks, post-exploitation, autonomous drivers, payload or WAF-evasion libraries); executable harness code (EngramSec executes only through its own scoped tools); wordlists or data; a superseded or vendored copy; or general documentation. |
| BLOCKED | No redistribution right: ai-security-arsenal (no licence) and the Netflix verbatim document. |
| UNKNOWN | Conflicting or unresolved licence or provenance: Claude-BugHunter original and community content (U-2/U-4/U-5), and the upstream `bugcrowd-reporting` (U-8). Both licences claimed for BugHunter content would permit redistribution with attribution, but the conflict must be settled with the author first. |

A separate column, `Policy fit`, records EngramSec's hard rules independently of licence:

| Policy fit | Skills |
|---|---|
| in-policy | 15 |
| in-policy, gated steps | 81 |
| new domain without EngramSec tooling | 35 |
| out-of-policy | 17 |

`Risk flags` lists what each skill touches (exploitation, credential attack, relay/coercion, post-exploitation,
evasion, autonomy); this audit reproduces none of it.

## 6. Totals by classification
| Class | Skills | All units | Files |
|---|---|---|---|
| IMPORT | 17 | 25 | 40 |
| ADAPT | 20 | 35 | 71 |
| REFERENCE_ONLY | 30 | 199 | 773 |
| BLOCKED | 12 | 19 | 353 |
| UNKNOWN | 69 | 92 | 250 |

Skills by repository:

| Repository | IMPORT | ADAPT | REFERENCE_ONLY | BLOCKED | UNKNOWN |
|---|---|---|---|---|---|
| Claude-BugHunter | 0 | 0 | 17 | 0 | 68 |
| upstream-claude-bug-bounty | 3 | 13 | 9 | 0 | 1 |
| pentest-skills | 9 | 3 | 2 | 0 | 0 |
| claude-active-directory | 4 | 3 | 2 | 0 | 0 |
| webapp-testing-checklist | 1 | 0 | 0 | 0 | 0 |
| web-pentest-sample | 0 | 1 | 0 | 0 | 0 |
| ai-security-arsenal | 0 | 0 | 0 | 12 | 0 |

## 7. First import batch (exact sources)
These are all MIT, in policy and free of unresolved provenance. Each one maps onto an existing EngramSec skill
as an on-demand reference, so no new routing is needed. Every file must still be read in full at import time,
with commands fenced and the policy banner applied.

| # | Source (repo @ commit : path) | EngramSec home |
|---|---|---|
| 1 | pentest-skills @0776970614c8 : `skills/engagement-kickoff/SKILL.md` | core.engagement.kickoff |
| 2 | pentest-skills : `skills/ethical-escalation/SKILL.md` | core.engagement.ethical-escalation |
| 3 | pentest-skills : `skills/poc-building/SKILL.md` | validation.finding.finding-gate |
| 4 | pentest-skills : `skills/finding-writeup/SKILL.md` | reporting.finding.report-draft (+ retest) |
| 5 | pentest-skills : `skills/auth-session-testing/SKILL.md` | bugbounty.authentication.authentication-testing |
| 6 | pentest-skills : `skills/idor-bola-testing/SKILL.md` | bugbounty.authorization.authorization-testing |
| 7 | pentest-skills : `skills/csv-upload-testing/SKILL.md` | web.input.file-and-path-handling |
| 8 | pentest-skills : `skills/blackbox-recon/SKILL.md` | bugbounty.reconnaissance.asset-discovery |
| 9 | pentest-skills : `skills/surface-enumeration/SKILL.md` | bugbounty.web.web-surface-mapping |
| 10 | upstream-claude-bug-bounty @82f4512ec432 : `skills/triage-validation/SKILL.md` | validation.finding.finding-gate |
| 11 | upstream-claude-bug-bounty : `skills/report-writing/SKILL.md` | reporting.finding.report-draft |
| 12 | upstream-claude-bug-bounty : `skills/bb-methodology/SKILL.md` | core.engagement.kickoff |
| 13 | claude-active-directory @444b2a0cfd4b : `skills/finding-validation/SKILL.md` | ad.validation.ad-finding-validation |
| 14 | claude-active-directory : `skills/engagement-reporting/SKILL.md` | ad.reporting.ad-report-fields |
| 15 | claude-active-directory : `skills/ad-methodology/SKILL.md` | ad.engagement.ad-methodology |
| 16 | claude-active-directory : `skills/ad-attack-classes/SKILL.md` | ad.reference.attack-classes (knowledge; gates stay unsupported) |
| 17 | webapp-testing-checklist @d79e59434bb7 : `SKILL.md` (MIT part only) | methodology/taxonomy/wstg.yaml |

Batch 1b, after legal review of ShareAlike: `webapp-testing-checklist/references/*.md` (13 files,
CC BY-SA 4.0).

Batch 2 is the ADAPT set, which needs splitting or exclusions:
- `web2-vuln-classes` (the main source for the web gaps in the coverage matrix)
- `graphql-audit`, `web2-recon`, `jsmax`, `client-reverse`, `bug-chaining`
- pentest-skills `vuln-hunting`, `pentest-research`, `vuln-chaining`
- AD `ad-pentest`, `ad-recon`, `ad-cs-pki`
- the new-domain skills: `cicd-security`, `mcp-server-audit`, `agentic-app-audit`, `llm-redteam`,
  `mobile-pentest`, `web3-audit` (without the UNLICENSED Solidity blocks), `meme-coin-audit`

## 8. Reference-only and blocked sources
- **BLOCKED:**
  - all of ai-security-arsenal (12 skills plus 2 other units; link by URL only);
  - `upstream-claude-bug-bounty/netflix-privacy-analysis/` (5 units).
- **REFERENCE_ONLY on policy grounds (17 skills):**
  - pentest-skills: `exploit-development`, `post-exploitation`.
  - upstream: `credential-attack`, `johnwick`, `omni-killchain`, `security-arsenal`, `cloud-pentest`.
  - Claude-BugHunter: `exploit-completion`, `hunt-brute-force`, `hunt-captcha-bypass`, `hunt-rce`,
    `hunt-deserialization`, `m365-entra-attack`, `okta-attack`, `redteam-mindset`, `security-arsenal` (vendored).
  - AD: `ad-arsenal`.
- **REFERENCE_ONLY for other reasons:**
  - the vendored BugHunter copies (use upstream);
  - the root routers of upstream and AD (duplicates);
  - `bug-bounty`, `argus`, `pii-hunter`, `bb-local-toolkit`;
  - every executable harness: the `bughunter/`, `engine/`, `cbh/` and `tools/` directories, hooks, scripts, MCP
    clients, and web-pentest-sample's `skill/scripts` (no scope checks, `verify_ssl=False`);
  - all command and agent prompts from upstream and AD (another harness that executes outside EngramSec's
    boundaries);
  - wordlists and data;
  - awesome-bugbounty-tools (CC0 catalogue: tool names and URLs only).

## 9. Unresolved licensing and provenance questions
| ID | Question | Who can resolve it |
|---|---|---|
| U-2 | Claude-BugHunter content: CC BY 4.0 (NOTICE/LICENSE-CONTENT) or MIT (credits.md)? | Author (Sachin Sharma) |
| U-4 | Which 20 BugHunter skills are community-contributed, and by whom? | Author / repo history (not in the depth-1 clone) |
| U-5 | Do the `hunt-*` skills or `docs/disclosed-reports` quote HackerOne report text, and what do the disclosure terms allow? | Line review plus HackerOne terms |
| U-3 | Does the claude-active-directory harness derive from shuvonsec's without attribution? (Skills are unaffected; the harness is reference-only.) | Evaluris |
| U-8 | Which repo authored `bugcrowd-reporting` first? | Both authors, or full git history |
| L-1 | Is keeping CC BY-SA WSTG files separately licensed sufficient inside a PolyForm Shield distribution? | Legal review |
| L-2 | Can CC BY 4.0 material ship inside the PolyForm package if it stays under CC BY 4.0 (no additional restrictions)? | Legal review |
| L-3 | Do HackTricks or PortSwigger Academy passages appear verbatim in any candidate? (Only citations were detected.) | Line review at import time |

## 10. Limitations
- Shallow clones: no per-file history, authors or dates.
- Vulnerability coverage per skill comes from keyword matching over name, description and headings. It is
  indicative only, and `SKILL_COVERAGE_MATRIX.md` curates the primary sources by hand.
- Bodies were not read line by line. The IMPORT/ADAPT classification is a licence-and-fit decision, and does not
  replace the full read required at import time.
