# Third-Party Notices

EngramSec itself is licensed under the PolyForm Shield License 1.0.0 (see `LICENSE`).
That license covers the project's code and original documentation. It does not cover the
third-party material listed below, which keeps its own license.

## Runtime dependencies (installed by pip, not bundled)

| Package | License |
|---|---|
| `mcp` (Model Context Protocol Python SDK, 2.x) | MIT |
| `httpx` | BSD-3-Clause |
| `PyYAML` | MIT |
| `python-dotenv` | BSD-3-Clause |

External scanners (nmap, ffuf, gobuster, nikto, …) are invoked as separate programs and are
not distributed with EngramSec. Each is governed by its own license.

## Methodology content (`methodology/`)

Parts of the methodology reference third-party standards. They are cited by
identifier and title. All descriptive wording is original to this project.

### OWASP Foundation
- **OWASP Web Security Testing Guide (WSTG) v4.2.**
  <https://owasp.org/www-project-web-security-testing-guide/>
- **OWASP API Security Top 10, 2023 edition.** <https://owasp.org/API-Security/>
- **OWASP Application Security Verification Standard (ASVS) 4.0.3.**
  <https://owasp.org/www-project-application-security-verification-standard/>

All three are © OWASP Foundation and licensed under
**Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)**:
<https://creativecommons.org/licenses/by-sa/4.0/>

Also cited (by title, version and link only) by the V2 domain hosts under `methodology/ai/`,
`methodology/supplychain/`, `methodology/mobile/` and `methodology/web3/`:
- **OWASP Top 10 for LLM Applications 2025** — CC BY-SA 4.0. <https://genai.owasp.org/llm-top-10/>
- **OWASP Top 10 CI/CD Security Risks (2022)** — CC BY-SA 4.0.
  <https://owasp.org/www-project-top-10-ci-cd-security-risks/>
- **OWASP MASVS 2.1.0** — CC BY-SA 4.0. <https://mas.owasp.org/MASVS/>
- **OWASP Smart Contract Top 10 2025** — **CC BY-NC-SA 4.0** (per the project's `LICENSE.md`; its web page
  also calls this "Attribution-ShareAlike"). <https://owasp.org/www-project-smart-contract-top-10/>
  No text, category descriptions or structure from it is reproduced; it is cited by title and link only.

Methodology files that reference these works declare
`license: {spdx: CC-BY-SA-4.0}` with an attribution line in their frontmatter.
Those files are distributed under CC BY-SA 4.0. This applies to the skill
files, references and decision trees, and not to the project's code.
This is a project licensing choice for its own wording. Citing a standard by identifier, title
or link does not copy its text, and these files contain no OWASP text. Where a file does adapt
CC BY-SA material, CC BY-SA 4.0 is required, not optional.

This project is **not affiliated with, endorsed by, or reviewed by the OWASP
Foundation**. "OWASP" and the names of its projects are marks of the OWASP
Foundation, used here only to identify the referenced methodology.

### Other public references (cited by reference only; no text reproduced)
- **NIST SP 800-115** (U.S. Government work).
- **IETF RFCs:** 959, 1035, 3207, 3411, 3414, 4217, 4253, 4511, 5321, 5936.
- **Microsoft Open Specifications and documentation:** MS-SMB2, MS-RDPBCGR,
  MS-ADTS, SMB signing overview, Windows commands, User Rights Assignment.
- **Software manuals:** Samba smb.conf, OpenSSH sshd_config, sudoers(5),
  capabilities(7).
- **Other frameworks:** MITRE ATT&CK (Discovery tactic), MITRE CWE, FIRST CVSS.
- **Model Context Protocol specification** (2025-06-18, security best practices), cited by link by
  `ai.mcp.mcp-server-review`. Its repository asserts no license, so the MCP host stays
  `LicenseRef-pentest-mcp-original`.

## Imported upstream skill references (`third_party/skills/`)

Sixteen upstream skill files are included verbatim except for marked policy omissions, as
third-party reference text (upstream import batch 1, `upstream-import-1`). They are not covered by
EngramSec's license. Each keeps its upstream MIT license; the full license text is stored next to the
files, and every file starts with a header naming its source, commit, path and SHA-256. Details:
`third_party/skills/MANIFEST.yaml` and `IMPORT_LOCK.json`.

| Directory | Source | License | Notice |
|---|---|---|---|
| `third_party/skills/pentest-skills/` | https://github.com/ahmdobeidat/pentest-skills @ `0776970614c8` | MIT | Copyright (c) 2026 Ahmad Shadi Obeidat (l0mb4rd) |
| `third_party/skills/upstream-claude-bug-bounty/` | https://github.com/shuvonsec/claude-bug-bounty @ `82f4512ec432` | MIT | Copyright (c) 2026 Claude Bug Bounty Hunter Contributors |
| `third_party/skills/claude-active-directory/` | https://github.com/Evaluris-Solutions/claude-active-directory @ `444b2a0cfd4b` | MIT | Copyright (c) 2026 Evaluris Solutions Group |
| `third_party/skills/webapp-testing-checklist/` | https://github.com/AccessITGroup/webapp-testing-checklist @ `d79e59434bb7` | MIT | Copyright (c) 2026 AccessIT Group |

Only the root `SKILL.md` of webapp-testing-checklist is included; its CC BY-SA 4.0 `references/` are not.

## Adapted upstream skill references (`third_party/adapt/`)

Thirty adapted skill references are included as third-party reference text (ADAPT batch
`adapt-batch-1`), across two domains: **D1 (web injection & input handling)** — seven per-class slices of
`web2-vuln-classes` plus the `vuln-hunting` umbrella; **D2 (authentication, API, authorization,
client-side)** — seven more `web2-vuln-classes` slices (IDOR/BOLA, broken access control, OAuth/OIDC,
API misconfiguration, account takeover, MFA bypass, SAML/SSO), plus `graphql-audit`, `bug-chaining`,
`vuln-chaining`, `pentest-research` and `jsmax`; **D3 (Active Directory)** — `ad-recon`, `ad-pentest` and `ad-cs-pki` from `claude-active-directory`; **D4 (new domains)** — `cicd-security`, `mcp-server-audit`, `agentic-app-audit`, `llm-redteam`, `mobile-pentest`, `web3-audit` and `meme-coin-audit` from `claude-bug-bounty`. Three candidates (`web2-recon`, `client-reverse`, `web-pentest-sample`) are
recorded as **deferred** (see provenance) and are not distributed. D4 also hash-pins (copies nothing from) the
`pentest-skills` `schemas/` + `templates/` and the `webapp-testing-checklist` `evals/` cases, whose *structure*
is mapped in `references/v2/ADAPT_RESOURCE_MAPPINGS.md` and re-expressed as EngramSec tests
(`tests/test_adapt_resources.py`); their MIT notices are kept below and in those files. They are not covered by EngramSec's
license; each keeps its upstream MIT license (stored next to the files) and starts with a header naming
source, commit, path, SHA-256 and, for a slice, its slice SHA-256. Out-of-policy passages are removed and
marked inline. Details: `third_party/adapt/ADAPT_MANIFEST.yaml` and `ADAPT_LOCK.json`.

| Directory | Source | License | Notice |
|---|---|---|---|
| `third_party/adapt/upstream-claude-bug-bounty/` | https://github.com/shuvonsec/claude-bug-bounty @ `82f4512ec432` | MIT | Copyright (c) 2026 Claude Bug Bounty Hunter Contributors |
| `third_party/adapt/pentest-skills/` | https://github.com/ahmdobeidat/pentest-skills @ `0776970614c8` | MIT | Copyright (c) 2026 Ahmad Shadi Obeidat (l0mb4rd) |
| `third_party/adapt/claude-active-directory/` | https://github.com/Evaluris-Solutions/claude-active-directory @ `444b2a0cfd4b` | MIT | Copyright (c) 2026 Evaluris Solutions Group |
| `third_party/adapt/webapp-testing-checklist/` (eval-case structure, no text) | https://github.com/AccessITGroup/webapp-testing-checklist @ `d79e59434bb7` | MIT | Copyright (c) 2026 AccessIT Group |
| `third_party/adapt/web-pentest-sample/` (deferred; LICENSE kept for provenance, no text distributed) | https://github.com/strobes-security/web-pentest-sample @ `101c3fd96e2f` | MIT | Copyright (c) 2026 Strobes Security |

## Reference repositories

Apart from `third_party/skills/`, no code or documentation from the audited reference repositories is included.
Architectural ideas were reimplemented independently. See
`references/THIRD_PARTY_PROVENANCE.md` for the licenses as found, the files
examined and the rules for any future reuse.

## Explicitly excluded

The following are not included and must never be added to the methodology
knowledge base:
- HackTheBox (or other platform) challenge content, flags and writeups;
- PortSwigger Academy material;
- bug-bounty report corpora;
- unlicensed repository content.
