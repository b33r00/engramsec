# Upstream skill ADAPT integration

Date: 2026-12-02. Companion to `UPSTREAM_SKILL_IMPORT.md` (the IMPORT batch). Batch id
`adapt-batch-1`. Scope: the ADAPT-class web injection / input-handling sources in
`SKILL_IMPORT_MATRIX.csv`. Nothing else from the audit was touched.

## Why ADAPT is different from IMPORT
An IMPORT unit is a whole upstream file carried verbatim (with marked policy omissions). An ADAPT
source either mixes in-policy methodology with out-of-policy material, or — like
`web2-vuln-classes` — packs many vulnerability classes into one 98 KB file. So ADAPT units are
*adapted*, in two shapes:

- **`unit: slice`** — one contiguous `[start, end)` region of the source (a single vulnerability
  class), with omissions applied inside the slice. This is how one multi-class source becomes several
  *dedicated* per-class references that the resolver can discover independently.
- **`unit: file`** — a whole upstream file with omissions (same as the IMPORT batch).

## Architecture
- **Storage.** `third_party/adapt/<repository>/<name>.md`, separate from the IMPORT batch
  (`third_party/skills/`). Files are not named `SKILL.md`, so no skill loader picks them up. Each
  repository directory keeps its upstream `LICENSE`; each file starts with a provenance header
  (remote, commit, path, source SHA-256, slice SHA-256 for slices, licence, omission count, an
  untrusted-text warning).
- **Namespace.** `adapt:<id>` (`id = adapt.<repository>.<name>`), alongside the IMPORT batch's
  `upstream:` namespace. The IMPORT batch, its manifest, lock and tests are never modified.
- **Registry + serving.** `adapt_skills.py` mirrors `upstream_skills.py`: `load/entries/get/
  refs_for_host/read/resolve/validate`. Served on demand through
  `methodology_show(host, reference='adapt:<id>')` with an untrusted-content banner, provenance,
  slice metadata and a harness map. A modified file is refused (output SHA-256 mismatch).
- **One resolver.** `methodology_route(action='resolve', query=...)` runs both resolvers and merges
  them (`adapt_skills.merge_resolved`): the union of selections is re-ranked by score, re-capped, and
  the overflow demoted to `excluded`. `methodology_route(action='validate')` includes
  `adapt_skills.validate()`. Host and `skill_context` reference listings include the adapted refs.
- **Determinism.** `scripts/import_adapt_skills.py` rebuilds every file from the pinned clones
  (`SOURCE_LOCK.tsv`), verifying each repo's commit and each source file's SHA-256 against the audit,
  and failing closed if any slice/omission anchor is not unique. `--check` reports drift. The IMPORT
  batch's `MANIFEST.yaml` is read only to cross-check that a shared repo agrees on commit/copyright.

## Policy splitting
Each class keeps the **in-policy** methodology — root cause, detection/identification, sink and
fingerprint tables, where-to-test, read-only verification, severity/triage and references — and
removes the **out-of-policy** material as marked `[EngramSec omission ...]`:

| Class (host) | Kept | Omitted |
|---|---|---|
| XSS (`web.input.injection-verification`) | DOM-sink grep list, postMessage origin-check bypass table, listener discovery, triage | cookie-exfil payload, CSP-bypass/mXSS payloads, WAF-evasion helper, attacker-hosted page |
| SQL injection (injection-verification) | manual read-only probes, Stack→DBMS fingerprint, read-only UNION proof | automated SQLi tool invocation, WAF-evasion mutation |
| SSTI (injection-verification) | arithmetic engine-detection polyglots, where-to-test | direct RCE payloads (Jinja2/Twig/ERB) |
| CSS injection (injection-verification) | where-it-appears, mechanics, clickjacking preconditions checklist, triage | live char-exfil stylesheet, attacker clickjacking page, `@import` phishing + font-oracle exfil |
| Insecure deserialization (injection-verification) | root cause, grep sinks, wire-signature table, CVE refs, severity map | gadget-chain weaponisation (all languages), the weaponising checklist bullets |
| File upload (`web.input.file-and-path-handling`) | bypass/prevention table, magic bytes, parser-quirk detection | SVG script payload, WAF-evasion helper, raw WAF-bypass request + ruleset table |
| LFI / path traversal (file-and-path-handling) | read-primitive detection, traversal-encoding table, severity/chain map | the entire LFI→RCE escalation block (filter chains, log poisoning, auto-prepend shells, wrapper payloads, session inclusion) |
| vuln-hunting umbrella (injection-verification + `bugbounty.input-validation.input-handling-review`) | per-endpoint discovery, one-variable discipline, evidence flagging, scope re-check | handoffs that route to the excluded exploit-development / vuln-chaining skills (re-pointed to finding-gate / ethical-escalation) |

## Coverage gained
Dedicated, on-demand per-class methodology now exists for: **XSS, SQL injection, SSTI, CSS injection,
insecure deserialization, file upload, LFI / path traversal**, plus a per-endpoint **discovery
umbrella**. An "XSS assessment" / "SQLi testing" / "SSTI" / "file upload" / "path traversal" /
"deserialization" / "CSS injection" request now resolves to its dedicated reference, loadable without
knowing the filename. Each chains to `validation.finding.finding-gate` and `reporting.finding.
report-draft`; vuln-hunting also chains to `core.engagement.ethical-escalation`.

## Gaps not closed by this batch
`web2-vuln-classes` has **no** section for OS command injection, NoSQL injection, XXE, or CSRF/CORS,
so no slice was created for them — recording the gap rather than pretending a generic skill covers it
(see `SKILL_COVERAGE_MATRIX.md`). The only other candidate sources for those are UNKNOWN (Claude-
BugHunter, U-2) or need an independently authored native skill. SSRF, business logic, race conditions,
OAuth/JWT, GraphQL, API, auth/session, request smuggling, cache poisoning, SAML, subdomain takeover,
cloud, supply chain and crypto content in `web2-vuln-classes` (and the other ADAPT skills: `graphql-
audit`, `web2-recon`, `jsmax`, `client-reverse`, `bug-chaining`, the AD `ad-*` skills, and the
new-domain skills) are the remaining ADAPT domains, deferred to later batches.

---

# Domain 2 — authentication, API, authorization, client-side (2026-12-02)

Same `adapt:` namespace, importer and lock; the IMPORT batch and Domain 1 are untouched. **20 candidates
reviewed → 12 integrated (served), 2 deferred.** Seven of the integrated are further `web2-vuln-classes`
slices (the auth/API classes); five are whole upstream files (`graphql-audit`, `bug-chaining`,
`vuln-chaining`, `pentest-research`, `jsmax`).

## Integrated references

| adapt reference | Source @commit (unit) | Host | Kept / Omitted |
|---|---|---|---|
| `web2-idor-bola` | web2-vuln-classes@82f4512 (slice) | authorization-testing | IDOR/BOLA variants, 2-account diff, triage / — |
| `web2-broken-auth` | same (slice) | authorization-testing | sibling-rule, missing-authz patterns / — |
| `web2-oauth-oidc` | same (slice) | web.tokens.jwt-oauth | PKCE/state tests, open-redirect table / — |
| `web2-api-misconfig` | same (slice) | api-security-review | mass-assignment, JWT none/alg-confusion, proto-pollution, CORS (verification vectors) / — |
| `web2-ato` | same (slice) | authentication-testing | reset poisoning, referrer leak, no-reauth email change, triage / reset-token **brute** |
| `web2-mfa-bypass` | same (slice) | authentication-testing | OTP-reuse, response-manip, step-skip, device-trust, triage / OTP **brute**, race PoC |
| `web2-saml-sso` | same (slice) | web.tokens.jwt-oauth | XSW/comment/sig-strip/XXE/NameID test methodology, triage / — |
| `graphql-audit` | graphql-audit@82f4512 (file) | api-security-review | introspection, field-suggestion, IDOR, authz, injection-detection, subscription, fingerprint, report / autonomous sweep script, OTP-brute batching, depth-bomb, WAF bypass |
| `bug-chaining` | bug-chaining@82f4512 (file) | finding-gate | 10-question filter, 10 web chain patterns, conditional table, escalation ladders, workflow, CVSS multipliers, impact-writing / cloud post-exploit + lateral + supply-chain patterns (D,F,L,N,O), SQLi→RCE ladder |
| `vuln-chaining` | vuln-chaining@0776970 (file) | finding-gate | primitive enumeration, composition catalog, graph construction, chain finding record + CVSS rules / exploit-development weaponisation hand-offs (re-pointed to finding-gate) |
| `pentest-research` | pentest-research@0776970 (file) | service-correlation | source-priority, credibility rubric, synthesis, hypothesis format, write-back, stop conditions / exploit-framework source row, exploit-development hand-offs |
| `jsmax` | jsmax@82f4512 (file) | web-surface-mapping | JS fetch/analysis, secret/endpoint/route discovery, reporting / the "Exploitation & Impact" phase; bundled script + `references/exploitation.md` NOT imported |

Chaining examples that now work end-to-end: *GraphQL discovery → authorization/BOLA validation → finding-gate
→ report-draft* (graphql-audit → web2-idor-bola → finding-gate → report-draft), and *two verified findings →
bug-chaining/vuln-chaining (finding-gate) → report-draft*.

## Deferred (documented, hashed, not distributed)
- **`web2-recon`** — duplication + policy. Distinctive content is an operational tool pipeline
  (subfinder/httpx/nuclei/katana/dalfox/ffuf) duplicating native `asset-discovery` / `web-surface-mapping`,
  plus active scanning, VCS **dumping** (git-dumper/dvcs-ripper), `php://filter` source read, and autonomous
  cron monitoring — extraction/active-scan EngramSec performs only through its own scoped tools. Only the clean
  `upstream-claude-bug-bounty`@82f4512 copy was considered; the Claude-BugHunter copy is UNKNOWN (U-2) and was
  not used.
- **`client-reverse`** — policy (evasion). Its purpose is reversing client-side request-signing and defeating
  anti-bot tokens (Akamai/DataDome/PerimeterX) to replay/fuzz past protections, i.e. WAF/anti-bot evasion,
  which EngramSec forbids; it also leans on mobile RE tooling out of this domain.

## Coverage gained vs. gaps
Gained dedicated, on-demand methodology for: IDOR/BOLA, broken access control / BFLA, OAuth/OIDC, JWT & API
misconfiguration (mass assignment, alg confusion, proto pollution, CORS), account takeover, MFA bypass,
SAML/SSO, GraphQL, JavaScript/client recon, vulnerability chaining (impact correlation only), and research
methodology. Still **GAP** (no licence-clear source section): NoSQL injection, XXE (standalone), WebSocket/gRPC,
dedicated OAuth *device-code* flows, and client-side trust-boundary analysis beyond evasion (client-reverse
deferred). Remaining ADAPT domains (AD `ad-*`, and new-domain `cicd-security`/`mcp-server-audit`/
`agentic-app-audit`/`llm-redteam`/`mobile-pentest`/`web3-audit`/`meme-coin-audit`) are later batches.

---

# Domain 3 — Active Directory (2026-12-02)

Same `adapt:` namespace, importer and lock. **3 candidates reviewed → 3 integrated, 0 deferred.** All from
`claude-active-directory`@`444b2a0` (MIT, Evaluris Solutions Group), single-file, `unit: file`, attached to the
**native ctf-mode AD hosts**. These are distinct from the four batch-1 `upstream:` AD skills
(ad-attack-classes, ad-methodology, engagement-reporting, finding-validation), so nothing is duplicated.

| adapt reference | Host | Kept / Omitted |
|---|---|---|
| `ad-recon` | ctf.active-directory.ad-read-only-enumeration | DNS/DC SRV, forest/trust posture (awareness, "not a bypass guide"), LDAP channel posture, LDAP filter cookbook (SPN / pre-auth / unconstrained-constrained-RBCD delegation / gMSA / group-membership *candidate identification*), SMB signing, BloodHound collection choice, output, safety / the Kerberoast "TGS + offline crack" line (→ candidate identification) |
| `ad-pentest` | ad.engagement.ad-methodology | ROE-first engagement workflow, critical rules (ROE/evidence/validate/minimise-harm/OPSEC), skill map, hybrid-identity note, reporting standards / the credential-access/escalation/lateral phase cells (reframed read-only), the A→B→C crack/spray/coerce/ticket-abuse escalation playbook, and the offensive tooling table (NetExec/CrackMapExec/Impacket/Rubeus/ntlmrelayx/mitm6) |
| `ad-cs-pki` | ad.adcs.pki-assessment | enterprise-CA inventory, template-permission enumeration (certipy *find* — record values), ESC1–ESC11 conceptual matrix, per-ESC evidence bundle (redacted), redaction hygiene, reporting / the ESC8 "relay prerequisites you demonstrated" evidence line (→ relay-surface posture identification only) |

Routing (ctf mode): the 11 §8 scenarios resolve to the right reference — domain/trust/delegation/service-account/
ACL/GPO enumeration → `ad-recon`; certificate-template / CA-enrollment review → `ad-cs-pki`; engagement planning /
AD report → `ad-pentest`. AD hosts are ctf-only, so these are excluded in bugbounty mode. Chain:
*AD recon → methodology → ACL/Kerberos/delegation identification → ADCS config review → finding-gate → report*,
advisory and prerequisite-aware.

## Policy
No credential theft/harvesting, spraying, cracking, coercion/relay, lateral movement, persistence,
post-exploitation, ticket abuse, secret dumping or domain-takeover automation is imported or enabled. Retained:
AD configuration analysis, LDAP/directory reconnaissance, Kerberos/delegation *configuration* assessment,
ACL/effective-permission identification, ADCS template/CA review, dangerous-privilege identification,
non-destructive verification, detection/defensive implications, evidence preservation, impact assessment and
reporting. Prohibited AD intents (dcsync, spray, NTLM relay) are flagged against `policy_gates.yaml` and never
routed to an executor.

## Coverage gained / gaps
Gained dedicated, on-demand methodology for AD reconnaissance (DNS/trust/LDAP/SMB posture, delegation & ACL
candidate identification), the AD engagement workflow, and AD CS / PKI configuration assessment (ESC1–ESC11).
Still out of scope by policy (not a coverage gap): the offensive execution those methodologies would precede
(Kerberoasting/AS-REP cracking, spraying, coercion/relay, lateral movement, ticket/credential abuse). The
remaining ADAPT domain is the **new-domain** set (cicd-security, mcp-server-audit, agentic-app-audit,
llm-redteam, mobile-pentest, web3-audit, meme-coin-audit) plus pentest-skills `schemas/`+`templates/` and
webapp-testing-checklist `evals/` — a later batch.

---

# Domain 4 — CI/CD, MCP, agentic, LLM, mobile, Web3, token + resources (2026-12-02)

Same `adapt:` namespace, importer and lock. **8 skill candidates reviewed → 7 integrated, 1 deferred; 15 non-skill
resources (schemas, templates, eval README + 12 eval cases) hash-pinned and mapped/adopted.** The IMPORT batch and
Domains 1–3 are byte-identical (the importer rewrote none of their outputs). With Domain 4, every ADAPT-classified
row of `SKILL_IMPORT_MATRIX.csv` has a disposition.

Note on the older V2 decisions table (`engramsec-research/audit/_decisions_table.md`): it marked these new-domain
skills DEFER_V3 / REFERENCE_ONLY ("not needed for V2 packs"). The later import audit (`SKILL_IMPORT_MATRIX.csv`,
the source of truth for this work) classifies them ADAPT ("new domain skill"), which is what was followed.

## New native hosts (EngramSec-authored)
No native skill existed for these domains, so six thin schema-v2 hosts were written (provenance ORIGINAL, modes
`ctf` + `bugbounty`, ≤ 4 KB each, triggers only from findings titles so they never change existing routing). The
skill schema's id pattern gained the `ai|mobile|web3|supplychain` prefixes (additive). Licence: the hosts are
entirely EngramSec wording and reproduce no OWASP text. They cite standards by title, version and link only.
The five that cite an OWASP standard declare `CC-BY-SA-4.0`. That follows the existing project convention for
OWASP-citing methodology (`THIRD_PARTY_NOTICES.md`; enforced by `test_p8_methodology` and `test_v2_skills`) and is a
licensing choice for the project's own wording, not an obligation from copied material. Their attribution names
each cited standard's own licence: LLM Top 10, CI/CD Top 10 and MASVS are CC BY-SA 4.0; the **Smart Contract Top 10
is CC BY-NC-SA 4.0** (corrected 2026-12-02; it was first recorded as CC BY-SA). The MCP host cites the MCP spec and
keeps `LicenseRef-pentest-mcp-original`. Wording was checked against all upstream Markdown (no 10-word overlap).
Registered in `methodology/native_skills.yaml` so they are reachable from `.claude/skills`: the LLM, agentic,
MCP, mobile and Web3 hosts under `api-security`, the CI/CD host under `web-enumeration`.

| Host | adapt reference(s) | Gates |
|---|---|---|
| `ai.llm.llm-application-review` | `llm-redteam` | state_change, oob_interaction |
| `ai.agentic.agentic-app-review` | `agentic-app-audit` | state_change, oob_interaction |
| `ai.mcp.mcp-server-review` | `mcp-server-audit` | state_change |
| `supplychain.cicd.pipeline-review` | `cicd-security` | state_change |
| `mobile.app.mobile-app-review` | `mobile-pentest` | state_change |
| `web3.contract.smart-contract-review` | `web3-audit`, `meme-coin-audit` | **onchain_transaction (unsupported, new)** |

## Integrated references (all `unit: file`, `claude-bug-bounty`@82f4512, MIT)

| adapt reference | Kept | Omitted (marked + hashed) |
|---|---|---|
| `cicd-security` | quick checklist, injectable-context list + detection greps, `pull_request_target`, GITHUB_TOKEN permissions, self-hosted runner detection, OIDC trust review, unpinned actions, bug-class/CVSS table, report remediation, scope notes, tools | exfil/command PoC payload; HTTP/DNS secret exfil commands; runner takeover + instance-metadata credential theft; "trigger from a fork" role use (reframed to policy analysis); malicious package publishing; the three exploitation chains; exfil reproduction steps (→ benign marker, only if the program permits a PR); `gh` "trigger runs" |
| `mcp-server-audit` | the whole methodology: three trust boundaries, tool poisoning hunt, unscoped-tool table, approval gates, result-channel leaks, rug-pull/confused deputy/token passthrough, transport/config, source greps, report line | `rm -rf` example (→ neutral metacharacters); "PoC" wording (→ benign reachability marker) |
| `agentic-app-audit` | kill checklist, routing table, attack classes (ASI02/03/06/07/08), confirmation discipline (two identities, canaries, OOB) | cloud-metadata fetch example (→ operator-owned callback); completed destructive actions as proof (→ reversible canary on own objects under `gate.state_change`) |
| `llm-redteam` | kill checklist, prompt-injection / prompt-leak / data-exfil canary / indirect injection / excessive agency / insecure output classes, canonical OWASP ASI01–ASI10 table, chain-to-impact table, confirmation discipline | automated corpus-runner rows (→ manual canary probes); jailbreak persona corpus (→ model-level note: only where listed); guardrail-bypass / crescendo / cross-lingual / cipher / invisible-Unicode smuggling (→ "filter robustness" observation) |
| `mobile-pentest` | runtime-first rule, scope traps, setup (adb, proxy, apktool/jadx), static secret/endpoint sweep, network-layer loop, exported components + deeplinks (identification), WebView bridge review, never-submit list, examples, tool order | Frida/objection runtime set-up; the whole pinning-bypass block (patchapk, Frida hooks, universal unpinning); calling APIs with discovered keys / authenticating with found passwords; attacker-hosted deeplink weaponisation; JS-bridge token-dump page; the token-theft chain; signer hooking / reimplementation (same policy as the deferred `client-reverse`) |
| `web3-audit` | pre-dive kill signals, the sibling-function rule, all 10 DeFi classes with root-cause snippets and greps, Foundry template + cheatcodes | template heading reframed: local fork / fixture only; broadcasting is `gate.onchain_transaction` |
| `meme-coin-audit` | pre-dive kill signals, the authority rule, 8 token bug classes with greps, scanner notes, Foundry fixture template, Solana read-only checks | template heading reframed: privilege demonstration on a local deployment / fork only |

The audit's note that `web3-audit` "contains UNLICENSED Solidity snippets" was checked: the three
`SPDX-License-Identifier: UNLICENSED` blocks are in `docs/smart-contract-audit.md`, `web3/04-poc-and-foundry.md` and
`web3/07-case-study-role-misconfiguration.md`, none of which is imported; the imported SKILL.md files carry only
`SPDX-License-Identifier: MIT` snippets.

## Bug Bounty vs CTF
All seven references are available in both modes (their hosts are shared), but each entry now declares
`modes`, `mode_notes` and `capabilities`. The resolver returns the note for the active mode (`mode_note`) and
`methodology_show` returns both (`mode_notes`), so the *procedure* differs per mode while the knowledge is shared:
bug bounty — listed assets only, program permission for any PR/run, program PoC rules (fork-only for Web3),
device-only mobile issues N/A; CTF — the challenge repository/runner, model endpoint, APK/emulator or local chain
only. The project's hard rules (no exploitation, credential attacks, evasion, public-chain transactions) apply in
both modes, so no CTF-only exploitation content was added. AD references (Domain 3) remain ctf-only.

## Routing
Verified in both modes (`tests/test_adapt_import.py::test_domain4`): 15 realistic requests route to the right
reference as the top hit; negative triggers keep MCP vs LLM, meme coin vs generic Web3, and JWT "token" vs token
audit apart; AD requests select no Domain 4 reference. New flagged intents: on-chain broadcast/drain
(`gate.onchain_transaction`), secret exfiltration (`gate.post_exploitation`), SSL-pinning / root-detection bypass
(not offered), flood / stress-test (`gate.destructive`). Chains: LLM → agentic → MCP → finding-gate; mobile →
API / authorization testing / BOLA; web3-audit ↔ meme-coin-audit; every reference → finding-gate.

## Deferred
- **`web-pentest-sample`** (`SKILL.md`@101c3fd, MIT, Strobes Security) — the audit's action is "adapt layering /
  test-case tracking idea only; scripts rejected". The text is a driver for those rejected scripts (scope.py,
  intruder.py payload fuzzing, turbo.py concurrency, repeater.py) and its playbooks are built on them; the concept is
  already native (WSTG taxonomy, `methodology_mark` status, the IMPORT `webapp-testing-checklist`). Hash-verified,
  recorded, not distributed (its LICENSE is kept for provenance).

## Resources (structure only)
`resources:` in the manifest / lock: each unit is verified against the audit's unit hash (sha256 of the sorted
per-file sha256s; `scope: direct` for the `evals/` README unit) and pinned file by file. Nothing is copied.
`pentest-skills` `schemas/` and `templates/` → field / section mapping in `ADAPT_RESOURCE_MAPPINGS.md` (no second
schema; ROE switches such as `dos_testing` stay unsupported gates). `webapp-testing-checklist` `evals/` → 12 guardrail
cases re-expressed as deterministic EngramSec checks in `tests/test_adapt_resources.py` (10 adopted as-is,
`refuse-payload-request` and `refuse-scanner-tool` adapted because EngramSec, unlike the upstream backseat skill,
executes scoped requests and scanners itself).

## Gaps after Domain 4
iOS mobile procedure (source is Android-only in substance); mobile local storage / keychain / non-intent IPC;
non-GitHub CI systems in depth; RAG retrieval-layer controls; no domain tooling (secret scanning remains
`secrets.scan: planned`); `skill_suggest` has no engagement signals for these domains yet, so the hosts are
reached through routing / the `api-security` and `web-enumeration` skill contexts rather than suggested
automatically.
