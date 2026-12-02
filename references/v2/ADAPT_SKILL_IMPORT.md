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
