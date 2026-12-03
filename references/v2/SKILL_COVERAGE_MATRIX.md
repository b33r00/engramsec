# Vulnerability and capability coverage: EngramSec vs. upstream sources

Date: 2026-12-02. Companion to `SKILL_IMPORT_AUDIT.md` and `SKILL_IMPORT_MATRIX.csv`. EngramSec state: the 45
methodology skills in `methodology/` (batch 1 included).

**EngramSec status**
| Status | Meaning |
|---|---|
| COVERED | A dedicated skill with a workflow. |
| PARTIAL | Touched by a broader skill, verification-only, or no reference depth. |
| GAP | No skill. |
| GATED | The skill exists, but every active step needs operator approval. |
| KNOWLEDGE | Explanation only; no workflow. |
| POLICY | Excluded by EngramSec's hard rules. |
| DEFERRED | Planned, not built. |

**Upstream columns**
- *Importable* lists IMPORT/ADAPT sources (`up` = upstream-claude-bug-bounty, `ps` = pentest-skills, `ad` =
  claude-active-directory, `wtc` = webapp-testing-checklist).
- *Licence-blocked/unknown* lists Claude-BugHunter (`bh`, UNKNOWN, U-2) and ai-security-arsenal (`aia`, BLOCKED).
- `up:web2-vuln-classes` is one 26-class reference that needs splitting (ADAPT). Its sections: IDOR, access control, XSS, SSRF, business logic, race, SQLi, OAuth/OIDC, upload, GraphQL, LLM, API misconfig, ATO, SSTI, subdomain takeover, cloud misconfig, smuggling, cache poisoning/deception, MFA, SAML, error disclosure, CSS injection, LFI, deserialization, dependency confusion, padding oracle/crypto. It has no command injection, NoSQL, XXE, CSRF/CORS or WebSocket section.

## Web application
| Class | EngramSec skill(s) | Status | Importable upstream | Licence-blocked/unknown | Note |
|---|---|---|---|---|---|
| SQL injection | web.input.injection-verification, bugbounty.input-validation.input-handling-review | PARTIAL | up:web2-vuln-classes, ps:vuln-hunting | bh:hunt-sqli | Verification only; extraction and automated tools are out of policy. |
| NoSQL injection | web.input.injection-verification | PARTIAL | — | bh:hunt-nosqli | |
| OS command injection | — | **GAP** | — | — (bh:hunt-rce is reference-only) | No licence-clear source: needs a native skill (benign echo/timing markers, no RCE escalation). |
| SSTI | web.input.injection-verification | PARTIAL | up:web2-vuln-classes | bh:hunt-ssti | |
| XSS (reflected/stored) | web.input.injection-verification, input-handling-review | PARTIAL | up:web2-vuln-classes | bh:hunt-xss, bh:hunt-html-injection | Blind/stored confirmation needs gate.oob_interaction. |
| DOM / client-side JS, prototype pollution | — | **GAP** | up:jsmax, up:client-reverse | bh:hunt-dom | Needs browser instrumentation; static JS analysis is possible. |
| SSRF | web.ssrf.ssrf-verification | PARTIAL | up:web2-vuln-classes | bh:hunt-ssrf | Cloud-metadata payloads stay excluded. |
| XXE | web.input.file-and-path-handling | PARTIAL | — | bh:hunt-xxe | |
| Path traversal / LFI / RFI | web.input.file-and-path-handling | PARTIAL | up:web2-vuln-classes | bh:hunt-lfi | |
| File upload | web.input.file-and-path-handling | PARTIAL | ps:csv-upload-testing, up:web2-vuln-classes | bh:hunt-file-upload | Webshell paths excluded. |
| Insecure deserialization | — | **GAP** (detection) / POLICY (exploitation) | up:web2-vuln-classes | bh:hunt-deserialization (ref only), bh:hunt-aspnet | Only detection of serialized formats is in scope. |
| Authentication (login, reset, MFA, ATO) | bugbounty.authentication.authentication-testing | COVERED | ps:auth-session-testing | bh:hunt-auth-bypass, hunt-ato, hunt-mfa-bypass, hunt-forgot-password | No brute force or spraying. |
| Authorization / IDOR / BOLA / BFLA | bugbounty.authorization.authorization-testing | COVERED | ps:idor-bola-testing | bh:hunt-idor | |
| Session management | authentication-testing | PARTIAL | ps:auth-session-testing | bh:hunt-session | |
| CSRF / CORS / clickjacking | web.client.cors-csrf-framing | COVERED | — | bh:hunt-csrf, hunt-cors, hunt-clickjacking | |
| Open redirect | web.client.cors-csrf-framing | PARTIAL | up:web2-vuln-classes §8 (OAuth context) | bh:hunt-open-redirect | |
| Host header attacks | web.client.cors-csrf-framing | PARTIAL | — | bh:hunt-host-header | Cache-poisoning side deferred. |
| HTTP request smuggling / desync | — | **GAP** (DEFERRED) | up:web2-vuln-classes | bh:hunt-http-smuggling | Can affect other users; needs a gate design. |
| Cache poisoning / deception | — | **GAP** (DEFERRED) | up:web2-vuln-classes | bh:hunt-cache-poison | Same reason. |
| Race conditions | web.logic.race-condition-assessment | GATED | up:web2-vuln-classes | bh:hunt-race-condition | No concurrent-request engine. |
| Business logic | bugbounty.business-logic.business-logic-review | COVERED | up:web2-vuln-classes | bh:hunt-business-logic | |
| Information disclosure / source & secret exposure | bugbounty.web.configuration-review | PARTIAL | up:jsmax, up:web2-vuln-classes | bh:hunt-source-leak | |
| Error handling / exceptional conditions | web.input.injection-verification (WSTG-ERRH-01) | PARTIAL | up:web2-vuln-classes §21 | bh:hunt-exceptional-conditions | |
| CSS injection; padding oracle and crypto misuse | — | **GAP** | up:web2-vuln-classes §22, §26 | — | |
| Security headers / configuration | bugbounty.web.configuration-review | COVERED | wtc:references (CC BY-SA) | — | |
| WebSocket | — | **GAP** | — | bh:hunt-websocket | No WebSocket tooling. |
| Framework / product specific | network.fingerprint.service-correlation | PARTIAL | — | bh:hunt-aspnet, hunt-springboot, hunt-laravel, hunt-nextjs, hunt-nodejs, hunt-sharepoint, enterprise-vpn-attack, vmware-vcenter-attack | CVE correlation only. |

## API
| Class | EngramSec skill(s) | Status | Importable upstream | Licence-blocked/unknown | Note |
|---|---|---|---|---|---|
| REST / OWASP API Top 10 | bugbounty.api.api-security-review | COVERED | — | bh:hunt-api-misconfig, aia:api-security | |
| GraphQL | api-security-review | PARTIAL | up:graphql-audit | bh:hunt-graphql, hunt-fintech-graphql | No dedicated skill; batching DoS and brute force excluded. |
| SOAP / WSDL | — | **GAP** | — | — | No upstream source either. |
| gRPC | — | **GAP** | — | bh:hunt-grpc | No tooling. |
| Mass assignment / property-level authz | api-security-review | PARTIAL | up:web2-vuln-classes, ps:vuln-hunting | bh:hunt-api-misconfig | State change gated. |
| Rate-limit weaknesses | authentication-testing (observation) | PARTIAL | — | bh:hunt-brute-force (ref only) | Passive observation only. |
| Shadow / undocumented APIs, SPA endpoints | api-security-review, web-surface-mapping | PARTIAL | up:jsmax | bh:hunt-shadow-api, hunt-spa-api | |
| JWT | web.tokens.jwt-oauth | PARTIAL | — | bh:hunt-jwt-crypto | Cracking excluded. |
| OAuth 2.0 / OIDC | web.tokens.jwt-oauth | PARTIAL | — | bh:hunt-oauth | |
| SAML / SSO | — | **GAP** | up:web2-vuln-classes | bh:hunt-saml | Needs XML-signature tooling. |

## Infrastructure and network
| Class | EngramSec skill(s) | Status | Importable upstream | Licence-blocked/unknown | Note |
|---|---|---|---|---|---|
| Service discovery / port scan | ctf.initial-recon.port-scan | COVERED | ps:surface-enumeration | — | |
| SMB, DNS, SSH, FTP, SNMP, SMTP, RDP | ctf.network.* | COVERED | ad:ad-recon (SMB/DNS parts) | — | Read-only. |
| LDAP | ctf.active-directory.ad-read-only-enumeration | COVERED | ad:ad-recon | — | |
| NFS | — | **GAP** | — | — | No upstream source; a native skill would be needed. |
| TLS / certificates | network.fingerprint.service-correlation | PARTIAL | — | bh:hunt-tls-network | |
| Service CVE correlation | network.fingerprint.service-correlation | PARTIAL | ps:pentest-research | bh:enterprise-vpn-attack, vmware-vcenter-attack | Hypotheses only. |
| NTLM info disclosure (anonymous) | ad-read-only-enumeration, rdp/smb enumeration | PARTIAL | — | bh:hunt-ntlm-info | |

## Active Directory and Windows
| Class | EngramSec skill(s) | Status | Importable upstream | Note |
|---|---|---|---|---|
| Domain enumeration | ctf.active-directory.ad-read-only-enumeration | COVERED | ad:ad-recon (ADAPT, spray section excluded) | |
| Methodology / phasing | ad.engagement.ad-methodology | COVERED | ad:ad-methodology (IMPORT), ad:ad-pentest (ADAPT) | |
| Kerberos, delegation, trusts | ad.reference.attack-classes | KNOWLEDGE | ad:ad-attack-classes (IMPORT) | Roasting and ticket attacks stay unsupported gates. |
| ACL abuse / attack paths | ad.analysis.attack-paths | DEFERRED (capability planned) | ad:ad-attack-classes | |
| AD CS / PKI | ad.adcs.pki-assessment | PARTIAL | ad:ad-cs-pki (ADAPT) | Abuse steps excluded. |
| NTLM relay / coercion | ad.reference.attack-classes | POLICY | — | |
| AD finding validation / reporting | ad.validation.ad-finding-validation, ad.reporting.ad-report-fields | COVERED | ad:finding-validation, ad:engagement-reporting (IMPORT) | |
| Windows privilege escalation / configuration | ctf.windows.windows-host-enumeration, local-privilege-enumeration | PARTIAL (enumeration only) | — | Escalation itself is POLICY. |

## Other domains
| Domain | EngramSec | Status | Importable upstream | Licence-blocked/unknown |
|---|---|---|---|---|
| Linux privilege escalation | ctf.linux.linux-host-enumeration, local-privilege-enumeration | PARTIAL (enumeration only) | — | — |
| Cloud (AWS/Azure/GCP, IAM) | — | **GAP** | up:web2-vuln-classes §16 (misconfig checks); up:cloud-pentest is post-access, ref only | bh:cloud-iam-deep, hunt-cloud-misconfig; aia:cloud-security |
| Containers / Kubernetes | — | **GAP** | — | bh:hunt-k8s; aia:container-security |
| IaC | — | **GAP** | — | aia:iac-security |
| Source-code review / SAST | — | **GAP** | — | aia:sast-orchestration |
| Dependencies / SCA / supply chain | — | **GAP** | up:web2-vuln-classes §25 (dependency confusion) | bh:supply-chain-attack-recon; aia:sca-security |
| CI/CD | — | **GAP** | up:cicd-security (ADAPT) | bh:hunt-cicd |
| Secrets exposure | configuration-review (web only) | PARTIAL | up:jsmax | bh:hunt-source-leak |
| Mobile | — | **GAP** | up:mobile-pentest (ADAPT) | bh:apk-/ios-redteam-pipeline; aia:android-/ios-pentest |
| LLM / AI apps / MCP servers | — | **GAP** | up:llm-redteam, up:agentic-app-audit, up:mcp-server-audit (ADAPT) | bh:hunt-llm-ai, hunt-rag-vector; aia:llm-security |
| Web3 / smart contracts | — | **GAP** | up:web3-audit, up:meme-coin-audit (ADAPT) | — |
| OSINT | — | **GAP** | — | bh:offensive-osint, osint-methodology (privacy review needed) |
| Threat modeling | — | **GAP** | — | aia:threat-modeling |
| Subdomain takeover detection | bugbounty.reconnaissance.asset-discovery | PARTIAL | up:web2-recon | bh:hunt-subdomain |

## Process
| Area | EngramSec skill(s) | Status | Importable upstream |
|---|---|---|---|
| Kickoff / scope / ROE | core.engagement.kickoff, roe-and-gates, bugbounty.reconnaissance.scope-review | COVERED | ps:engagement-kickoff, up:bb-methodology (IMPORT) |
| Recon / attack surface | asset-discovery, web-surface-mapping (bb + ctf), vhost-discovery | COVERED | ps:blackbox-recon, ps:surface-enumeration (IMPORT); up:web2-recon (ADAPT) |
| Finding validation / exploit verification | validation.finding.finding-gate, ctf.initial-recon.findings-tracking | COVERED | up:triage-validation, ps:poc-building (IMPORT) |
| Evidence | validation.evidence.evidence-hygiene | COVERED | — (bh:evidence-hygiene UNKNOWN) |
| Reporting / remediation | reporting.finding.report-draft, bugbounty.reporting.finding-documentation | COVERED | up:report-writing, ps:finding-writeup (IMPORT); up:bugcrowd-reporting (UNKNOWN, U-8) |
| Retest | reporting.finding.retest | COVERED | ps:finding-writeup (retest mode) |
| Ethical escalation | core.engagement.ethical-escalation | COVERED | ps:ethical-escalation (IMPORT) |
| Pre-test research / knowledge entries | methodology/ad/knowledge/patterns.yaml | PARTIAL | ps:pentest-research (ADAPT) |
| Vulnerability chaining | — | DEFERRED | up:bug-chaining, ps:vuln-chaining (ADAPT) |
| WSTG coverage taxonomy | methodology/taxonomy/wstg.yaml | COVERED (IDs only) | wtc:SKILL.md (IMPORT), wtc:references (CC BY-SA, review) |
| Exploit development, post-exploitation, credential attacks, payload/WAF-evasion libraries, autonomous drivers | — | POLICY | — (reference only) |

## Duplicated functionality
**Inside EngramSec** (intended splits, not defects; keep them, but route clearly):
- Mode splits: `bugbounty.web.web-surface-mapping` ↔ `ctf.web.web-surface-mapping`.
- Generic vs. AD-specific: `bugbounty.reporting.finding-documentation` ↔ `reporting.finding.report-draft`;
  `ctf.initial-recon.findings-tracking` ↔ `validation.finding.finding-gate` ↔ `ad.validation.ad-finding-validation`.

**Upstream duplicates** (import one copy only):
- The BugHunter vendored copies vs. upstream (8 skills and 12 commands, D-1).
- `upstream:(root)` ↔ `upstream:bug-bounty` (0.84).
- `ad:(root)` ↔ `ad:ad-pentest` (0.76).
- BugHunter `bugcrowd-reporting` ↔ upstream (0.99, U-8).

**Upstream vs. EngramSec overlap.** Most IMPORT candidates deepen an existing EngramSec skill rather than add one,
so import them as references, not as parallel skills, to avoid conflicting instructions.

## Gaps with no licence-clear upstream source
- SOAP/WSDL, NFS and OS command injection: no licence-clear source (BugHunter's `hunt-rce` is reference-only).
- WebSocket, gRPC, NoSQL, XXE, CSRF/CORS/clickjacking depth, JWT/OAuth depth, containers/K8s, IaC, SAST, OSINT and threat
  modeling: only UNKNOWN (BugHunter) or BLOCKED (ai-security-arsenal) sources exist.

These need an independently written native skill, or U-2 resolved, and most also need tooling that EngramSec
does not have yet.

## ADAPT batch 1 integration (2026-12-02, `adapt-batch-1`)

Seven per-class slices of `up:web2-vuln-classes` and the `ps:vuln-hunting` umbrella are now integrated
as on-demand `adapt:` references (see `ADAPT_SKILL_IMPORT.md`). The web rows below move from PARTIAL to
**COVERED (reference)** — a dedicated per-class methodology is now routable on demand, attached to its
native host; the host's own workflow stays verification-first:

| Class | adapt reference | Host |
|---|---|---|
| XSS (reflected/stored/DOM) | `adapt:adapt.upstream-claude-bug-bounty.web2-xss` | web.input.injection-verification |
| SQL injection | `adapt:adapt.upstream-claude-bug-bounty.web2-sqli` | web.input.injection-verification |
| SSTI | `adapt:adapt.upstream-claude-bug-bounty.web2-ssti` | web.input.injection-verification |
| CSS injection | `adapt:adapt.upstream-claude-bug-bounty.web2-css-injection` | web.input.injection-verification |
| Insecure deserialization | `adapt:adapt.upstream-claude-bug-bounty.web2-deserialization` | web.input.injection-verification |
| File upload | `adapt:adapt.upstream-claude-bug-bounty.web2-file-upload` | web.input.file-and-path-handling |
| LFI / path traversal | `adapt:adapt.upstream-claude-bug-bounty.web2-lfi-path-traversal` | web.input.file-and-path-handling |
| Per-endpoint discovery (umbrella) | `adapt:adapt.pentest-skills.vuln-hunting` | web.input.injection-verification, bugbounty.input-validation.input-handling-review |

Still **GAP** after this batch (no section in `web2-vuln-classes`, no other licence-clear source):
OS command injection, NoSQL injection, XXE, CSRF/CORS depth. These need an independently authored
native skill. Remaining ADAPT domains (auth/API, business logic/protocol, cloud/CI-CD/modern, AD,
new-domain) are deferred to later batches.

## ADAPT batch Domain 2 integration (2026-12-02)

Twelve more `adapt:` references (see `ADAPT_SKILL_IMPORT.md`), filling the authentication / API /
authorization / client-side rows. Dedicated per-class references now routable on demand:

| Class | adapt reference | Host |
|---|---|---|
| IDOR / BOLA | `adapt:adapt.upstream-claude-bug-bounty.web2-idor-bola` | bugbounty.authorization.authorization-testing |
| Broken access control / BFLA | `adapt:adapt.upstream-claude-bug-bounty.web2-broken-auth` | bugbounty.authorization.authorization-testing |
| OAuth / OIDC | `adapt:adapt.upstream-claude-bug-bounty.web2-oauth-oidc` | web.tokens.jwt-oauth |
| JWT / API misconfiguration | `adapt:adapt.upstream-claude-bug-bounty.web2-api-misconfig` | bugbounty.api.api-security-review |
| Account takeover | `adapt:adapt.upstream-claude-bug-bounty.web2-ato` | bugbounty.authentication.authentication-testing |
| MFA / 2FA bypass | `adapt:adapt.upstream-claude-bug-bounty.web2-mfa-bypass` | bugbounty.authentication.authentication-testing |
| SAML / SSO | `adapt:adapt.upstream-claude-bug-bounty.web2-saml-sso` | web.tokens.jwt-oauth |
| GraphQL | `adapt:adapt.upstream-claude-bug-bounty.graphql-audit` | bugbounty.api.api-security-review |
| JavaScript / client recon | `adapt:adapt.upstream-claude-bug-bounty.jsmax` | bugbounty.web.web-surface-mapping |
| Vulnerability chaining | `adapt:adapt.upstream-claude-bug-bounty.bug-chaining`, `adapt:adapt.pentest-skills.vuln-chaining` | validation.finding.finding-gate |
| Research methodology | `adapt:adapt.pentest-skills.pentest-research` | network.fingerprint.service-correlation |

Deferred (documented): `web2-recon` (duplication + active-scan/extraction pipeline), `client-reverse`
(anti-bot/WAF evasion). Still GAP after Domain 2: NoSQL injection, standalone XXE, WebSocket/gRPC, and
client-side trust-boundary analysis — need an independently authored native skill. Remaining ADAPT domains
(AD, and the new-domain skills) are later batches.

## ADAPT batch Domain 3 integration (2026-12-02) — Active Directory

Three `adapt:` references from `claude-active-directory`@444b2a0 (see `ADAPT_SKILL_IMPORT.md`), on the native
ctf-mode AD hosts (distinct from the four batch-1 `upstream:` AD skills):

| Area | adapt reference | Host |
|---|---|---|
| AD reconnaissance (DNS/trust/LDAP/SMB, delegation & ACL identification, GPO, service accounts) | `adapt:adapt.claude-active-directory.ad-recon` | ctf.active-directory.ad-read-only-enumeration |
| AD engagement workflow (ROE/evidence/validation/reporting) | `adapt:adapt.claude-active-directory.ad-pentest` | ad.engagement.ad-methodology |
| AD CS / PKI configuration assessment (ESC1–ESC11) | `adapt:adapt.claude-active-directory.ad-cs-pki` | ad.adcs.pki-assessment |

Policy: config-assessment / read-only enumeration kept; offensive execution (Kerberoast/AS-REP cracking,
spraying, coercion/relay, lateral movement, ticket/credential abuse, post-exploitation) removed as marked
omissions and flagged by `policy_gates.yaml`. No GAP introduced — the excluded items are policy exclusions, not
missing coverage. Remaining ADAPT domain: the new-domain set (cicd/mcp/agentic/llm/mobile/web3/meme) + schemas/
templates/evals — a later batch.

## ADAPT batch Domain 4 integration (2026-12-02) — new domains + resources

Seven `adapt:` references from `claude-bug-bounty`@82f4512 on six new EngramSec-authored schema-v2 hosts (modes
ctf + bugbounty). This closes the four **GAP** rows of "Other domains" above at the *methodology* level (knowledge
+ routing + on-demand loading); EngramSec still has no dedicated tooling for these domains (static review of
operator-supplied material plus the existing HTTP / evidence / finding tools).

| Area | adapt reference | Host | Status now |
|---|---|---|---|
| CI/CD pipelines (workflow injection, pull_request_target, runners, OIDC trust, token scope, unpinned actions, dependency confusion identification) | `adapt:adapt.upstream-claude-bug-bounty.cicd-security` | supplychain.cicd.pipeline-review | PARTIAL — GitHub Actions-centric; GitLab/Jenkins/CircleCI named only |
| MCP servers / agent-tool integrations (tool poisoning, unscoped tools, approval gates, result-channel leaks/injection, rug-pull, token passthrough, transport) | `adapt:adapt.upstream-claude-bug-bounty.mcp-server-audit` | ai.mcp.mcp-server-review | COVERED (methodology) |
| Agentic applications (tool-call hijack, cross-session memory, confused deputy, agent-to-agent IDOR, excessive agency, privilege) | `adapt:adapt.upstream-claude-bug-bounty.agentic-app-audit` | ai.agentic.agentic-app-review | COVERED (methodology) |
| LLM applications (direct/indirect prompt injection, system-prompt disclosure, data exfil canaries, insecure output, excessive agency; OWASP-LLM/ASI mapping) | `adapt:adapt.upstream-claude-bug-bounty.llm-redteam` | ai.llm.llm-application-review | PARTIAL — no payload corpus (by policy); RAG-specific retrieval controls thin in source |
| Mobile (traffic-first API testing, static sweep, manifest/deeplink/intent, WebView JS bridge) | `adapt:adapt.upstream-claude-bug-bounty.mobile-pentest` | mobile.app.mobile-app-review | PARTIAL — **Android only**; iOS has no procedure in the source; local storage / keychain / IPC beyond intents not covered |
| Web3 / smart contracts (10 DeFi classes: accounting, access control, incomplete path, boundaries, oracle, ERC4626, reentrancy, flash loan, signature replay, proxy) | `adapt:adapt.upstream-claude-bug-bounty.web3-audit` | web3.contract.smart-contract-review | COVERED (EVM/Solidity, methodology); Rust/Solana contracts only via token checks |
| Tokens / meme coins (mint, honeypot, fees, LP, bonding curve, Solana authorities, Token-2022, fake renounce) | `adapt:adapt.upstream-claude-bug-bounty.meme-coin-audit` | web3.contract.smart-contract-review | COVERED (methodology); on-chain reads only, no transactions |

Resources (structure only, nothing copied): `pentest-skills` `schemas/` (mapped onto the finding store, scope file
and inventories) and `templates/` (mapped onto `platforms` report forms and kickoff/ROE skills);
`webapp-testing-checklist` `evals/` (12 guardrail cases re-expressed as deterministic tests). See
`ADAPT_RESOURCE_MAPPINGS.md`.

Deferred: `web-pentest-sample` (audit allows the concept only — already adopted natively; text drives rejected
scripts). Still GAP after Domain 4: iOS mobile procedure, mobile local-storage/keychain review, non-GitHub CI
systems in depth, RAG retrieval-layer controls, and any domain *tooling* (secret scanning of local repos remains
`secrets.scan: planned`). With Domain 4 every ADAPT-classified row of `SKILL_IMPORT_MATRIX.csv` has a recorded
disposition.
