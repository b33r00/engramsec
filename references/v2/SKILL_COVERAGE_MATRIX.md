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
