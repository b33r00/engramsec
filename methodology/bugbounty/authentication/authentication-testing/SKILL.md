---
id: bugbounty.authentication.authentication-testing
name: Authentication testing checklist
description: Review login, registration, password reset, MFA and session issuance endpoints with observation-based,
  non-brute-force checks.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- bugbounty
category: authentication
target_types:
- endpoint:auth
risk_level: medium
priority: 74
triggers:
  endpoint: auth
prerequisites:
- when:
    endpoint: auth
  text: Authentication-related endpoints in the endpoint inventory
- when:
    manual: test account
  text: A test account provided or permitted by the program (no account guessing)
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Every target must match the program scope; exclusions and program rules win.
mcp_tools:
- endpoint_inventory
- http_repeat
- http_diff
- jwt_analyze
- artifact_read
actions:
- tool: endpoint_inventory
  args: action='show', endpoint_id='{endpoint_id}'
  why: parameters and evidence of this auth endpoint
  max_targets: 3
- tool: jwt_analyze
  args: evidence_id=<login response>
  why: session token configuration
  when:
    jwt_seen: true
follow_up:
- bugbounty.authorization.authorization-testing
- bugbounty.reporting.finding-documentation
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-ATHN-01
  - WSTG-ATHN-04
  - WSTG-ATHN-06
  - WSTG-ATHN-07
  - WSTG-ATHN-09
  - WSTG-ATHN-10
  - WSTG-SESS-02
  - WSTG-SESS-07
- id: owasp-asvs
  title: OWASP Application Security Verification Standard
  version: 4.0.3
  url: https://owasp.org/www-project-application-security-verification-standard/
  sections:
  - V2 Authentication
  - V3 Session Management
license:
  spdx: CC-BY-SA-4.0
  attribution: Test/risk IDs and titles reference OWASP WSTG v4.2, OWASP API Security Top 10 2023 and/or OWASP ASVS
    4.0.3 © OWASP Foundation (CC BY-SA 4.0). Wording original; not affiliated with or endorsed by OWASP.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [http.replay, http.compare, token.jwt_inspect, evidence.manage], optional: []}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Find authentication design weaknesses using your own authorized account and observation, not guessing.

## Enumeration steps
1. Credentials over TLS only (ATHN-01); compare HTTP vs HTTPS behaviour from stored evidence.
2. Reset/change flows (ATHN-09) and alternative channels (ATHN-10) with your own account.
3. Cookie/token attributes and expiry (SESS-02/07); `jwt_analyze` for JWTs.
4. Lockout/brute-force checks (ATHN-03) only with explicit program permission — never automated guessing.

## Expected observations
Weak reset tokens, missing cookie flags, long-lived tokens, auth bypass via alternate endpoints.

## Evidence requirements
Own-account request/response pairs (`http_repeat`, credentials redacted) and `http_diff` comparisons.

## False positives
Intentional SSO redirects; generic error messages mistaken for user enumeration.

## Reuse existing artifacts
Check `endpoint_inventory` / `artifact_search` / `trace_list` first; read earlier runs with `artifact_read` and only re-run when new information or a changed requirement justifies it.

## Follow-up
`bugbounty.authorization.authorization-testing`.
