---
id: bugbounty.authorization.authorization-testing
name: Authorization testing checklist (IDOR/BOLA/BFLA)
description: Compare responses across your own authorized accounts/roles to detect object- and function-level authorization
  flaws.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- bugbounty
category: authorization
target_types:
- endpoint:object
- endpoint:admin
risk_level: medium
priority: 72
triggers:
  any:
  - endpoint: idor
  - endpoint: admin
  - skill_status:
      skill: bugbounty.authentication.authentication-testing
      in:
      - in_progress
      - completed
prerequisites:
- when:
    manual: two accounts
  text: Two or more program-permitted test accounts with different roles/tenants
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Every target must match the program scope; exclusions and program rules win.
mcp_tools:
- endpoint_inventory
- http_repeat
- http_diff
- artifact_read
- finding_add
actions:
- tool: http_diff
  args: url_a='{url}', headers_a=<account A>, headers_b=<account B>
  why: differential privilege check on an ID-bearing endpoint
  max_targets: 3
follow_up:
- bugbounty.reporting.finding-documentation
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-ATHZ-02
  - WSTG-ATHZ-03
  - WSTG-ATHZ-04
- id: owasp-api-top10
  title: OWASP API Security Top 10
  version: '2023'
  url: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
  sections:
  - API1:2023
  - API3:2023
  - API5:2023
- id: owasp-asvs
  title: OWASP Application Security Verification Standard
  version: 4.0.3
  url: https://owasp.org/www-project-application-security-verification-standard/
  sections:
  - V4 Access Control
license:
  spdx: CC-BY-SA-4.0
  attribution: Test/risk IDs and titles reference OWASP WSTG v4.2, OWASP API Security Top 10 2023 and/or OWASP ASVS
    4.0.3 © OWASP Foundation (CC BY-SA 4.0). Wording original; not affiliated with or endorsed by OWASP.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [http.replay, http.compare, evidence.manage, finding.manage], optional: []}
risk_gates: [gate.state_change]
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Show (or rule out) that one account can read/act on another account's objects or on higher-privileged functions.

## Enumeration steps
1. Pick ID-bearing/admin endpoints from `endpoint_inventory` (path/query IDs).
2. For each: request as account A (own object) and as account B using A's object ID, via `http_repeat` with each account's session (`include_credentials`).
3. `http_diff` the responses; identical object data → candidate IDOR/BOLA (ATHZ-04, API1).
4. State-changing methods only with `approve_state_change` and program permission; use your own objects only.

## Expected observations
Cross-account data access, privilege escalation via hidden admin routes (ATHZ-03, API5).

## Evidence requirements
Both requests (credentials redacted) and the http_diff evidence id per finding.

## False positives
Public objects, cached responses, identical empty error pages.

## Reuse existing artifacts
Check `endpoint_inventory` / `artifact_search` / `trace_list` first; read earlier runs with `artifact_read` and only re-run when new information or a changed requirement justifies it.

## Follow-up
`bugbounty.reporting.finding-documentation`.
