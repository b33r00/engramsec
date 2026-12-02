---
id: bugbounty.api.api-security-review
name: API security review (OWASP API Top 10)
description: Inventory API endpoints and assess them against the OWASP API Security Top 10 with enumeration-safe
  checks.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- bugbounty
category: api
target_types:
- endpoint:api
risk_level: medium
priority: 78
triggers:
  endpoint:
  - api
  - graphql
prerequisites:
- when:
    endpoint:
    - api
    - graphql
  text: API endpoints in the endpoint inventory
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
  args: action='query', path_contains='/api'
  why: API surface and parameters already discovered
- tool: jwt_analyze
  args: evidence_id=<response with token>
  why: token configuration (API2)
  when:
    jwt_seen: true
follow_up:
- bugbounty.authorization.authorization-testing
- bugbounty.authentication.authentication-testing
sources:
- id: owasp-api-top10
  title: OWASP API Security Top 10
  version: '2023'
  url: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
  sections:
  - API1:2023
  - API2:2023
  - API3:2023
  - API4:2023
  - API5:2023
  - API8:2023
  - API9:2023
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-APIT-01
- id: owasp-asvs
  title: OWASP Application Security Verification Standard
  version: 4.0.3
  url: https://owasp.org/www-project-application-security-verification-standard/
  sections:
  - V13 API and Web Service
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
- Know the API inventory (versions, docs, GraphQL) and where object/function-level authorization must be tested.

## Enumeration steps
1. `endpoint_inventory` for /api, versions, swagger/openapi, GraphQL (API9 inventory).
2. Classify endpoints with object IDs (API1/API3) and admin functions (API5) → authorization testing.
3. Inspect tokens with `jwt_analyze` (API2); never forge tokens.
4. Note verbose errors/CORS/misconfiguration in stored responses (API8). Rate-limit/resource tests (API4) only if the program allows.

## Expected observations
Undocumented/old API versions, ID-bearing endpoints, token weaknesses, verbose errors.

## Evidence requirements
Request/response evidence ids; comparisons via `http_diff`.

## False positives
Public-by-design endpoints; IDs that are not authorization-relevant.

## Reuse existing artifacts
Check `endpoint_inventory` / `artifact_search` / `trace_list` first; read earlier runs with `artifact_read` and only re-run when new information or a changed requirement justifies it.

## Follow-up
`bugbounty.authorization.authorization-testing` for ID-bearing endpoints.
