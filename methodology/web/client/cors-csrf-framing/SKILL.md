---
id: web.client.cors-csrf-framing
schema_version: 2
name: CORS, CSRF and framing review
description: Check cross-origin policy, anti-CSRF and framing controls with header-level requests; state-changing
  proofs need approval.
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: client
target_types:
- endpoint:state_changing
- service:http
risk_level: medium
priority: 55
triggers:
  any:
  - endpoint: state_changing
  - http: true
negative_triggers:
  not:
    http: true
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides; exclusions and program rules win; discovered assets are never authorized.
mcp_tools:
- http_repeat
- http_diff
- endpoint_inventory
- finding_add
capabilities:
  required:
  - http.replay
  optional:
  - http.compare
workflow:
  nodes:
  - id: cors
    kind: tool
    text: Origin-variant requests on credentialed endpoints
    tool: http_repeat
  - id: framing
    kind: tool
    text: Framing headers on sensitive pages
    tool: http_repeat
  - id: csrf
    kind: gate
    text: CSRF proof requires a state change
    gate: gate.state_change
    depends_on:
    - cors
  - id: record
    kind: tool
    text: Record candidates
    tool: finding_add
    depends_on:
    - cors
    - framing
    optional: true
completion:
  nodes:
  - cors
  - framing
stop_conditions:
- proof would act on another user's account
escalation: []
risk_gates:
- gate.state_change
context_budget:
  skill_bytes: 2500
  load: on_demand
follow_up:
- validation.finding.finding-gate
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-CLNT-07
  - WSTG-CLNT-09
  - WSTG-SESS-05
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: hunt-cors
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: hunt-csrf
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: hunt-clickjacking
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: hunt-open-redirect
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: CC-BY-SA-4.0
  attribution: References OWASP WSTG v4.2 test IDs (c) OWASP Foundation. Wording original EngramSec text; not affiliated
    with or endorsed by OWASP.
---

## Objectives
- Identify cross-origin trust and request-forgery weaknesses with minimal requests.

## Enumeration steps
1. `http_repeat` with `extra_headers={'Origin': ...}` on credentialed endpoints; note reflected origins with credentials allowed.
2. Check frame-ancestors / X-Frame-Options on sensitive pages.
3. CSRF: confirm token/SameSite behaviour; any state-changing proof uses your own account and `approve_state_change`.

## Expected observations
Reflected origins, missing tokens, frameable sensitive pages.

## Evidence requirements
Request/response ids with the relevant headers.

## False positives
Public, non-credentialed resources; SameSite=Lax defaults that block the flow.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`validation.finding.finding-gate`.
