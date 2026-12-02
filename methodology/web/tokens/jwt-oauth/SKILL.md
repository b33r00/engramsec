---
id: web.tokens.jwt-oauth
schema_version: 2
name: JWT and OAuth flow review
description: 'Passive review of tokens and authorization flows: algorithms, claims, lifetimes, redirect URI and
  state handling. No cracking.'
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: tokens
target_types:
- token:jwt
- endpoint:auth
risk_level: low
priority: 60
triggers:
  any:
  - jwt_seen: true
  - endpoint: auth
negative_triggers:
  all:
  - jwt_seen: false
  - not:
      endpoint: auth
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides; exclusions and program rules win; discovered assets are never authorized.
mcp_tools:
- jwt_analyze
- http_repeat
- endpoint_inventory
- finding_add
capabilities:
  required:
  - token.jwt_inspect
  optional:
  - http.replay
workflow:
  nodes:
  - id: inspect
    kind: tool
    text: Decode and assess tokens
    tool: jwt_analyze
  - id: flow
    kind: tool
    text: Map authorize/callback endpoints
    tool: endpoint_inventory
  - id: redirect
    kind: tool
    text: redirect_uri / state handling with safe requests
    tool: http_repeat
    depends_on:
    - flow
  - id: record
    kind: tool
    text: Record candidates
    tool: finding_add
    depends_on:
    - inspect
    - redirect
    optional: true
completion:
  nodes:
  - inspect
  - flow
  - redirect
stop_conditions:
- any step would need another user's token
escalation: []
risk_gates: []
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
  - WSTG-SESS-10
  - WSTG-ATHZ-05
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: hunt-jwt-crypto
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: hunt-oauth
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: CC-BY-SA-4.0
  attribution: References OWASP WSTG v4.2 test IDs (c) OWASP Foundation. Wording original EngramSec text; not affiliated
    with or endorsed by OWASP.
---

## Objectives
- Spot token and flow weaknesses from what your own session already shows.

## Enumeration steps
1. `jwt_analyze` on tokens from your own session: alg, kid/jku, exp, audience.
2. Map the authorize/callback endpoints.
3. `http_repeat` with redirect_uri/state variants on GET only.
4. Secret cracking and token forging are unsupported.

## Expected observations
Weak algorithms accepted, missing state, loose redirect matching.

## Evidence requirements
Analysis id; request/response ids.

## False positives
Tokens that are validated server-side despite odd headers.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`validation.finding.finding-gate`.
