---
id: bugbounty.input-validation.input-handling-review
name: Input handling review
description: Inventory parameters and observe how benign, unique marker values are reflected or processed to prioritise
  manual testing.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- bugbounty
category: input-validation
target_types:
- endpoint:params
risk_level: medium
priority: 60
triggers:
  endpoint: params
prerequisites:
- when:
    endpoint: params
  text: Endpoints with parameters in the inventory
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Every target must match the program scope; exclusions and program rules win.
mcp_tools:
- endpoint_inventory
- http_repeat
- http_diff
- artifact_search
- artifact_read
actions:
- tool: endpoint_inventory
  args: action='params'
  why: parameter inventory across the application
follow_up:
- bugbounty.reporting.finding-documentation
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-INPV-01
  - WSTG-INPV-02
  - WSTG-INPV-04
  - WSTG-INPV-05
  - WSTG-INPV-12
  - WSTG-INPV-19
- id: owasp-asvs
  title: OWASP Application Security Verification Standard
  version: 4.0.3
  url: https://owasp.org/www-project-application-security-verification-standard/
  sections:
  - V5 Validation, Sanitization and Encoding
license:
  spdx: CC-BY-SA-4.0
  attribution: Test/risk IDs and titles reference OWASP WSTG v4.2, OWASP API Security Top 10 2023 and/or OWASP ASVS
    4.0.3 © OWASP Foundation (CC BY-SA 4.0). Wording original; not affiliated with or endorsed by OWASP.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [http.replay, http.compare, evidence.manage], optional: []}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Prioritise parameters by where input lands (HTML, attribute, JS, headers, redirects, server-side fetches).

## Enumeration steps
1. `endpoint_inventory params`; focus on redirects/URLs, file names, IDs, search fields.
2. Submit a unique benign alphanumeric marker via `http_repeat` (GET) and `artifact_search` for its reflection context.
3. Note parameter pollution (INPV-04) and URL-taking parameters (INPV-19 SSRF candidates) as hypotheses.
4. This toolkit sends no attack payloads; injection testing is a manual, program-permitted step.

## Expected observations
Reflection contexts, URL-fetching parameters, duplicated-parameter behaviour.

## Evidence requirements
Marker request/response evidence ids; hypotheses recorded as candidates.

## False positives
Reflection that is encoded correctly; client-side only reflection.

## Reuse existing artifacts
Check `endpoint_inventory` / `artifact_search` / `trace_list` first; read earlier runs with `artifact_read` and only re-run when new information or a changed requirement justifies it.

## Follow-up
Confirmed behaviour → `bugbounty.reporting.finding-documentation`.
