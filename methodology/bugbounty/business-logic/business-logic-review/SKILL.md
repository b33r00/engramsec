---
id: bugbounty.business-logic.business-logic-review
name: Business logic review
description: Map multi-step workflows and limits, then reason about logic abuse cases; any state-changing check
  needs explicit approval.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- bugbounty
category: business-logic
target_types:
- workflow
risk_level: high
priority: 50
triggers:
  endpoint:
  - state_changing
  - form
prerequisites:
- when:
    manual: workflow permission
  text: The program permits workflow testing and each state-changing request is explicitly approved
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Every target must match the program scope; exclusions and program rules win.
mcp_tools:
- endpoint_inventory
- http_repeat
- http_diff
- session_note
- artifact_read
actions:
- tool: endpoint_inventory
  args: action='query', method='POST'
  why: state-changing endpoints form the workflow map
follow_up:
- bugbounty.reporting.finding-documentation
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-BUSL-01
  - WSTG-BUSL-02
  - WSTG-BUSL-04
  - WSTG-BUSL-05
  - WSTG-BUSL-06
  - WSTG-BUSL-08
- id: owasp-api-top10
  title: OWASP API Security Top 10
  version: '2023'
  url: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
  sections:
  - API6:2023
- id: owasp-asvs
  title: OWASP Application Security Verification Standard
  version: 4.0.3
  url: https://owasp.org/www-project-application-security-verification-standard/
  sections:
  - V11 Business Logic
license:
  spdx: CC-BY-SA-4.0
  attribution: Test/risk IDs and titles reference OWASP WSTG v4.2, OWASP API Security Top 10 2023 and/or OWASP ASVS
    4.0.3 © OWASP Foundation (CC BY-SA 4.0). Wording original; not affiliated with or endorsed by OWASP.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [http.replay, http.compare, evidence.manage], optional: []}
risk_gates: [gate.state_change]
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Understand workflows well enough to state concrete abuse hypotheses, then test the cheapest one safely.

## Enumeration steps
1. Map workflows from POST/form endpoints and record hypotheses with `session_note`.
2. Prefer read-only evidence (sequence, parameters, client-side limits) first.
3. Any state-changing replay: `http_repeat approve_state_change=true`, own account, smallest possible effect.
4. No automated flooding/race testing unless the program explicitly permits it.

## Expected observations
Skippable steps (BUSL-06), client-only limits (BUSL-01/05), unexpected file types accepted (BUSL-08).

## Evidence requirements
Workflow notes plus request/response evidence for every claim.

## False positives
Server-side checks that only trigger later in the flow.

## Reuse existing artifacts
Check `endpoint_inventory` / `artifact_search` / `trace_list` first; read earlier runs with `artifact_read` and only re-run when new information or a changed requirement justifies it.

## Follow-up
`bugbounty.reporting.finding-documentation`.
