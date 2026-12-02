---
id: web.logic.race-condition-assessment
schema_version: 2
name: Race condition assessment (gated)
description: Assess limit/one-time actions for concurrency issues on the tester's own objects; always requires operator
  approval.
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: logic
target_types:
- endpoint:state_changing
risk_level: high
priority: 35
triggers:
  endpoint: state_changing
negative_triggers:
  not:
    endpoint: state_changing
prerequisites:
- when:
    manual: own objects
  text: Own test account and objects; program allows it
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides; exclusions and program rules win; discovered assets are never authorized.
mcp_tools:
- endpoint_inventory
- http_repeat
- finding_add
capabilities:
  required:
  - http.replay
workflow:
  nodes:
  - id: select
    kind: tool
    text: Pick a one-time/limit action on own objects
    tool: endpoint_inventory
  - id: approve
    kind: gate
    text: Concurrency burst approval
    gate: gate.race_condition
    depends_on:
    - select
  - id: state
    kind: gate
    text: State change approval
    gate: gate.state_change
    depends_on:
    - select
  - id: test
    kind: manual
    text: Smallest burst that shows the effect (no EngramSec burst tool yet)
    depends_on:
    - approve
    - state
completion:
  nodes:
  - select
  - approve
  - state
  - test
stop_conditions:
- effect touches other users or shared balances
escalation:
- core.engagement.ethical-escalation
risk_gates:
- gate.race_condition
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
  - WSTG-BUSL-07
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: hunt-race-condition
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: CC-BY-SA-4.0
  attribution: References OWASP WSTG v4.2 test IDs (c) OWASP Foundation. Wording original EngramSec text; not affiliated
    with or endorsed by OWASP.
---

## Objectives
- Decide whether a single-use or limited action can be applied more than once.

## Enumeration steps
1. Choose an action on your own objects.
2. Both gates need explicit approval.
3. EngramSec has no burst tool in V2; the test is manual and minimal.
4. Record counts before/after.

## Expected observations
More successful applications than the limit allows.

## Evidence requirements
Before/after state, request ids.

## False positives
Eventual consistency that later corrects itself.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`validation.finding.finding-gate`.
