---
id: web.ssrf.ssrf-verification
schema_version: 2
name: Server-side request verification
description: Verify a URL-fetching parameter candidate; out-of-band confirmation only through an operator-owned
  interaction server.
version: 2.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: ssrf
target_types:
- endpoint:params
risk_level: medium
priority: 60
triggers:
  all:
  - endpoint: params
  - findings:
      title_contains: url
negative_triggers:
  not:
    endpoint: params
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides; exclusions and program rules win; discovered assets are never authorized.
mcp_tools:
- finding_show
- http_repeat
- http_diff
- adapter_run
- finding_update
capabilities:
  required:
  - http.replay
  optional:
  - oob.interaction
workflow:
  nodes:
  - id: candidate
    kind: tool
    text: Read the candidate
    tool: finding_show
  - id: inband
    kind: tool
    text: 'In-band differential: reachable vs unreachable in-scope URL'
    tool: http_diff
    depends_on:
    - candidate
  - id: oob_gate
    kind: gate
    text: OOB needs an operator-owned server
    gate: gate.oob_interaction
    depends_on:
    - inband
  - id: oob
    kind: tool
    text: Correlate a unique callback
    tool: adapter_run
    depends_on:
    - oob_gate
    capability: oob.interaction
    optional: true
  - id: decide
    kind: tool
    text: Record decision
    tool: finding_update
    depends_on:
    - inband
completion:
  nodes:
  - candidate
  - inband
  - decide
stop_conditions:
- never target internal/cloud metadata addresses that are not explicitly in scope
escalation:
- internal network reachable -> report, do not explore
risk_gates:
- gate.oob_interaction
context_budget:
  skill_bytes: 2500
  reference_bytes: 2200
  load: on_demand
follow_up:
- validation.finding.finding-gate
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-INPV-19
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: hunt-ssrf
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: CC-BY-SA-4.0
  attribution: References OWASP WSTG v4.2 test IDs (c) OWASP Foundation. Wording original EngramSec text; not affiliated
    with or endorsed by OWASP.
---

## Objectives
- Show that the server fetches attacker-chosen URLs, without exploring what it can reach.

## Enumeration steps
1. Start from a candidate.
2. `http_diff`: an in-scope reachable URL vs. a non-routable one; timing/response deltas.
3. OOB (gate approved): `adapter_run('interactsh')` or operator-run Burp Collaborator; one token per parameter,
   one request per token. URL echo, status or latency alone never confirm; no callback = retract.
   Detail: `methodology_show(id, reference='oob-confirmation.md')`.
4. Do not probe internal ranges or metadata services — they are not authorized by being reachable.

## Expected observations
A response/timing delta or a correlated callback.

## Evidence requirements
Diff evidence id; interaction record id when used.

## False positives
Client-side fetches, link previews from third parties, cached results.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`validation.finding.finding-gate`.
