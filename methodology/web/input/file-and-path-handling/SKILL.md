---
id: web.input.file-and-path-handling
schema_version: 2
name: File and path handling review
description: Review upload, download and path parameters for type, path and parser handling with benign files only.
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: input
target_types:
- endpoint:upload
- endpoint:params
risk_level: medium
priority: 55
triggers:
  endpoint:
  - upload
  - file
negative_triggers:
  not:
    endpoint:
    - upload
    - file
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides; exclusions and program rules win; discovered assets are never authorized.
mcp_tools:
- endpoint_inventory
- http_repeat
- http_diff
- finding_add
capabilities:
  required:
  - http.replay
  optional:
  - http.compare
workflow:
  nodes:
  - id: map
    kind: tool
    text: List upload/download/path endpoints
    tool: endpoint_inventory
  - id: gate
    kind: gate
    text: Uploads change state
    gate: gate.state_change
    depends_on:
    - map
  - id: probe
    kind: tool
    text: Benign type/extension/path variants
    tool: http_repeat
    depends_on:
    - gate
  - id: record
    kind: tool
    text: Record candidates
    tool: finding_add
    depends_on:
    - probe
    optional: true
completion:
  nodes:
  - map
  - probe
stop_conditions:
- access to files of other users or system files beyond a single proof
escalation:
- core.engagement.ethical-escalation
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
  - WSTG-BUSL-08
  - WSTG-ATHZ-01
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: hunt-file-upload
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: hunt-lfi
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: hunt-xxe
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: CC-BY-SA-4.0
  attribution: References OWASP WSTG v4.2 test IDs (c) OWASP Foundation. Wording original EngramSec text; not affiliated
    with or endorsed by OWASP.
---

## Objectives
- Show whether type checks, storage paths and parsers can be confused, harmlessly.

## Enumeration steps
1. `endpoint_inventory` for upload/download/path parameters.
2. Uploads need `approve_state_change`; use small benign files you own.
3. Compare extension vs. content-type vs. magic-byte handling; path parameters with normalised variants.
4. Stop at the first demonstrable behaviour.

## Expected observations
Accepted mismatched types, unexpected path resolution, parser errors.

## Evidence requirements
Request/response ids; the benign file hash.

## False positives
Files stored but never served; CDN rewrites.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`validation.finding.finding-gate`.
