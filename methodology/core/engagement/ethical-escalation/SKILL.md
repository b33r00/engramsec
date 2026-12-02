---
id: core.engagement.ethical-escalation
schema_version: 2
name: Ethical stop and escalation
description: Stop and escalate when testing touches real user data, out-of-scope assets, critical impact or instability;
  record it, never continue silently.
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: engagement
target_types:
- finding
risk_level: low
priority: 99
triggers:
  any:
  - findings:
      title_contains: out of scope
  - findings:
      lead_priority: critical
  - findings:
      title_contains: personal data
negative_triggers: false
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- finding_list
- finding_update
- session_note
- checkpoint_create
capabilities:
  required:
  - finding.manage
workflow:
  nodes:
  - id: halt
    kind: manual
    text: Stop all activity against the affected asset
  - id: record
    kind: tool
    text: Annotate the finding with what was touched and when
    tool: finding_update
    depends_on:
    - halt
  - id: note
    kind: tool
    text: Record the stop decision
    tool: session_note
    depends_on:
    - halt
  - id: notify
    kind: manual
    text: Escalate to the program/lab owner through the agreed channel
    depends_on:
    - record
    - note
completion:
  nodes:
  - halt
  - record
  - note
  - notify
stop_conditions:
- access to other users' real data
- out-of-scope host reached
- service degradation observed
- credentials or secrets of real users exposed
escalation:
- program security contact / lab owner
- minimise and delete retained sensitive data
risk_gates: []
context_budget:
  skill_bytes: 2500
  load: on_demand
follow_up:
- validation.evidence.evidence-hygiene
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: pentest-skills ethical-escalation
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Limit harm: stop, preserve minimal evidence, escalate.

## Enumeration steps
1. Stop all requests to the affected asset immediately.
2. `finding_update` — what was accessed, minimal redacted evidence ids.
3. `session_note` the decision; `checkpoint_create(reason='escalation')`.
4. Escalate to the owner; do not demonstrate further impact.

## Expected observations
Activity stops; the record shows why and what was touched.

## Evidence requirements
Minimal and redacted; no bulk copies of third-party data.

## False positives
Seeded lab data or the tester's own accounts are not a stop condition.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`validation.evidence.evidence-hygiene`.
