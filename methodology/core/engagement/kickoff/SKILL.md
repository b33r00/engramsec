---
id: core.engagement.kickoff
schema_version: 2
name: Engagement kickoff and orientation
description: 'Start or resume an engagement: confirm mode, load scope, pick the first methodology branch. Plans
  only; executes nothing.'
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: engagement
target_types:
- engagement
risk_level: low
priority: 95
triggers:
  any:
  - target_defined: false
  - scan_ran: false
negative_triggers:
  all:
  - scan_ran: true
  - target_defined: true
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- session_status
- scope_show
- methodology_next
- artifact_search
capabilities:
  required:
  - recon.scope_review
  optional:
  - evidence.manage
produces_artifacts:
- engagement_state
workflow:
  nodes:
  - id: mode
    kind: manual
    text: Confirm the engagement mode (ctf or bugbounty) matches the authorization
  - id: scope
    kind: tool
    text: Review the effective scope and its exclusions
    tool: scope_show
    depends_on:
    - mode
    capability: recon.scope_review
  - id: reuse
    kind: tool
    text: Search existing artifacts before any new run
    tool: artifact_search
    depends_on:
    - scope
  - id: next
    kind: tool
    text: Ask for the evidence-backed next branch
    tool: methodology_next
    depends_on:
    - reuse
completion:
  nodes:
  - mode
  - scope
  - next
stop_conditions:
- scope is missing or ambiguous in bug-bounty mode (fail closed)
escalation:
- authorization unclear -> ask the operator before any active step
risk_gates: []
context_budget:
  skill_bytes: 2500
  load: on_demand
follow_up:
- core.engagement.roe-and-gates
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: pentest-skills kickoff
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: Claude-BugHunter bb-methodology
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Establish what is authorized, what already exists, and the first evidence-backed step.

## Enumeration steps
1. `session_status` / `engagement_resume` — mode, target, phase.
2. `scope_show` — inclusions, exclusions, ports, rate; bug bounty without scope stops here.
3. `artifact_search` for the target before scanning anything again.
4. `methodology_next` — take the highest-ranked branch whose `why` cites real evidence.

## Expected observations
Mode and scope agree with the authorization; prior artifacts identified.

## Evidence requirements
None produced; the session state and scope hash are already recorded.

## False positives
A stale `_current.json` pin: confirm the engagement name before continuing.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`core.engagement.roe-and-gates`, then the branch `methodology_next` returns.
