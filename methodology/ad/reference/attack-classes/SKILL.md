---
id: ad.reference.attack-classes
schema_version: 2
name: AD technique classes (reference, knowledge only)
description: 'Explain which AD technique class an observation belongs to and which policy gate any follow-up would
  need. Knowledge only: no commands, no authorization.'
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: reference
target_types:
- artifact:evidence
risk_level: low
priority: 35
triggers:
  all:
  - ad_indicators: true
  - tool_ran: ldap_enum
negative_triggers:
  ad_indicators: false
prerequisites:
- when:
    tool_ran: ldap_enum
  text: Read-only directory evidence exists
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- methodology_route
- artifact_search
- hypothesis_add
capabilities:
  required:
  - evidence.manage
  optional:
  - svc.ldap.enum
requires_artifacts:
- type: evidence
  why: ldap_enum/smb_enum output to classify
produces_artifacts:
- hypothesis
workflow:
  nodes:
  - id: evidence
    kind: tool
    text: Find the directory evidence to classify
    tool: artifact_search
  - id: classify
    kind: manual
    text: Match observations to a knowledge pattern and its gate
    depends_on:
    - evidence
  - id: record
    kind: tool
    text: Record the classified observation as a hypothesis
    tool: hypothesis_add
    depends_on:
    - classify
completion:
  nodes:
  - evidence
  - classify
  - record
stop_conditions:
- the next step needs a gated or unsupported action (credential attack, relay/coercion, lateral movement, post-exploitation)
escalation:
- name the gate in the hypothesis; the operator decides outside EngramSec
risk_gates:
- gate.credential_attack
- gate.relay_coercion
- gate.lateral_movement
- gate.post_exploitation
context_budget:
  skill_bytes: 3000
  load: on_demand
follow_up:
- ad.validation.ad-finding-validation
sources:
- id: ms-adts
  title: '[MS-ADTS] Active Directory Technical Specification'
  version: current
  url: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
- id: claude-active-directory
  title: claude-active-directory (concepts; audited at 444b2a0cfd4b)
  version: 444b2a0cfd4b
  url: https://github.com/Evaluris-Solutions/claude-active-directory
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: claude-active-directory ad-attack-classes (taxonomy idea)
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: claude-active-directory ad-arsenal (reference only; tool commands not imported)
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Name the technique class and the policy gate behind an AD observation.
- Keep exposure (observed) separate from impact (never demonstrated here).

## Enumeration steps
1. `methodology_route(action='patterns', query=...)` finds the matching pattern (ids `ad.*`).
2. Compare its indicators with the evidence; note its confidence limits.
3. `hypothesis_add` with the pattern id, evidence id and gate.
4. Classes behind unsupported gates are described, never planned as steps.

## Expected observations
Observation -> pattern id -> gate, for each AD signal.

## Evidence requirements
The ldap_enum / smb_enum evidence id behind every classification.

## False positives
Patterns matched on one attribute while another condition blocks the path.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`ad.validation.ad-finding-validation`.
