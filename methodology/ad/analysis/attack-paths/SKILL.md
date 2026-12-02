---
id: ad.analysis.attack-paths
schema_version: 2
name: Directory attack-path analysis (planned capability)
description: Offline analysis of operator-supplied graph exports. The capability is planned, so routing reports
  this skill as unavailable.
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: analysis
target_types:
- artifact:graph
risk_level: low
priority: 30
triggers:
  ad_indicators: true
negative_triggers:
  ad_indicators: false
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- hypothesis_add
capabilities:
  required:
  - ad.graph_analysis
completion:
  notes: unavailable until ad.graph_analysis is implemented
stop_conditions:
- collection itself is unsupported (gate.credentialed_collection)
escalation: []
risk_gates:
- gate.credentialed_collection
context_budget:
  skill_bytes: 2000
  load: on_demand
follow_up: []
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: claude-active-directory analysis domain
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Placeholder for V3 offline analysis; documents the boundary.

## Enumeration steps
1. Not available in V2. Use `hypothesis_add` for manually reasoned paths.

## Expected observations
None in V2.

## Evidence requirements
Operator-supplied export hash (V3).

## False positives
Graph edges that are stale or filtered by tiering.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
None.
