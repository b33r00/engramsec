---
id: network.fingerprint.service-correlation
schema_version: 2
name: Service fingerprint correlation
description: Correlate service versions, banners and CVE candidates into evidence-backed hypotheses, never verified
  findings.
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: fingerprint
target_types:
- service:any
risk_level: low
priority: 55
triggers:
  scan_ran: true
negative_triggers:
  scan_ran: false
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- service_inventory
- cve_enrich
- hypothesis_add
capabilities:
  required:
  - svc.inventory
  optional:
  - vuln.cve_candidates
workflow:
  nodes:
  - id: inventory
    kind: tool
    text: Versions and banners per service
    tool: service_inventory
  - id: cve
    kind: tool
    text: CVE candidates (local data; NVD opt-in)
    tool: cve_enrich
    depends_on:
    - inventory
    optional: true
  - id: hypothesis
    kind: tool
    text: One hypothesis per plausible match
    tool: hypothesis_add
    depends_on:
    - inventory
completion:
  nodes:
  - inventory
  - hypothesis
stop_conditions:
- confirmation would need an exploit
escalation: []
risk_gates: []
context_budget:
  skill_bytes: 2000
  load: on_demand
follow_up:
- validation.finding.finding-gate
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: hunt-tls-network
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
- source: claude-active-directory recon signals
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Prioritise follow-up with explicit uncertainty.

## Enumeration steps
1. `service_inventory` for product/version per port.
2. `cve_enrich` gives candidates; a version match is not a finding.
3. `hypothesis_add` with the evidence id and the confirmation idea.

## Expected observations
Ranked hypotheses tied to evidence.

## Evidence requirements
Scan evidence ids.

## False positives
Backported patches, banner spoofing, generic version strings.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`validation.finding.finding-gate`.
