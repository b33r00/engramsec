---
id: ad.engagement.ad-methodology
schema_version: 2
name: Active Directory methodology (read-only)
description: Order directory work as read-only enumeration -> analysis -> validated findings; credential, relay
  and lateral actions are never offered.
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: engagement
target_types:
- service:ldap
- service:smb
risk_level: low
priority: 70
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
- ldap_enum
- smb_enum
- service_inventory
- finding_add
capabilities:
  required:
  - svc.ldap.enum
  - svc.smb.enum
  optional:
  - ad.adcs_enum
  - ad.graph_analysis
workflow:
  nodes:
  - id: enum
    kind: skill
    text: Read-only directory enumeration
    skill: ctf.active-directory.ad-read-only-enumeration
  - id: pki
    kind: skill
    text: PKI configuration review
    skill: ad.adcs.pki-assessment
    depends_on:
    - enum
    optional: true
  - id: validate
    kind: skill
    text: Validate findings
    skill: validation.finding.finding-gate
    depends_on:
    - enum
completion:
  nodes:
  - enum
  - validate
stop_conditions:
- next step would need cracking, spraying, relay, coercion or lateral movement
escalation:
- report the path as a hypothesis; operator decides outside EngramSec
risk_gates:
- gate.credential_attack
- gate.relay_coercion
- gate.lateral_movement
context_budget:
  skill_bytes: 2500
  load: on_demand
follow_up:
- ctf.active-directory.ad-read-only-enumeration
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: claude-active-directory engagement/recon domains
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Structure AD work so every conclusion rests on read-only evidence.

## Enumeration steps
1. `ctf.active-directory.ad-read-only-enumeration` first.
2. Optional PKI review (`ad.adcs.pki-assessment`).
3. Write attack paths as hypotheses (`hypothesis_add`), not actions.
4. Credential attacks, relay/coercion, lateral movement: unsupported — no tool, no suggested call.

## Expected observations
Domain facts, signing posture, PKI configuration notes.

## Evidence requirements
ldap_enum / smb_enum evidence ids per statement.

## False positives
Defaults that are mitigated elsewhere (e.g. signing required by policy).

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`validation.finding.finding-gate`.
