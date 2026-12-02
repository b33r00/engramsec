---
id: ad.adcs.pki-assessment
schema_version: 2
name: AD CS configuration review (read-only)
description: Read the PKI configuration container with an authorized LDAP search and note risky template settings
  as hypotheses.
version: 2.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: adcs
target_types:
- service:ldap
risk_level: low
priority: 50
triggers:
  ad_indicators: true
negative_triggers:
  ad_indicators: false
prerequisites:
- when:
    manual: directory credentials
  text: Operator-supplied directory credentials (secret_register / tool params)
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- ldap_enum
- hypothesis_add
- finding_add
capabilities:
  required:
  - ad.adcs_enum
auth:
  accounts: 1
  operator_supplied_only: true
  notes: never guessed or sprayed
workflow:
  nodes:
  - id: search
    kind: tool
    text: Authorized search of the PKI configuration container
    tool: ldap_enum
  - id: analyse
    kind: manual
    text: Note templates with risky enrollment/EKU/subject settings
    depends_on:
    - search
  - id: record
    kind: tool
    text: Record as hypothesis/candidate
    tool: finding_add
    depends_on:
    - analyse
completion:
  nodes:
  - search
  - analyse
  - record
stop_conditions:
- confirming would require requesting a certificate as another principal
escalation:
- hypothesis only; certificate abuse is unsupported
risk_gates:
- gate.credential_attack
context_budget:
  skill_bytes: 2500
  load: on_demand
follow_up:
- validation.finding.finding-gate
sources:
- id: ms-adts
  title: '[MS-ADTS] Active Directory Technical Specification'
  version: current
  url: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: claude-active-directory ad-cs-pki (concepts; upstream file contained an unrelated section)
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Describe the PKI configuration and which settings deserve review.

## Enumeration steps
1. `ldap_enum` with operator-supplied credentials, PKI container base, size-limited.
2. Note enrollment rights, EKUs and subject-supply flags per template.
3. Record candidates; requesting certificates is out of scope for EngramSec.

## Expected observations
Template list with notable settings.

## Evidence requirements
ldap_enum evidence id.

## False positives
Templates that are disabled or not published by any CA.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`validation.finding.finding-gate`.
