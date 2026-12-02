---
id: bugbounty.reporting.finding-documentation
name: Finding verification and report documentation
description: Turn candidate observations into reproducible, scoped, evidence-backed reports or dismiss them.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- bugbounty
category: reporting
target_types:
- finding
risk_level: low
priority: 66
triggers:
  findings:
    status:
    - candidate
    - unverified
    - verified
    min: 1
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Every target must match the program scope; exclusions and program rules win.
mcp_tools:
- finding_list
- finding_show
- finding_verify
- finding_update
- finding_capsule
- artifact_read
- http_repeat
actions:
- tool: finding_list
  args: verification_status='candidate'
  why: open candidates awaiting verification or dismissal
follow_up: []
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - 5 Reporting
- id: first-cvss
  title: FIRST Common Vulnerability Scoring System
  version: '4.0'
  url: https://www.first.org/cvss/v4.0/specification-document
- id: mitre-cwe
  title: MITRE Common Weakness Enumeration
  version: current
  url: https://cwe.mitre.org/
license:
  spdx: CC-BY-SA-4.0
  attribution: Test/risk IDs and titles reference OWASP WSTG v4.2, OWASP API Security Top 10 2023 and/or OWASP ASVS
    4.0.3 © OWASP Foundation (CC BY-SA 4.0). Wording original; not affiliated with or endorsed by OWASP.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [finding.manage, evidence.manage, http.replay], optional: []}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Each report: in-scope target, minimal reproduction, evidence, impact, CWE and severity rationale.

## Enumeration steps
1. `finding_list` candidates; confirm the target is still in scope.
2. Reproduce with safe methods (`http_repeat`, `finding_verify`); never escalate to exploitation.
3. Mark verified/false_positive with a note (`finding_update`); version-only CVE matches stay unverified.
4. `finding_capsule` for a sanitized, shareable reproduction.

## Expected observations
Verified findings with capsules; dismissed false positives with reasons.

## Evidence requirements
Original + reproduction evidence ids; capsule id.

## False positives
Scanner-only alerts, version matches without behaviour, out-of-scope impact.

## Reuse existing artifacts
Check `endpoint_inventory` / `artifact_search` / `trace_list` first; read earlier runs with `artifact_read` and only re-run when new information or a changed requirement justifies it.

## Follow-up
Submit through the program's channel (outside this toolkit).
