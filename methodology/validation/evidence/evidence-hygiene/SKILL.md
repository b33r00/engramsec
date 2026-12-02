---
id: validation.evidence.evidence-hygiene
schema_version: 2
name: Evidence hygiene
description: Check that evidence is complete, minimal, redacted and integrity-verified before it leaves the engagement.
version: 2.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: validation
target_types:
- finding
- evidence
risk_level: low
priority: 70
triggers:
  findings:
    status:
    - verified
negative_triggers:
  not:
    findings: {}
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides for every target; this skill never widens it.
mcp_tools:
- evidence_verify
- artifact_metadata
- artifact_read
- finding_show
capabilities:
  required:
  - evidence.manage
workflow:
  nodes:
  - id: chain
    kind: tool
    text: Verify the hash chain
    tool: evidence_verify
  - id: complete
    kind: tool
    text: Each finding links request, response and tool run
    tool: finding_show
    depends_on:
    - chain
  - id: redact
    kind: tool
    text: No credential, token, cookie or personal data in linked evidence
    tool: artifact_read
    depends_on:
    - chain
completion:
  nodes:
  - chain
  - complete
  - redact
stop_conditions:
- evidence modified (integrity failure) — report it, never override
escalation:
- sensitive data found in evidence -> core.engagement.ethical-escalation
risk_gates: []
context_budget:
  skill_bytes: 2500
  reference_bytes: 2300
  load: on_demand
follow_up:
- reporting.finding.report-draft
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: Claude-BugHunter evidence-hygiene
  decision: ADOPT_CONCEPT
  note: concept only (see engramsec-research/audit); no text copied
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Evidence that is trustworthy, minimal and safe to share.

## Enumeration steps
1. `evidence_verify()`; integrity failures are reported, never overridden.
2. `finding_show` — every verified finding links its evidence ids.
3. `artifact_read(id, grep=...)` for auth headers/tokens; registered secrets must appear masked.
4. Other people's data: minimum needed, masked in drafts. Burp MCP output is not evidence: data classes and
   Burp sources in `methodology_show(id, reference='data-classes-and-burp.md')`.

## Expected observations
Chain intact; masks in place of secrets.

## Evidence requirements
The verification result id.

## False positives
Mask placeholders that look like tokens; triage metadata (request ids) is meant to stay.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `service_inventory` / `finding_list` first and read earlier evidence with `artifact_read`; re-run a tool only when new information justifies it.

## Follow-up
`reporting.finding.report-draft`.
