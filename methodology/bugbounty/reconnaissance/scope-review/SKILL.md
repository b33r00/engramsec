---
id: bugbounty.reconnaissance.scope-review
name: Program scope and rules review
description: Confirm the program scope, exclusions and testing rules are configured before any active work; nothing
  else is recommended until scope exists.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- bugbounty
category: reconnaissance
target_types:
- program
risk_level: low
priority: 99
triggers:
  always: true
prerequisites: []
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: false
  notes: This is the only skill available while scope is undefined (fail-closed).
mcp_tools:
- config_status
- session_start
- set_mode
- session_status
actions:
- tool: config_status
  why: show the active mode, scope and rate limit
follow_up:
- bugbounty.reconnaissance.asset-discovery
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115 Technical Guide to Information Security Testing and Assessment
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
  sections:
  - 6 Security Assessment Planning
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [], optional: []}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1024, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Scope (domains, wildcards, IPs/CIDRs), exclusions, rate limits and forbidden test types are known and configured.

## Enumeration steps
1. Read the program policy; list in-scope assets, exclusions and prohibited techniques.
2. `session_start` with `scope=[...]` (bug-bounty mode refuses to start without scope).
3. Set the program's rate limit (`CTF_RECON_RATE_LIMIT` / config) before active work.
4. `config_status` to confirm; then `methodology_mark ... completed`.

## Expected observations
A non-empty scope in config; exclusions noted in the session.

## Evidence requirements
Session start record and a `session_note` summarising program rules.

## False positives
Not applicable.

## Reuse existing artifacts
Check `endpoint_inventory` / `artifact_search` / `trace_list` first; read earlier runs with `artifact_read` and only re-run when new information or a changed requirement justifies it.

## Follow-up
`bugbounty.reconnaissance.asset-discovery`.
