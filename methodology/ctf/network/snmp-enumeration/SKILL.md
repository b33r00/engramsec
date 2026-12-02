---
id: ctf.network.snmp-enumeration
name: SNMP enumeration (supplied community only)
description: SNMP version discovery and, with an explicitly authorized community or v3 user, read-only system and
  interface information.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: network
target_types:
- service:snmp
risk_level: low
priority: 65
triggers:
  service: snmp
prerequisites:
- when:
    service: snmp
  text: An open SNMP service in the service inventory
- when:
    manual: an authorized community string or SNMPv3 user
  text: An authorized SNMP community string or v3 credentials were supplied
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
mcp_tools:
- snmp_enum
- service_inventory
- artifact_read
actions:
- tool: snmp_enum
  args: host='{host}', port={port}, community=<authorized community>
  why: read-only SNMP enumeration of the discovered service
follow_up:
- ctf.initial-recon.findings-tracking
sources:
- id: rfc3411
  title: RFC 3411 SNMP Management Frameworks Architecture
  version: '2002'
  url: https://www.rfc-editor.org/rfc/rfc3411
- id: rfc3414
  title: RFC 3414 User-based Security Model for SNMPv3
  version: '2002'
  url: https://www.rfc-editor.org/rfc/rfc3414
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [svc.snmp.enum, evidence.manage], optional: [net.service_fingerprint, svc.inventory]}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
SNMP version discovery and, with an explicitly authorized community or v3 user, read-only system and interface information.

## Enumeration steps
1. `snmp_enum` without credentials → SNMPv3 engine discovery only.
2. With an authorized community/v3 user: system info, interfaces, `walk=standard`.
3. Community strings are never guessed or brute-forced.

## Expected observations
sysDescr/sysName/contacts, interface/IP inventory, accepted versions.

## Evidence requirements
Enumeration evidence ids from `snmp_enum` (raw command output / protocol transcript) linked to the service record; observations stay candidates until reviewed.

## False positives
UDP open|filtered without a real agent; agents answering only to specific source addresses.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Re-run `methodology_next`; findings feed `ctf.initial-recon.findings-tracking`.
