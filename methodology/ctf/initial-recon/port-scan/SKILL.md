---
id: ctf.initial-recon.port-scan
name: Initial port and service discovery
description: 'First look at the explicitly supplied target: TCP service discovery, then a full-range and optional
  UDP scan, feeding the service inventory.'
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: initial-recon
target_types:
- host
risk_level: medium
priority: 95
triggers:
  target_defined: true
prerequisites:
- when:
    target_defined: true
  text: An engagement target was supplied (session_start)
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
  notes: Only the supplied host; never expand it into a network range.
mcp_tools:
- scan_quick
- scan_tcp
- scan_udp
- nmap_scan
- service_inventory
- trace_list
- artifact_read
actions:
- tool: scan_quick
  args: target='{host}'
  why: top-100 TCP ports with versions in seconds
- tool: scan_tcp
  args: target='{host}', profile='all'
  why: full TCP range catches services on unusual ports
follow_up:
- ctf.network.smb-enumeration
- ctf.web.web-surface-mapping
- ctf.network.ssh-enumeration
sources:
- id: nist-sp-800-115
  title: NIST SP 800-115 Technical Guide to Information Security Testing and Assessment
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
  sections:
  - 4.2 Network Discovery
  - 4.4 Network Port and Service Identification
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [net.port_discovery, evidence.manage], optional: [net.service_fingerprint, svc.inventory]}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Know every open TCP service (and the likely-relevant UDP ones) on the supplied host, with product/version.

## Enumeration steps
1. `scan_quick` for a fast first picture; review `recommendations` in the result.
2. `scan_tcp profile=all` to catch high ports; `scan_udp` (top 100) when SNMP/DNS/TFTP are plausible.
3. `service_inventory recommend` — choose the next service skill from what is actually open.

## Expected observations
Open ports with service names, products, versions and CPEs in the service inventory.

## Evidence requirements
Scan evidence ids (nmap XML + output) and the scan run id; services must reference their originating run.

## False positives
`tcpwrapped`/filtered ports, generic `unknown` services, version guesses from `-sV` on non-standard ports.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Use `methodology_next` — it maps each open service to its enumeration skill.
