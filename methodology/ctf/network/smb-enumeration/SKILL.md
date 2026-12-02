---
id: ctf.network.smb-enumeration
name: SMB enumeration (read-only)
description: Identify SMB dialects, signing, domain/workgroup, shares and anonymous read access without ever writing
  to the target.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: network
target_types:
- service:smb
risk_level: low
priority: 80
triggers:
  service: smb
prerequisites:
- when:
    service: smb
  text: An open SMB service in the service inventory
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
mcp_tools:
- smb_enum
- cve_enrich
- service_inventory
- artifact_read
actions:
- tool: smb_enum
  args: host='{host}', port={port}
  why: read-only SMB enumeration of the discovered service
follow_up:
- ctf.active-directory.ad-read-only-enumeration
- ctf.windows.windows-host-enumeration
sources:
- id: ms-smb2
  title: '[MS-SMB2] Server Message Block Protocol Versions 2 and 3'
  version: current
  url: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
- id: ms-smb-signing
  title: Overview of Server Message Block signing
  version: current
  url: https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/overview-server-message-block-signing
- id: samba-smbconf
  title: Samba smb.conf manual
  version: current
  url: https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [svc.smb.enum, vuln.cve_candidates, evidence.manage], optional: [net.service_fingerprint, svc.inventory]}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
Identify SMB dialects, signing, domain/workgroup, shares and anonymous read access without ever writing to the target.

## Enumeration steps
1. `smb_enum` (anonymous): dialects, signing, null-session RPC, share list, per-share READ check (root listing only).
2. If credentials were legitimately obtained or supplied, repeat with `username`/`password` (authfile, redacted).
3. Review readable shares via the stored listing evidence; do not download or write.

## Expected observations
SMBv1 enabled, signing not required, null session allowed, readable shares, OS/domain disclosure.

## Evidence requirements
Enumeration evidence ids from `smb_enum` (raw command output / protocol transcript) linked to the service record; observations stay candidates until reviewed.

## False positives
Guest mapping that lists but cannot read; `account_used: guest` despite credentials; nmap script errors on non-standard ports.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Re-run `methodology_next`; findings feed `ctf.initial-recon.findings-tracking`.
