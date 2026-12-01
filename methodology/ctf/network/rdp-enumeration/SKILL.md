---
id: ctf.network.rdp-enumeration
name: RDP enumeration
description: RDP security protocols, NLA requirement and certificate metadata.
version: 1.0.0
last_reviewed: '2026-11-30'
review_interval_days: 365
modes:
- ctf
category: network
target_types:
- service:rdp
risk_level: low
priority: 60
triggers:
  service: rdp
prerequisites:
- when:
    service: rdp
  text: An open RDP service in the service inventory
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
mcp_tools:
- rdp_enum
- service_inventory
- artifact_read
actions:
- tool: rdp_enum
  args: host='{host}', port={port}
  why: read-only RDP enumeration of the discovered service
follow_up:
- ctf.windows.windows-host-enumeration
- ctf.active-directory.ad-read-only-enumeration
sources:
- id: ms-rdpbcgr
  title: '[MS-RDPBCGR] Remote Desktop Protocol: Basic Connectivity and Graphics Remoting'
  version: current
  url: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
---

## Objectives
RDP security protocols, NLA requirement and certificate metadata.

## Enumeration steps
1. `rdp_enum` (optionally `use_nmap=true` for approved rdp scripts).
2. Record NLA requirement and certificate subject/validity (hostname/domain hints).

## Expected observations
NLA not required, legacy RDP security, self-signed or expired certificate, hostname in certificate.

## Evidence requirements
Enumeration evidence ids from `rdp_enum` (raw command output / protocol transcript) linked to the service record; observations stay candidates until reviewed.

## False positives
Load balancers terminating RDP; gateways answering on behalf of hosts.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Re-run `methodology_next`; findings feed `ctf.initial-recon.findings-tracking`.
