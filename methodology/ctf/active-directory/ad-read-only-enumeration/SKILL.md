---
id: ctf.active-directory.ad-read-only-enumeration
name: Active Directory read-only enumeration
description: Collect directory information (domain, naming contexts, DCs, SMB signing, null sessions) through read-only
  LDAP/SMB/DNS queries.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: active-directory
target_types:
- service:ldap
- service:smb
- service:kerberos
risk_level: low
priority: 75
triggers:
  ad_indicators: true
prerequisites:
- when:
    any:
    - service: ldap
    - service: smb
  text: LDAP or SMB reachable on a directory host
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
  notes: No password spraying, roasting, coercion, relay or BloodHound collection.
mcp_tools:
- ldap_enum
- smb_enum
- dns_lookup
- rdp_enum
- service_inventory
- artifact_read
actions:
- tool: ldap_enum
  args: host='{host}'
  why: 'RootDSE: domain, naming contexts, functional levels'
- tool: smb_enum
  args: host='{host}'
  why: signing, null session and domain/workgroup information
follow_up:
- ctf.network.dns-enumeration
- ctf.windows.windows-host-enumeration
sources:
- id: rfc4511
  title: 'RFC 4511 LDAP: The Protocol'
  version: '2006'
  url: https://www.rfc-editor.org/rfc/rfc4511
- id: ms-adts
  title: '[MS-ADTS] Active Directory Technical Specification (rootDSE attributes)'
  version: current
  url: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
- id: ms-smb-signing
  title: Overview of Server Message Block signing
  version: current
  url: https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/overview-server-message-block-signing
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [svc.smb.enum, dns.resolve, svc.rdp.enum, evidence.manage], optional: [svc.ldap.enum, ad.adcs_enum, net.service_fingerprint, svc.inventory]}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Identify the domain, domain controllers, functional levels and the directory's anonymous/authenticated read exposure.

## Enumeration steps
1. `ldap_enum` → RootDSE (default naming context, DNS host name, functional levels, StartTLS).
2. `smb_enum` → signing requirement, null-session RPC, domain SID/name.
3. With authorization and credentials: `ldap_enum authorized_search=true` (bounded, sensitive attributes redacted).
4. `dns_lookup` for `_ldap._tcp.dc._msdcs.<domain>` style records if DNS is available.

## Expected observations
Domain/forest names, DC hostnames, anonymous bind/read, SMB signing not required.

## Evidence requirements
ldap_enum/smb_enum evidence ids; anonymous directory reads recorded as candidates.

## False positives
Generic LDAP servers (non-AD) without domain attributes; RootDSE exposure alone is normal.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Host-level checklists after legitimate access: `ctf.windows.windows-host-enumeration`.
