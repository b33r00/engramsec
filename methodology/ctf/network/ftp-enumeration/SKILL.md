---
id: ctf.network.ftp-enumeration
name: FTP enumeration
description: Banner/version, FEAT, TLS availability and anonymous access on an FTP service; directory listing only
  when explicitly authorized.
version: 1.0.0
last_reviewed: '2026-11-30'
review_interval_days: 365
modes:
- ctf
category: network
target_types:
- service:ftp
risk_level: low
priority: 80
triggers:
  service: ftp
prerequisites:
- when:
    service: ftp
  text: An open FTP service in the service inventory
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
mcp_tools:
- ftp_enum
- cve_enrich
- service_inventory
- artifact_read
actions:
- tool: ftp_enum
  args: host='{host}', port={port}
  why: read-only FTP enumeration of the discovered service
follow_up:
- ctf.initial-recon.findings-tracking
sources:
- id: rfc959
  title: RFC 959 File Transfer Protocol
  version: '1985'
  url: https://www.rfc-editor.org/rfc/rfc959
- id: rfc4217
  title: RFC 4217 Securing FTP with TLS
  version: '2005'
  url: https://www.rfc-editor.org/rfc/rfc4217
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
---

## Objectives
Banner/version, FEAT, TLS availability and anonymous access on an FTP service; directory listing only when explicitly authorized.

## Enumeration steps
1. `ftp_enum` with defaults (banner, SYST/FEAT, AUTH TLS, anonymous status).
2. Only if listing is authorized: `ftp_enum list_files=true` (never upload, delete or retrieve).
3. `cve_enrich` for the banner version (unverified candidates).

## Expected observations
Anonymous login, missing TLS, version disclosure, interesting files in an authorized listing.

## Evidence requirements
Enumeration evidence ids from `ftp_enum` (raw command output / protocol transcript) linked to the service record; observations stay candidates until reviewed.

## False positives
Servers that accept USER/PASS then deny every command; banners that lie about the product.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Re-run `methodology_next`; findings feed `ctf.initial-recon.findings-tracking`.
