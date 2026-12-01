---
id: ctf.network.smtp-enumeration
name: SMTP enumeration
description: SMTP banner, EHLO capabilities, STARTTLS and AUTH mechanisms; no relay tests, no user enumeration.
version: 1.0.0
last_reviewed: '2026-11-30'
review_interval_days: 365
modes:
- ctf
category: network
target_types:
- service:smtp
risk_level: low
priority: 60
triggers:
  service: smtp
prerequisites:
- when:
    service: smtp
  text: An open SMTP service in the service inventory
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
mcp_tools:
- smtp_enum
- service_inventory
- artifact_read
actions:
- tool: smtp_enum
  args: host='{host}', port={port}
  why: read-only SMTP enumeration of the discovered service
follow_up:
- ctf.initial-recon.findings-tracking
sources:
- id: rfc5321
  title: RFC 5321 Simple Mail Transfer Protocol
  version: '2008'
  url: https://www.rfc-editor.org/rfc/rfc5321
- id: rfc3207
  title: RFC 3207 SMTP Service Extension for Secure SMTP over TLS
  version: '2002'
  url: https://www.rfc-editor.org/rfc/rfc3207
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
---

## Objectives
SMTP banner, EHLO capabilities, STARTTLS and AUTH mechanisms; no relay tests, no user enumeration.

## Enumeration steps
1. `smtp_enum` (port 25/587; implicit TLS on 465).
2. Record capability differences before/after STARTTLS.
3. Do not send MAIL/RCPT/VRFY/EXPN — out of policy.

## Expected observations
Version banner, AUTH before TLS, missing STARTTLS, advertised VRFY.

## Evidence requirements
Enumeration evidence ids from `smtp_enum` (raw command output / protocol transcript) linked to the service record; observations stay candidates until reviewed.

## False positives
Advertised VRFY that always returns 252; banners rewritten by proxies.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Re-run `methodology_next`; findings feed `ctf.initial-recon.findings-tracking`.
