---
id: ctf.web.vhost-discovery
name: Virtual host discovery
description: Find additional name-based virtual hosts on a web server once a domain name for the target is known.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: web
target_types:
- service:http
risk_level: medium
priority: 72
triggers:
  http: true
prerequisites:
- when:
    http: true
  text: An HTTP(S) service on the target
- when:
    manual: a domain name for the target is known
  text: A domain/hostname for the target is known (redirect, certificate, DNS)
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
  notes: Discovered vhosts are recorded, never auto-authorized.
mcp_tools:
- vhost_enum
- http_probe
- endpoint_inventory
- artifact_read
actions:
- tool: vhost_enum
  args: url='{url}', domain=<known domain>
  why: Host-header probing with fingerprint comparison
follow_up:
- ctf.web.web-surface-mapping
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-INFO-04
license:
  spdx: CC-BY-SA-4.0
  attribution: Test IDs/titles reference OWASP WSTG v4.2 © OWASP Foundation (CC BY-SA 4.0). Wording original; not
    affiliated with or endorsed by OWASP.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [web.vhost_discovery, evidence.manage], optional: [http.probe, web.fingerprint]}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1024, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Enumerate applications hosted on the same web server under other names (WSTG-INFO-04).

## Enumeration steps
1. Take the domain from redirects, TLS certificates, SMB/LDAP domain info or DNS.
2. `vhost_enum url=<service> domain=<domain>`; review distinct responses, ignore catch-all clusters.
3. Map each new vhost with `ctf.web.web-surface-mapping`.

## Expected observations
Vhosts returning distinct content (dev/admin/staging portals).

## Evidence requirements
vhost_enum evidence with baselines and matching fingerprints.

## False positives
Catch-all virtual hosts; responses differing only by reflected Host header.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Map new vhosts with `ctf.web.web-surface-mapping`.
