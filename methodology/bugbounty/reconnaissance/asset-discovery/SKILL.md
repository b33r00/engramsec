---
id: bugbounty.reconnaissance.asset-discovery
name: In-scope asset discovery
description: Passive subdomain discovery and resolution for scoped domains, then HTTP probing of in-scope hosts
  only.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- bugbounty
category: reconnaissance
target_types:
- domain
risk_level: low
priority: 90
triggers:
  scope_defined: true
prerequisites:
- when:
    scope_defined: true
  text: Program scope configured
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Every target must match the program scope; exclusions and program rules win.
mcp_tools:
- subdomain_enum
- dns_resolve
- dns_lookup
- http_probe
- artifact_read
actions:
- tool: subdomain_enum
  args: domain='{domain}'
  why: passive sources (subfinder, crt.sh); out-of-scope names are kept but never touched
follow_up:
- bugbounty.web.web-surface-mapping
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-INFO-01
  - WSTG-INFO-04
  - WSTG-CONF-10
license:
  spdx: CC-BY-SA-4.0
  attribution: Test/risk IDs and titles reference OWASP WSTG v4.2, OWASP API Security Top 10 2023 and/or OWASP ASVS
    4.0.3 © OWASP Foundation (CC BY-SA 4.0). Wording original; not affiliated with or endorsed by OWASP.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [recon.subdomain.passive, dns.resolve, evidence.manage], optional: [http.probe, web.fingerprint]}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1024, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Inventory in-scope hosts and their web services without contacting out-of-scope assets.

## Enumeration steps
1. `subdomain_enum` per scoped domain (passive); note wildcard DNS.
2. `dns_lookup` on interesting names — CNAMEs pointing outside scope are flagged, never followed (WSTG-CONF-10 context).
3. `http_probe` only in-scope hosts; record titles/technologies.

## Expected observations
In-scope hostnames, resolving IPs, live web services, dangling CNAMEs.

## Evidence requirements
subdomain_enum / dns evidence ids with scope_status per host.

## False positives
Wildcard DNS, parked domains, CDN-shared IPs.

## Reuse existing artifacts
Check `endpoint_inventory` / `artifact_search` / `trace_list` first; read earlier runs with `artifact_read` and only re-run when new information or a changed requirement justifies it.

## Follow-up
`bugbounty.web.web-surface-mapping` for each live in-scope web service.
