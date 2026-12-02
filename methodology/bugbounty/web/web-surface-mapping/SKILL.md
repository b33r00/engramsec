---
id: bugbounty.web.web-surface-mapping
name: Web application mapping
description: Fingerprint in-scope web services and map entry points, parameters and content before choosing deeper
  test checklists.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- bugbounty
category: web
target_types:
- service:http
risk_level: medium
priority: 85
triggers:
  http: true
prerequisites:
- when:
    http: true
  text: An in-scope HTTP(S) service
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Every target must match the program scope; exclusions and program rules win.
mcp_tools:
- http_probe
- sitemap_build
- web_dir_scan
- endpoint_inventory
- screenshot_capture
- artifact_read
actions:
- tool: http_probe
  args: target='{url}'
  why: technology and server fingerprint (WSTG-INFO-02/08)
- tool: sitemap_build
  args: url='{url}'
  why: entry points and parameter inventory (WSTG-INFO-06/07)
- tool: web_dir_scan
  args: url='{url}'
  why: unlinked content within the program's rate limit
follow_up:
- bugbounty.web.configuration-review
- bugbounty.authentication.authentication-testing
- bugbounty.api.api-security-review
- bugbounty.input-validation.input-handling-review
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-INFO-02
  - WSTG-INFO-03
  - WSTG-INFO-05
  - WSTG-INFO-06
  - WSTG-INFO-07
  - WSTG-INFO-08
  - WSTG-INFO-10
license:
  spdx: CC-BY-SA-4.0
  attribution: Test/risk IDs and titles reference OWASP WSTG v4.2, OWASP API Security Top 10 2023 and/or OWASP ASVS
    4.0.3 © OWASP Foundation (CC BY-SA 4.0). Wording original; not affiliated with or endorsed by OWASP.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [web.crawl, web.content_discovery, web.screenshot, evidence.manage], optional: [http.probe, web.fingerprint]}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1024, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Endpoint and parameter inventory for every in-scope web application.

## Enumeration steps
1. `http_probe` (INFO-02/08), then `sitemap_build` (INFO-03/06/07) — JS endpoints included.
2. `web_dir_scan` respecting the program rate limit.
3. Review `endpoint_inventory params` and classify endpoints (auth, API, admin, state-changing).

## Expected observations
Technologies, endpoints with parameters, auth/API surfaces, leaked comments/metadata (INFO-05).

## Evidence requirements
Evidence ids of probe/sitemap/dir-scan; inventory entries reference them.

## False positives
Soft-404s, CDN/WAF pages, third-party hosted assets outside scope.

## Reuse existing artifacts
Check `endpoint_inventory` / `artifact_search` / `trace_list` first; read earlier runs with `artifact_read` and only re-run when new information or a changed requirement justifies it.

## Follow-up
`methodology_next` chooses checklists from the endpoint classes actually found.
