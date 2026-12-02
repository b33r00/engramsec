---
id: ctf.web.web-surface-mapping
name: Web technology and surface mapping (CTF)
description: Fingerprint each HTTP service, build its site map and discover content so later testing targets real
  endpoints.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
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
  text: An HTTP(S) service in the service or endpoint inventory
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
mcp_tools:
- http_probe
- sitemap_build
- web_dir_scan
- screenshot_capture
- endpoint_inventory
- artifact_read
actions:
- tool: http_probe
  args: target='{url}'
  why: technology, title and server fingerprint
- tool: sitemap_build
  args: url='{url}'
  why: robots/sitemap/crawl/JS endpoints and parameters
- tool: web_dir_scan
  args: url='{url}'
  why: unlinked content and sensitive files
follow_up:
- ctf.web.vhost-discovery
- ctf.initial-recon.findings-tracking
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-INFO-02
  - WSTG-INFO-03
  - WSTG-INFO-06
  - WSTG-INFO-07
  - WSTG-INFO-08
  - WSTG-CONF-04
  - WSTG-CONF-05
license:
  spdx: CC-BY-SA-4.0
  attribution: Test IDs/titles reference OWASP WSTG v4.2 © OWASP Foundation (CC BY-SA 4.0). Wording original; not
    affiliated with or endorsed by OWASP.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [web.crawl, web.content_discovery, web.screenshot, evidence.manage], optional: [http.probe, web.fingerprint]}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Know the technology stack, entry points, parameters and hidden content of every in-scope web service.

## Enumeration steps
1. `http_probe` → server, framework, title (WSTG-INFO-02/08).
2. `sitemap_build` → robots, sitemaps, crawl, JS endpoints, parameter inventory (INFO-03/06/07).
3. `web_dir_scan` for unlinked files, backups and admin panels (CONF-04/05); `screenshot_capture` for quick triage.
4. `endpoint_inventory params` / `query` to pick interesting endpoints.

## Expected observations
Framework/version, endpoint inventory with params, sensitive paths, redirects to hostnames.

## Evidence requirements
Probe/sitemap/dir-scan evidence ids; candidate observations for sensitive paths.

## False positives
Soft-404 catch-alls, WAF block pages, framework default pages.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Hostnames in redirects/certificates → `ctf.web.vhost-discovery`; findings → `ctf.initial-recon.findings-tracking`.
