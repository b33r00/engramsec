---
id: bugbounty.web.configuration-review
name: Web configuration and deployment review
description: Review HTTP security headers, methods, exposed files and admin interfaces using already-collected responses
  where possible.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- bugbounty
category: web
target_types:
- service:http
risk_level: low
priority: 62
triggers:
  http: true
prerequisites:
- when:
    any:
    - tool_ran: http_probe
    - tool_ran: sitemap_build
  text: The web service has been fingerprinted (http_probe or sitemap_build ran)
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Every target must match the program scope; exclusions and program rules win.
mcp_tools:
- artifact_search
- artifact_read
- http_repeat
- http_diff
- web_dir_scan
actions:
- tool: artifact_search
  args: query='strict-transport-security'
  why: headers are already in stored responses
- tool: http_repeat
  args: raw_request=<captured GET>, method='OPTIONS'
  why: allowed methods without changing state (WSTG-CONF-06)
follow_up:
- bugbounty.reporting.finding-documentation
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-CONF-02
  - WSTG-CONF-03
  - WSTG-CONF-04
  - WSTG-CONF-05
  - WSTG-CONF-06
  - WSTG-CONF-07
  - WSTG-CONF-10
  - WSTG-CONF-11
- id: owasp-asvs
  title: OWASP Application Security Verification Standard
  version: 4.0.3
  url: https://owasp.org/www-project-application-security-verification-standard/
  sections:
  - V14 Configuration
license:
  spdx: CC-BY-SA-4.0
  attribution: Test/risk IDs and titles reference OWASP WSTG v4.2, OWASP API Security Top 10 2023 and/or OWASP ASVS
    4.0.3 © OWASP Foundation (CC BY-SA 4.0). Wording original; not affiliated with or endorsed by OWASP.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [evidence.manage, http.replay, http.compare, web.content_discovery], optional: []}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Identify configuration weaknesses: missing HSTS/security headers, risky methods, exposed backups/admin panels, cloud storage exposure.

## Enumeration steps
1. Search stored responses for security headers (`artifact_search`) instead of new requests.
2. OPTIONS via `http_repeat` (safe method) for CONF-06.
3. Review `web_dir_scan` sensitive hits (CONF-03/04/05); confirm with one GET each.
4. Note CNAMEs to unclaimed services (CONF-10) from asset discovery.

## Expected observations
Missing/weak headers, exposed files, verbose errors.

## Evidence requirements
Response evidence ids per observation; header issues quote the stored response.

## False positives
Headers set by a CDN on other paths; intentionally public files.

## Reuse existing artifacts
Check `endpoint_inventory` / `artifact_search` / `trace_list` first; read earlier runs with `artifact_read` and only re-run when new information or a changed requirement justifies it.

## Follow-up
Document material issues with `bugbounty.reporting.finding-documentation`.
