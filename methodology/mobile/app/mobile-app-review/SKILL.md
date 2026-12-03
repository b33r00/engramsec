---
id: mobile.app.mobile-app-review
schema_version: 2
name: Mobile application security review
description: Review an in-scope mobile app (Android-focused) - traffic-first API testing via the operator's proxy,
  static sweep for endpoints and secrets, manifest/deeplink/WebView review - without bypass tooling.
version: 1.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: mobile
target_types:
- app:android
risk_level: medium
priority: 41
triggers:
  findings:
    title_contains: android
negative_triggers:
  not:
    findings:
      title_contains: android
prerequisites:
- when:
    manual: the app package is in scope
  text: Binary analysis needs the package listed; otherwise only in-scope API hosts
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Base URLs found in the binary are discovered hosts, never authorized by that.
mcp_tools:
- http_repeat
- http_diff
- scope_check
- finding_add
capabilities:
  required:
  - http.replay
  optional:
  - http.compare
workflow:
  nodes:
  - id: traffic
    kind: manual
    text: Operator proxies the app; replayable requests become baselines
  - id: static
    kind: manual
    text: Decompiled sweep - base URLs, endpoints, secrets, components
  - id: scope
    kind: tool
    text: Each new host through the central scope decision
    tool: scope_check
    depends_on:
    - static
  - id: api
    kind: tool
    text: One small mutation at a time
    tool: http_repeat
    depends_on:
    - traffic
  - id: record
    kind: tool
    text: Record candidates (secrets redacted)
    tool: finding_add
    depends_on:
    - api
completion:
  nodes:
  - traffic
  - static
  - scope
  - record
stop_conditions:
- proof needs pinning/root bypass hooks, signer replay outside the app, or a discovered credential
escalation:
- live credentials in the binary -> core.engagement.ethical-escalation
risk_gates:
- gate.state_change
context_budget:
  skill_bytes: 2000
  reference_bytes: 16000
  load: on_demand
follow_up:
- validation.finding.finding-gate
sources:
- id: owasp-masvs
  title: OWASP Mobile Application Security Verification Standard
  version: 2.1.0
  url: https://mas.owasp.org/MASVS/
provenance:
- source: engramsec
  decision: ORIGINAL
  note: host for the adapted mobile-pentest reference
license:
  spdx: CC-BY-SA-4.0
  attribution: References OWASP MASVS 2.1.0 (c) OWASP Foundation (CC BY-SA 4.0) by identifier and link. Wording
    original EngramSec text; not affiliated with or endorsed by OWASP.
---

## Objectives
- Reach the backend through the app's real traffic and test it like a web API; use the binary to find surface
  the web never shows. Reversing is support, not the goal.

## Enumeration steps
1. Traffic first: operator installs the in-scope build behind their proxy; import replayable requests.
2. Static sweep of the decompiled app: base URLs, endpoints, secrets (redact, never use), exported components,
   deeplink schemes, WebView JS bridges and file-access settings.
3. `scope_check` each new host before any request.
4. `http_repeat` baseline, then one small mutation at a time; compare with `http_diff`.
5. Detail: `reference='adapt:adapt.upstream-claude-bug-bounty.mobile-pentest'`.

Modes: bugbounty — device-only issues (debuggable, no pinning/root detection) are usually N/A. ctf — challenge
APK/emulator only. Coverage is Android-focused; no iOS procedure.

## Expected observations
New endpoints/hosts, trusted client headers (user/device ids), unvalidated exported components.

## Evidence requirements
Request/response ids; manifest/source excerpts with path; secrets redacted.

## False positives
Restricted public-by-design keys; signature-protected components; third-party SDK hosts.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `finding_list` first.

## Follow-up
`validation.finding.finding-gate`.
