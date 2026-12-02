---
id: web.input.injection-verification
schema_version: 2
name: Injection candidate verification
description: Verify an existing injection-type candidate (SQL/NoSQL/template/markup) with minimal, non-destructive
  differential requests. No automated exploitation tools.
version: 2.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: input
target_types:
- endpoint:params
risk_level: medium
priority: 65
triggers:
  all:
  - endpoint: params
  - findings:
      title_contains: injection
negative_triggers:
  not:
    endpoint: params
prerequisites: []
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Central scope decides; exclusions and program rules win; discovered assets are never authorized.
mcp_tools:
- finding_show
- http_repeat
- http_diff
- finding_update
capabilities:
  required:
  - http.replay
  - http.compare
workflow:
  nodes:
  - id: candidate
    kind: tool
    text: Read the candidate and its evidence
    tool: finding_show
  - id: baseline
    kind: tool
    text: Baseline response for the parameter
    tool: http_repeat
    depends_on:
    - candidate
  - id: diff
    kind: tool
    text: Benign syntax-variant requests compared with the baseline
    tool: http_diff
    depends_on:
    - baseline
  - id: decide
    kind: tool
    text: Record the decision
    tool: finding_update
    depends_on:
    - diff
completion:
  nodes:
  - candidate
  - baseline
  - diff
  - decide
stop_conditions:
- any sign of data modification
- error volume suggests instability
escalation:
- data of other users visible -> core.engagement.ethical-escalation
risk_gates:
- gate.state_change
context_budget:
  skill_bytes: 3000
  reference_bytes: 2800
  load: on_demand
follow_up:
- validation.finding.finding-gate
sources:
- id: owasp-wstg
  title: OWASP Web Security Testing Guide
  version: '4.2'
  url: https://owasp.org/www-project-web-security-testing-guide/v42/
  sections:
  - WSTG-INPV-01
  - WSTG-INPV-02
  - WSTG-INPV-05
  - WSTG-INPV-18
  - WSTG-ERRH-01
provenance:
- source: engramsec
  decision: ORIGINAL
  note: written for EngramSec V2
- source: hunt-sqli
  decision: ADOPT_CONCEPT
  note: concept only; no text copied
- source: hunt-nosqli
  decision: ADOPT_CONCEPT
  note: concept only; no text copied
- source: hunt-ssti
  decision: ADOPT_CONCEPT
  note: concept only; no text copied
- source: hunt-xss
  decision: ADOPT_CONCEPT
  note: concept only; no text copied
- source: pentest-skills vuln-hunting (MIT)
  decision: ADOPT_CONCEPT
  note: one-variable discipline; no text copied
- source: hunt-exceptional-conditions
  decision: ADOPT_CONCEPT
  note: concept only; no text copied
license:
  spdx: CC-BY-SA-4.0
  attribution: References OWASP WSTG v4.2 test IDs (c) OWASP Foundation. Wording original EngramSec text; not affiliated
    with or endorsed by OWASP.
---

## Objectives
- Decide whether a parameter's handling changes with syntax, using the fewest requests.

## Enumeration steps
1. Start only from a candidate finding.
2. `http_repeat` the original as baseline.
3. `http_diff` pairs: syntactically neutral vs. breaking variants (quote balance, arithmetic that should equal the original, template expression that should render literally).
4. Read-only methods unless `approve_state_change` is given for own objects.
5. No extraction, no automated injection tools (unsupported gate).
6. One variable per request, neutral/breaking pairs: `methodology_show(id, reference='differential-discipline.md')`.

## Expected observations
Consistent, repeatable response deltas tied to syntax.

## Evidence requirements
Baseline + variant evidence ids; the parameter and variants used.

## False positives
Generic error pages, WAF blocks, input length limits, reflected-but-encoded output, non-unique markers, one slow response.

## Reuse existing artifacts
Check `artifact_search` / `finding_list` first and read earlier evidence with `artifact_read`; re-run only when new
information justifies it.

## Follow-up
`validation.finding.finding-gate`.
