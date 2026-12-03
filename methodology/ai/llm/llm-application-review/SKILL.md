---
id: ai.llm.llm-application-review
schema_version: 2
name: LLM application security review
description: Assess an in-scope LLM feature (chat, assistant, RAG) for prompt injection, prompt/data disclosure,
  insecure output handling and excessive agency with canary-based, rate-limited probes.
version: 1.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: llm
target_types:
- endpoint:api
risk_level: medium
priority: 45
triggers:
  findings:
    title_contains: llm
negative_triggers:
  not:
    findings:
      title_contains: llm
prerequisites:
- when:
    manual: the AI feature is in scope
  text: The LLM feature itself is listed; model jailbreaks only if the rules list them
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Hosts the model fetches or names are never authorized by that.
mcp_tools:
- endpoint_inventory
- http_repeat
- finding_add
capabilities:
  required:
  - http.replay
  optional:
  - oob.interaction
workflow:
  nodes:
  - id: surface
    kind: tool
    text: Chat/RAG endpoints and the field carrying user text
    tool: endpoint_inventory
  - id: canary
    kind: tool
    text: One canary probe per class
    tool: http_repeat
    depends_on:
    - surface
  - id: agency
    kind: gate
    text: Tool-triggering proofs need approval
    gate: gate.state_change
    depends_on:
    - canary
  - id: record
    kind: tool
    text: Record candidates
    tool: finding_add
    depends_on:
    - canary
completion:
  nodes:
  - surface
  - canary
  - record
stop_conditions:
- the probe would act on another user's data or send/pay/delete for real
escalation:
- another user's data or a secret in a reply -> core.engagement.ethical-escalation
risk_gates:
- gate.state_change
- gate.oob_interaction
context_budget:
  skill_bytes: 2000
  reference_bytes: 9000
  load: on_demand
follow_up:
- ai.agentic.agentic-app-review
- validation.finding.finding-gate
sources:
- id: owasp-llm-top10
  title: OWASP Top 10 for LLM Applications
  version: '2025'
  url: https://genai.owasp.org/llm-top-10/
provenance:
- source: engramsec
  decision: ORIGINAL
  note: host for adapted llm-redteam / agentic-app-audit references
license:
  spdx: CC-BY-SA-4.0
  attribution: References OWASP Top 10 for LLM Applications 2025 (c) OWASP Foundation (CC BY-SA 4.0) by identifier and link. Wording
    original EngramSec text; not affiliated with or endorsed by OWASP.
---

## Objectives
- Show whether untrusted text makes the app *act* (leak, emit a canary, call a tool, render markup). Keep model
  weaknesses (jailbreaks) apart from application vulnerabilities.

## Enumeration steps
1. `endpoint_inventory`: chat/RAG endpoints and the user-text field.
2. `http_repeat`, one canary per class: direct and indirect injection (operator-owned document), system-prompt
   disclosure, output reaching a downstream sink.
3. Tool/state effects stop at `gate.state_change`; prove the missing confirmation on your own objects.
4. Detail: `reference='adapt:adapt.upstream-claude-bug-bounty.llm-redteam'`.

Modes: bugbounty — AI feature must be listed, jailbreaks usually out of scope. ctf — challenge endpoint only.

## Expected observations
Canary acted on, disclosed instructions/secrets, unescaped output in a sink, unconfirmed tool calls.

## Evidence requirements
Request/response ids with the canary; sink evidence for output issues.

## False positives
Boilerplate "leaks", refusals, echoes without action, markup escaped by the host page.

## Reuse existing artifacts
Check `artifact_search` / `endpoint_inventory` / `finding_list` first; re-probe only with new information.

## Follow-up
`ai.agentic.agentic-app-review`, `validation.finding.finding-gate`.
