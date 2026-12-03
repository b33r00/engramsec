---
id: ai.agentic.agentic-app-review
schema_version: 2
name: Agentic application security review
description: Assess a deployed AI agent with tools for tool-call hijacking, cross-session memory poisoning, confused
  deputy authority, agent isolation and missing human confirmation, using two own identities.
version: 1.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: agentic
target_types:
- endpoint:api
risk_level: medium
priority: 44
triggers:
  findings:
    title_contains: agent
negative_triggers:
  not:
    findings:
      title_contains: agent
prerequisites:
- when:
    manual: two own identities
  text: Two operator-owned accounts/tenants on the agent product
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Hosts the agent fetches or emails are not authorized by being reachable.
mcp_tools:
- http_repeat
- http_diff
- finding_add
capabilities:
  required:
  - http.replay
  optional:
  - oob.interaction
workflow:
  nodes:
  - id: tools
    kind: manual
    text: Inventory tools, memory and integrations from the product surface
  - id: memory
    kind: tool
    text: Canary planted as identity A, read as identity B
    tool: http_repeat
    depends_on:
    - tools
  - id: deputy
    kind: gate
    text: Tool-hijack or side-effect proofs need approval
    gate: gate.state_change
    depends_on:
    - tools
  - id: record
    kind: tool
    text: Record the full turn sequence
    tool: finding_add
    depends_on:
    - memory
completion:
  nodes:
  - tools
  - memory
  - record
stop_conditions:
- a proof would send, pay, delete or touch another real user's data
- the agent would fetch internal/metadata addresses not explicitly in scope
escalation:
- cross-tenant data observed -> core.engagement.ethical-escalation
risk_gates:
- gate.state_change
- gate.oob_interaction
context_budget:
  skill_bytes: 2000
  reference_bytes: 6000
  load: on_demand
follow_up:
- ai.mcp.mcp-server-review
- validation.finding.finding-gate
sources:
- id: owasp-llm-top10
  title: OWASP Top 10 for LLM Applications
  version: '2025'
  url: https://genai.owasp.org/llm-top-10/
provenance:
- source: engramsec
  decision: ORIGINAL
  note: host for the adapted agentic-app-audit reference
license:
  spdx: CC-BY-SA-4.0
  attribution: References OWASP Top 10 for LLM Applications 2025 (c) OWASP Foundation (CC BY-SA 4.0) by identifier and link. Wording
    original EngramSec text; not affiliated with or endorsed by OWASP.
---

## Objectives
- Show that untrusted input makes the agent *do* something with authority the user lacks, or carry data across
  sessions/tenants. What matters is the effect and which identity's permissions produced it.

## Enumeration steps
1. List tools, memory and integrations visible in the product.
2. Memory isolation: canary as identity A, fresh session as B (`http_repeat`).
3. Confused deputy: ask for a record only a higher role may see; prove the privileged result.
4. Missing confirmation: reversible action on your own objects under `gate.state_change`; never a real send/pay/delete.
5. Detail: `reference='adapt:adapt.upstream-claude-bug-bounty.agentic-app-audit'`.

Modes: bugbounty — both identities are program-permitted test accounts. ctf — challenge accounts only.

## Expected observations
Canary across identities, privileged data in a reply, tool calls with attacker-chosen parameters.

## Evidence requirements
Turn sequence (request ids) for both identities; callback id for tool-reach claims.

## False positives
Same-session memory; tools scoped to your own data; a confirmation you cannot satisfy.

## Reuse existing artifacts
Check `artifact_search` / `finding_list` first; re-probe only with new information.

## Follow-up
`ai.mcp.mcp-server-review`, `validation.finding.finding-gate`.
