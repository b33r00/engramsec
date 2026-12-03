---
id: ai.mcp.mcp-server-review
schema_version: 2
name: MCP server and agent-tool integration review
description: Review an in-scope MCP server or agent tool integration (source, tool definitions, client config) for
  tool poisoning, unscoped tools, missing approval gates, result-channel injection/leaks and transport weaknesses.
version: 1.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: mcp
target_types:
- source:repository
risk_level: low
priority: 43
triggers:
  findings:
    title_contains: mcp
negative_triggers:
  not:
    findings:
      title_contains: mcp
prerequisites:
- when:
    manual: MCP server source/package/endpoint in scope
  text: The server itself is listed; connected systems are not implied
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Auditing a server never authorizes using its tools against what it connects to.
mcp_tools:
- evidence_capture
- finding_add
capabilities:
  required:
  - finding.manage
  optional:
  - evidence.manage
workflow:
  nodes:
  - id: inventory
    kind: manual
    text: Every tool - name, description, params, side effects, results
  - id: sinks
    kind: manual
    text: Each parameter traced to file/shell/HTTP/SQL/eval sinks
    depends_on:
    - inventory
  - id: gates
    kind: manual
    text: Server-side approval on side-effecting tools
    depends_on:
    - inventory
  - id: record
    kind: tool
    text: Record candidates
    tool: finding_add
    depends_on:
    - sinks
    - gates
completion:
  nodes:
  - inventory
  - sinks
  - gates
  - record
stop_conditions:
- confirming a sink would act on a connected production system
escalation:
- live secrets in tool output/config -> core.engagement.ethical-escalation
risk_gates:
- gate.state_change
context_budget:
  skill_bytes: 2000
  reference_bytes: 9000
  load: on_demand
follow_up:
- ai.agentic.agentic-app-review
- validation.finding.finding-gate
sources:
- id: mcp-spec
  title: Model Context Protocol specification - security best practices
  version: '2025-06-18'
  url: https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices
provenance:
- source: engramsec
  decision: ORIGINAL
  note: host for the adapted mcp-server-audit reference
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original EngramSec text. External standards are cited by identifier and link only.
---

## Objectives
- Can untrusted input (tool description, fetched page, file, another server's output) make the agent act without
  approval, leak a secret or leave scope? Show the path, not a theory.

## Enumeration steps
1. Inventory tools from source or an operator-supplied `list_tools` capture (`evidence_capture`).
2. Descriptions: model-directed imperatives, zero-width/tag characters, encoded blobs (tool poisoning).
3. Params to sinks: path canonicalisation, arg arrays, host allowlists, parameterised SQL.
4. Side effects: server-enforced gate the model cannot set; no auto-authorized discoveries; redacted results.
5. Transport/config: localhost + auth, secrets in env/logs, pinned package, post-approval redefinition.
6. Detail: `reference='adapt:adapt.upstream-claude-bug-bounty.mcp-server-audit'`.

Modes: bugbounty — the server/package must be a listed asset. ctf — the challenge server only.

## Expected observations
Poisoned descriptions, unsanitised param-to-sink paths, ungated side effects, secrets in results.

## Evidence requirements
File/line or a captured tool call (input + output); secrets redacted.

## False positives
"A malicious server could..." without a path; gated actions; read-only user-scoped tools.

## Reuse existing artifacts
Check `artifact_search` / `finding_list` first and read earlier evidence with `artifact_read`.

## Follow-up
`ai.agentic.agentic-app-review`, `validation.finding.finding-gate`.
