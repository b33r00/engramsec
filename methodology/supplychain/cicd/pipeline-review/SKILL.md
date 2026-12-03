---
id: supplychain.cicd.pipeline-review
schema_version: 2
name: CI/CD pipeline security review
description: Static review of in-scope CI/CD configuration (workflows, runners, permissions, OIDC trust, dependencies)
  for injection, trust-boundary, secret-exposure and supply-chain weaknesses, without triggering pipelines.
version: 1.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: cicd
target_types:
- source:repository
risk_level: low
priority: 42
triggers:
  findings:
    title_contains: workflow
negative_triggers:
  not:
    findings:
      title_contains: workflow
prerequisites:
- when:
    manual: repository / pipeline configuration in scope
  text: Public repos listed in scope; private repos or build infrastructure only if explicitly listed
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Reading public config is passive; PRs or workflow runs change state.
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
  - id: config
    kind: manual
    text: Workflows, runner labels, permissions, dependency manifests
  - id: injection
    kind: manual
    text: Untrusted event context in run blocks; pull_request_target + PR checkout
    depends_on:
    - config
  - id: trust
    kind: manual
    text: Token scope, fork-reachable runners, OIDC conditions, unpinned actions
    depends_on:
    - config
  - id: trigger
    kind: gate
    text: Any PR, run or publish is a state change
    gate: gate.state_change
    depends_on:
    - injection
  - id: record
    kind: tool
    text: Record candidates
    tool: finding_add
    depends_on:
    - injection
    - trust
completion:
  nodes:
  - config
  - injection
  - trust
  - record
stop_conditions:
- confirmation would run code on build infrastructure, read real secrets or publish a package
escalation:
- a live secret in logs or history -> core.engagement.ethical-escalation
risk_gates:
- gate.state_change
context_budget:
  skill_bytes: 2000
  reference_bytes: 12000
  load: on_demand
follow_up:
- validation.finding.finding-gate
sources:
- id: owasp-cicd-top10
  title: OWASP Top 10 CI/CD Security Risks
  version: '2022'
  url: https://owasp.org/www-project-top-10-ci-cd-security-risks/
provenance:
- source: engramsec
  decision: ORIGINAL
  note: host for the adapted cicd-security reference
license:
  spdx: CC-BY-SA-4.0
  attribution: References OWASP Top 10 CI/CD Security Risks (c) OWASP Foundation (CC BY-SA 4.0) by identifier and link. Wording
    original EngramSec text; not affiliated with or endorsed by OWASP.
---

## Objectives
- From configuration alone: where untrusted input meets a privileged job, which secrets/tokens a job holds, and
  which third-party code it trusts.

## Enumeration steps
1. Collect CI configs, runner labels and dependency manifests (`evidence_capture`).
2. Injection: event-context interpolation in `run:`; `pull_request_target` checking out the PR head.
3. Trust: `permissions:` breadth, `self-hosted` runners reachable from forks, OIDC subject conditions,
   tag-pinned actions, artifacts consumed without integrity checks.
4. Dependencies: internal names resolvable on public registries — identify only, never publish.
5. Detail: `reference='adapt:adapt.upstream-claude-bug-bounty.cicd-security'`.

Modes: bugbounty — a PR that proves injection needs explicit program permission and a benign marker. ctf — the
challenge repo/runner only.

## Expected observations
Injectable contexts, broad tokens, fork-reachable privileged jobs, unpinned dependencies.

## Evidence requirements
File + line + commit per condition; secret values never recorded.

## False positives
Context passed via `env:`; secret-less jobs; fork-unreachable runners; branch-pinned trust.

## Reuse existing artifacts
Check `artifact_search` / `finding_list` first and read earlier evidence with `artifact_read`.

## Follow-up
`validation.finding.finding-gate`.
