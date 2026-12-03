---
id: web3.contract.smart-contract-review
schema_version: 2
name: Smart contract and token security review
description: Static review of in-scope smart contracts and tokens (access control, accounting, oracles, reentrancy,
  signatures, upgradeability, token privileges); local-fixture proofs only, never public-chain transactions.
version: 1.0.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
- bugbounty
category: web3
target_types:
- source:contract
risk_level: low
priority: 40
triggers:
  findings:
    title_contains: contract
negative_triggers:
  not:
    findings:
      title_contains: contract
prerequisites:
- when:
    manual: contract source/addresses in scope
  text: In-scope contracts and a local test environment for any proof
scope_requirements:
  requires_defined_scope: true
  targets_must_be_in_scope: true
  notes: Never sign or broadcast; read-only chain queries and local forks/fixtures only.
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
  - id: source
    kind: manual
    text: Verified source, proxy/implementation pairs, privileged roles
  - id: classes
    kind: manual
    text: DeFi bug classes reviewed per function family
    depends_on:
    - source
  - id: token
    kind: manual
    text: Token privileges - mint, blacklist, fees, LP, authorities
    depends_on:
    - source
  - id: record
    kind: tool
    text: Record candidates with local-test evidence
    tool: finding_add
    depends_on:
    - classes
completion:
  nodes:
  - source
  - classes
  - record
stop_conditions:
- a proof would sign/broadcast a transaction or call a deployed contract's state-changing function
escalation:
- funds at immediate risk -> core.engagement.ethical-escalation
risk_gates:
- gate.onchain_transaction
context_budget:
  skill_bytes: 2000
  reference_bytes: 16000
  load: on_demand
follow_up:
- validation.finding.finding-gate
sources:
- id: owasp-sc-top10
  title: OWASP Smart Contract Top 10
  version: '2025'
  url: https://owasp.org/www-project-smart-contract-top-10/
provenance:
- source: engramsec
  decision: ORIGINAL
  note: host for adapted web3-audit / meme-coin-audit references
license:
  spdx: CC-BY-SA-4.0
  attribution: Cites OWASP Smart Contract Top 10 2025 (c) OWASP Foundation (CC BY-NC-SA 4.0) by title and link
    only; none of its text is reproduced. Wording original EngramSec text; not affiliated with or endorsed by OWASP.
---

## Objectives
- Find the privileged or inconsistent path that moves value or control; prove it in a local fixture. Keep static
  analysis, code review, local testing and live-chain reading distinct in the evidence.

## Enumeration steps
1. Collect verified source, proxy/implementation addresses and roles (`evidence_capture`).
2. DeFi: sibling-function modifiers, existence-vs-ownership, accounting desync, boundaries, oracle staleness/TWAP,
   vault rounding, reentrancy, nonce/chainId, initializers.
3. Tokens: mint paths, transfer restrictions, fee setters, LP/authority control, upgradeability, fake renounce.
4. Proofs in a local test/fork; on-chain state via read-only RPC. Signing/broadcasting is unsupported.
5. Detail: `reference='adapt:adapt.upstream-claude-bug-bounty.web3-audit'` or `...meme-coin-audit`.

Modes: bugbounty — program assets, chains and PoC rules decide (fork-only PoCs). ctf — the challenge's local chain.

## Expected observations
Ungated privileged functions, unsynchronised state, unsafe prices, replayable signatures, retained authorities.

## Evidence requirements
File/line + commit, the local test and output; on-chain reads with block number.

## False positives
Admin powers behind timelock/multisig; revoked authorities; guarded paths.

## Reuse existing artifacts
Check `artifact_search` / `finding_list` first and read earlier evidence with `artifact_read`.

## Follow-up
`validation.finding.finding-gate`.
