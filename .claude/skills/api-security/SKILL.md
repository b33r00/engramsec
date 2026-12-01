---
name: api-security
description: >-
  Use when API endpoints (/api, /v1, GraphQL, JSON), authentication endpoints or JWTs are present — "test this API", "analyse this JWT", "check authorization on /api/users/{id}", "compare responses for two users". Do NOT use for discovering the web surface (web-enumeration) or for final write-ups (reporting).
---

# API security

**Start:** `skill_context('api-security')`. In bug-bounty mode it returns the OWASP API Top 10 / authn / authz methodology ids; in ctf mode it returns only trees/tools (those methods are bug-bounty scoped).

## Context needed
API/auth endpoints in `endpoint_inventory(path_contains='/api')`, or JWT-bearing artifacts. Authorized test accounts only if the user supplied them.

## Workflow
1. **Reuse first:** `artifact_search('jwt')`, `artifact_list(type='jwt_analysis')`, `endpoint_inventory(param=...)`.
2. `methodology_next(tree='tree.api-testing')`; then `methodology_show('bugbounty.api.api-security-review', reference='api-top10-map.md')` only for the category you are on.
3. JWTs: `jwt_analyze(evidence_id=...)` (offline structure/alg/claims; no forging, no cracking).
4. Authorization: replay with `http_repeat` using the user's own accounts, compare with `http_diff` (differential testing reference: `methodology_show('bugbounty.authorization.authorization-testing', reference='differential-testing.md')`).
5. Record a hypothesis per suspected issue (`hypothesis_add`) before testing it.

## Interpreting results
A diff verdict or JWT weakness is a candidate until reproduced with evidence; `alg=none` acceptance must be demonstrated, not inferred.

## Evidence to keep
Both responses of every comparison (stored by `http_diff`), the analysed token reference (redacted), the exact request.

## Stop / ask
Only accounts/tokens the user owns; no credential stuffing, no token forging or cracking, no mass enumeration of other users' data. Stop and ask the user before anything outside read-only enumeration, any target not confirmed in scope, or any credentialed action they have not explicitly authorized. Never spray, brute force, crack, relay, exploit or evade.
