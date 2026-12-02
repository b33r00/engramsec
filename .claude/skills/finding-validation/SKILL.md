---
name: finding-validation
description: >-
  Use when candidate/unverified findings or open output flags exist and need confirmation or rejection — "is this real", "verify the finding", "double-check this scanner hit", "false positive?". Do NOT use to discover new attack surface (use the enumeration skills) or to write the final report (reporting).
---

# Finding validation

**Start:** `skill_context('finding-validation')` — lists candidate findings, `tree.vulnerability-verification` and open output flags.

## Context needed
Candidate findings (`finding_list(verification_status='candidate')`) with evidence ids.

## Workflow
0. V2: `methodology_route(action='workflow', skill_id='validation.finding.finding-gate')` gives the gate checklist state.
1. For each candidate: `finding_show(id)` → `artifact_related(id)` to see the producing run, evidence and endpoints — no history replay needed.
2. `methodology_next(tree='tree.vulnerability-verification')` for the verification approach.
3. Check output quality first: `output_flags_list(requires_review=true)`; soft-404/wildcard flags often explain a hit. Record decisions with `output_flag_review(id, 'false_positive', note)`.
4. Re-check safely: `finding_verify(id)` (enumeration-safe re-run) or `http_repeat`/`http_diff` for web evidence.
5. Decide explicitly: `finding_update(id, verification_status='verified'|'false_positive', note=...)`; update linked hypotheses.

## Interpreting results
Scanner output alone never verifies a vulnerability. Verified needs reproducible evidence you can point to (evidence ids, capsule).

## Evidence to keep
`finding_capsule(id)` — sanitized reproduction + evidence hashes. `artifact_read` refuses evidence whose integrity check fails; report that instead of overriding.

## Stop / ask
If verification would require exploitation or a non-enumeration action, stop and ask; record the finding as candidate with the reason. Stop and ask the user before anything outside read-only enumeration, any target not confirmed in scope, or any credentialed action they have not explicitly authorized. Never spray, brute force, crack, relay, exploit or evade.
