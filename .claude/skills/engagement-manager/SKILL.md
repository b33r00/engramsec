---
name: engagement-manager
description: >-
  Use when starting, resuming or switching a pentest engagement, setting or checking scope, or recording hypotheses and checkpoints — "start an engagement on 10.10.10.5", "continue where we left off", "load the bug bounty scope", "what have we done so far". Do NOT use for running scans or enumeration itself (use ctf-investigator, bugbounty-recon or a service/web skill).
---

# Engagement manager

**Start:** call `skill_context('engagement-manager')`. It reports the mode, scope status and what the engagement state suggests.

## Context needed
Engagement name and target; for bug bounty, a scope file (YAML). The mode is `ctf` or `bugbounty`.

## Workflow
0. V2: `methodology_route(action='capabilities')` lists capabilities and approval/unsupported gates for this mode.
1. **New:** `session_start(engagement, target[, scope_file])`. Bug bounty without scope fails closed — import one with `scope_validate(path)` then `session_start(..., scope_file=path)`.
2. **Resume:** `engagement_resume()` — loads the < 4 KB checkpoint, verifies identity + scope hash, lists open hypotheses, relevant artifacts and next steps. It executes nothing. Heed `scope_check.match=false`.
3. **Orient:** `engagement_summary()`; drill down only via ids (`finding_show`, `artifact_metadata`, `hypothesis_list`).
4. **Track reasoning:** `hypothesis_add` / `hypothesis_update` (status `supported` needs supporting evidence ids).
5. **Pick the next skill:** `skill_suggest()` ranks skills from the real engagement state.
6. Before ending: `checkpoint_create(reason='completion')`.

## Tools
`session_start` `engagement_resume` `engagement_summary` `checkpoint_read` `checkpoint_create` `hypothesis_add|update|list` `scope_validate|show|check|summary` `skill_suggest` `metrics_summary`

## Interpreting results
`scope_check` decisions are authoritative; `unscoped`/`excluded` means do not touch. Checkpoint `omitted` counts mean data lives in its store — fetch selectively.

## Evidence to keep
Scope file (stored immutably with SHA-256), hypotheses with evidence refs, checkpoints.

## Stop / ask
Ask when scope is missing, ambiguous or changed (`scope_changed`). Never authorize discovered hosts yourself. Stop and ask the user before anything outside read-only enumeration, any target not confirmed in scope, or any credentialed action they have not explicitly authorized. Never spray, brute force, crack, relay, exploit or evade.
