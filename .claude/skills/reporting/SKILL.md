---
name: reporting
description: >-
  Use when verified findings must be documented — "write up the findings", "prepare the report", "summarise what we proved", "document finding fnd-…". Do NOT use for unverified candidates (finding-validation first) or for discovery.
---

# Reporting

**Start:** `skill_context('reporting')` — verified findings and the documentation methodology (`bugbounty.reporting.finding-documentation` or `ctf.initial-recon.findings-tracking`, plus `tree.finding-documentation`).

## Context needed
Findings with `verification_status='verified'` and evidence ids.

## Workflow
0. V2: `platform(action='report_draft', finding_id=..., platform=...)` — verified findings only, local draft, never submitted.
1. `finding_list(verification_status='verified')`; `finding_show(id)` per finding.
2. `methodology_show('<documentation id>')` once for the structure (title, impact, reproduction, evidence, remediation).
3. Pull exact proof: `finding_capsule(id)` (sanitized steps + evidence hashes) and selective `artifact_read` excerpts — quote only what supports the claim.
4. Severity with a stated basis (CVSS 4.0 vector if used); do not inflate.
5. `engagement_summary()` for the executive overview; `checkpoint_create(reason='completion')` when done.

## Interpreting results
Only verified findings go into the report; candidates may be listed as "not confirmed" with reasons. Keep evidence references (ids/hashes) so every statement is traceable.

## Evidence to keep
Capsules and referenced evidence ids; redact secrets (reads already are). Everything stays local unless the user exports it.

## Stop / ask
Do not submit reports to any platform or external service yourself. Stop and ask the user before anything outside read-only enumeration, any target not confirmed in scope, or any credentialed action they have not explicitly authorized. Never spray, brute force, crack, relay, exploit or evade.
