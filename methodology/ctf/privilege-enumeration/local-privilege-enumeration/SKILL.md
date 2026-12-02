---
id: ctf.privilege-enumeration.local-privilege-enumeration
name: Local privilege configuration enumeration
description: 'Enumerate (not exploit) privilege-relevant configuration: sudo rules, SUID/capabilities, writable
  service paths, scheduled tasks, stored credentials references.'
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: privilege-enumeration
target_types:
- host
risk_level: low
priority: 58
triggers:
  any:
  - skill_status:
      skill: ctf.linux.linux-host-enumeration
      in:
      - in_progress
      - completed
  - skill_status:
      skill: ctf.windows.windows-host-enumeration
      in:
      - in_progress
      - completed
prerequisites:
- when:
    manual: authorized interactive shell
  text: An interactive session on the target obtained within the engagement rules
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
  notes: Checklist of configuration to inspect only; exploitation is outside this toolkit.
mcp_tools:
- shell_send
- shell_read
- finding_add
- session_note
actions: []
follow_up:
- ctf.initial-recon.findings-tracking
sources:
- id: sudoers-manual
  title: sudoers(5) manual
  version: current
  url: https://www.sudo.ws/docs/man/sudoers.man/
- id: linux-capabilities
  title: capabilities(7) Linux manual page
  version: current
  url: https://man7.org/linux/man-pages/man7/capabilities.7.html
- id: ms-user-rights
  title: User Rights Assignment (Windows security policy settings)
  version: current
  url: https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/user-rights-assignment
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [finding.manage], optional: []}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Produce an evidence-backed list of privilege-relevant misconfigurations for review.

## Enumeration steps
1. Linux: `sudo -l` (may require the user's password), `find / -perm -4000 -type f 2>/dev/null`, `getcap -r / 2>/dev/null`, writable files referenced by root cron jobs or services.
2. Windows: `whoami /priv`, service binary paths and their ACLs (`sc qc`, `icacls`), `schtasks /query /fo LIST /v`, unattended-install/config files.
3. Record each candidate with `finding_add` (lead_priority high, verification candidate) and the command output.

## Expected observations
Unusual sudo rules, non-standard SUID/capability binaries, writable service paths, privileged tokens.

## Evidence requirements
The exact command output per observation (shell transcript reference).

## False positives
Default distribution SUID binaries; privileges that require interactive admin approval.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Track and verify via `ctf.initial-recon.findings-tracking`.
