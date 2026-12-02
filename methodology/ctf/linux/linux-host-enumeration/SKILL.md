---
id: ctf.linux.linux-host-enumeration
name: Linux host enumeration
description: 'Read-only situational awareness on a Linux target with operator-supplied SSH credentials: identity,
  OS, kernel, shell, sudo listing (non-interactive) and the user''s own home structure.'
version: 1.2.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: linux
target_types:
- host:linux
risk_level: low
priority: 60
triggers:
  os_hint: linux
prerequisites:
- when:
    manual: operator-supplied SSH credentials and a confirmed host key fingerprint
  text: Credentials supplied by the operator for this engagement and the ssh_enum host key confirmed
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
  notes: 'Enumeration only: no exploitation, persistence or credential attacks.'
mcp_tools:
- ssh_authenticated_enum
- ssh_enum
- session_note
- finding_add
actions:
- tool: ssh_authenticated_enum
  args: host='{host}', port={port}, username='<supplied>', host_key_fingerprint='<confirmed from ssh_enum>',
    password_file='<0600 file>', profile='basic'
  why: fixed read-only check catalog over SSH (scope-gated, strict host key, no free-form commands)
follow_up:
- ctf.privilege-enumeration.local-privilege-enumeration
sources:
- id: mitre-attack-discovery
  title: MITRE ATT&CK Enterprise — Discovery (TA0007)
  version: v16
  url: https://attack.mitre.org/tactics/TA0007/
- id: nist-sp-800-115
  title: NIST SP 800-115 Technical Guide to Information Security Testing and Assessment
  version: '2008'
  url: https://csrc.nist.gov/pubs/sp/800/115/final
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [host.linux.authenticated_enum, svc.ssh.enum, finding.manage], optional: []}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1536, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Understand who you are, what runs on the host and how it is configured — before considering anything else. Enumeration only: no exploitation, persistence or credential attacks.

## Enumeration steps
1. Confirm the host key: run `ssh_enum`, confirm the SHA256 fingerprint with the operator.
2. `ssh_authenticated_enum(profile='basic')`: whoami, id, groups, hostname, uname, os-release, cwd, shell, passwd entry, uptime, `sudo -n -l` (never sends a password). Add `home`/`system` profiles only when useful.
3. Stay in your own account: never read other users' files, `/etc/shadow`, private keys or credential stores.
4. Record facts with `session_note`; concrete issues with `finding_add` (candidate) citing the run's evidence id.

## Expected observations
User/groups, OS/kernel version, login shell, sudo policy (non-interactive), own home layout.

## Evidence requirements
The adapter's redacted transcript (immutable evidence) and the run id; each issue references it.

## False positives
Container/sandbox environments hiding the real host; stale configuration files no longer used.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Privilege-relevant configuration → `ctf.privilege-enumeration.local-privilege-enumeration`.
