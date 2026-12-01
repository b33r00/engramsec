---
id: ctf.linux.linux-host-enumeration
name: Linux host enumeration
description: 'Local situational awareness on a Linux target after an authorized interactive session exists: identity,
  OS, services, network and stored configuration.'
version: 1.0.0
last_reviewed: '2026-11-30'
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
    manual: authorized interactive shell
  text: An interactive session on the target obtained within the engagement rules
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
  notes: 'Enumeration only: no exploitation, persistence or credential attacks.'
mcp_tools:
- shell_open
- shell_send
- shell_read
- session_note
- finding_add
actions:
- tool: shell_open
  args: label='{host}'
  why: persistent session for local enumeration commands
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
---

## Objectives
- Understand who you are, what runs on the host and how it is configured — before considering anything else. Enumeration only: no exploitation, persistence or credential attacks.

## Enumeration steps
1. Identity and OS: `id`, `uname -a`, `cat /etc/os-release`, `ps aux`, `ss -tlnp`, `ls -la /home /opt /srv`, `crontab -l`, `ls /etc/cron*`, `env`.
2. Note listening services only reachable locally, unusual processes, readable configuration and backup files.
3. Record facts with `session_note` and concrete issues with `finding_add` (candidate).

## Expected observations
OS/kernel version, user/groups, local services, scheduled jobs, readable configuration.

## Evidence requirements
Shell transcripts (redacted) and session notes; each issue references the command output it came from.

## False positives
Container/sandbox environments hiding the real host; stale configuration files no longer used.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Privilege-relevant configuration → `ctf.privilege-enumeration.local-privilege-enumeration`.
