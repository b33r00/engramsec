---
id: ctf.network.ssh-enumeration
name: SSH enumeration
description: SSH banner, algorithms, host keys and advertised authentication methods, without sending credentials.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: network
target_types:
- service:ssh
risk_level: low
priority: 70
triggers:
  service: ssh
prerequisites:
- when:
    service: ssh
  text: An open SSH service in the service inventory
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
mcp_tools:
- ssh_enum
- cve_enrich
- service_inventory
- artifact_read
actions:
- tool: ssh_enum
  args: host='{host}', port={port}
  why: read-only SSH enumeration of the discovered service
follow_up:
- ctf.linux.linux-host-enumeration
sources:
- id: rfc4253
  title: RFC 4253 SSH Transport Layer Protocol
  version: '2006'
  url: https://www.rfc-editor.org/rfc/rfc4253
- id: openssh-sshd-config
  title: OpenSSH sshd_config manual
  version: current
  url: https://man.openbsd.org/sshd_config
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [svc.ssh.enum, vuln.cve_candidates, evidence.manage], optional: [net.service_fingerprint, svc.inventory]}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1280, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
SSH banner, algorithms, host keys and advertised authentication methods, without sending credentials.

## Enumeration steps
1. `ssh_enum`: banner, KEX/cipher/MAC lists, host key fingerprints, auth methods (via 'none').
2. Note password authentication and weak algorithms as configuration observations.
3. Credentials are never guessed or sprayed; only use credentials obtained within scope.

## Expected observations
Version/OS hints in the banner, weak algorithms, password auth advertised.

## Evidence requirements
Enumeration evidence ids from `ssh_enum` (raw command output / protocol transcript) linked to the service record; observations stay candidates until reviewed.

## False positives
Distribution backports make version-based CVE matches unreliable.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Re-run `methodology_next`; findings feed `ctf.initial-recon.findings-tracking`.
