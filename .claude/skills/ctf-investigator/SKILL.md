---
name: ctf-investigator
description: >-
  Use for an authorized CTF or lab box (local lab, own machine, HTB-style target in ctf mode) when deciding the overall next investigation step — "what next on this box", "enumerate 10.10.10.5", "we have a shell, enumerate the host". Do NOT use in bug-bounty mode (use bugbounty-recon) or for a single known service/web app (use network-enumeration / web-enumeration).
---

# CTF investigator

**Start:** `skill_context('ctf-investigator')` — returns mode-filtered methodology ids, the next methodology steps and existing scan artifacts to reuse.

## Context needed
An active ctf-mode engagement (`engagement-manager` if not).

## Workflow
1. **Reuse first:** if `reuse_first` lists scans, read them (`artifact_search`, `artifact_read`) instead of scanning again; repeated identical scans are served from the scan cache anyway.
2. No services known → `scan_quick(target)`, then `scan_tcp` for full ports if needed.
3. Follow `methodology_next()` (or `methodology_next(tree='tree.initial-recon')`) — it explains each branch.
4. Hand off by signal: services → network-enumeration; HTTP → web-enumeration; LDAP/Kerberos → active-directory; candidate findings → finding-validation.
5. With user-supplied SSH credentials: `ssh_enum` (confirm the host key), then `ssh_authenticated_enum(profile='basic')` per `methodology_show('ctf.linux.linux-host-enumeration')` — read-only only.
6. Record progress: `methodology_mark(id, status)`; hypotheses via `hypothesis_add`.

## Tools
`scan_quick` `scan_tcp` `scan_udp` `nmap_scan` `service_inventory` `methodology_next|show|mark` `artifact_search` `ssh_authenticated_enum` `finding_add`

## Interpreting results
Scanner hits are observations (`candidate`), never vulnerabilities. Check `output_flags` (wildcards, soft-404, truncated output) before trusting a result.

## Evidence to keep
Every run is stored as immutable evidence + trace automatically; link findings with `finding_add(..., evidence_ids=[...])`.

## Stop / ask
Stop and ask the user before anything outside read-only enumeration, any target not confirmed in scope, or any credentialed action they have not explicitly authorized. Never spray, brute force, crack, relay, exploit or evade. Flags/answers from external platforms are never ingested into methodology.
