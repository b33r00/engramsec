---
name: network-enumeration
description: >-
  Use in ctf mode when open non-web services are known (SMB 139/445, FTP 21, SSH 22, SMTP 25/465/587, SNMP 161/udp, RDP 3389, DNS 53) or no services are known yet — "enumerate SMB", "what's on port 21", "check the SSH server". Read-only. Do NOT use for HTTP/web (web-enumeration), LDAP/Kerberos/domain work (active-directory) or bug-bounty mode.
---

# Network service enumeration (read-only)

**Start:** `skill_context('network-enumeration')` — lists the service signals, matching methodology steps (with `suggested_call`) and per-tool artifacts/cached runs.

## Context needed
Open services in `service_inventory()` (from `scan_quick`/`scan_tcp`); ctf mode.

## Workflow
1. **Reuse first:** if `reuse_first` shows earlier `<svc>_enum` runs, read them (`artifact_read(id)`); a repeat call returns the cached result unless `force=True`.
2. Use `methodology_next(tree='tree.network-services')` to pick the service, then load only that method: e.g. `methodology_show('ctf.network.smb-enumeration')` (section-level reads are fine).
3. Run the matching enumerator: `smb_enum` `ftp_enum` `ssh_enum` `smtp_enum` `snmp_enum` (explicit community only) `rdp_enum`; `dns_zone_transfer` for DNS.
4. Version leads: `cve_enrich(service_id)` — CVE matches are unverified hints.
5. `methodology_mark(id, 'done'|'in_progress', note=...)`.

## Interpreting results
Enumerators return candidate observations (anonymous read, weak signing, cleartext auth, version disclosure). Nothing is verified automatically; credentials are only used if the user supplied them.

## Evidence to keep
Raw transcripts are immutable evidence; observations link to them. Use `finding_add/update` with evidence ids for anything worth reporting.

## Stop / ask
No password guessing, no write tests on shares, no relay. Stop and ask the user before anything outside read-only enumeration, any target not confirmed in scope, or any credentialed action they have not explicitly authorized. Never spray, brute force, crack, relay, exploit or evade.
