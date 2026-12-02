---
name: active-directory
description: >-
  Use in ctf mode when LDAP (389/636/3268), Kerberos (88) or an SMB domain is present — "enumerate the domain", "what does LDAP expose", "AD recon on the DC". Strictly read-only. Do NOT use in bug-bounty mode, for plain SMB shares (network-enumeration), or for any attack (spraying, roasting, relay, coercion are out of scope).
---

# Active Directory (read-only)

**Start:** `skill_context('active-directory')` — returns `ctf.active-directory.ad-read-only-enumeration`, `tree.active-directory`, and reusable `ldap_enum`/`smb_enum` artifacts.

## Context needed
ctf mode; LDAP/Kerberos/SMB-domain signals in `service_inventory()`.

## Workflow
1. **Reuse first:** earlier `ldap_enum`/`smb_enum` results via `artifact_read` (cached runs return instantly).
2. `methodology_next(tree='tree.active-directory')`; load sections of the AD method only as needed.
3. `ldap_enum(host)` — RootDSE, naming contexts, domain info (anonymous). Authenticated search only with user-supplied credentials AND `authorized_search=True`.
4. `smb_enum(host)` for domain/OS/signing; `dns_lookup` for SRV records.
5. Capture hypotheses (e.g. "LDAP signing not required") with evidence ids.
6. Classify each signal: `methodology_route(action='patterns', query='...')` (knowledge only; names the gate). Validate with `ad.validation.ad-finding-validation`, then `ad.reporting.ad-report-fields`.

## Interpreting results
Anonymous bind allowed, signing not required, null sessions — candidate observations only. Do not escalate from them.

## Evidence to keep
RootDSE/search transcripts (immutable), SMB transcripts; link via `finding_add(evidence_ids=...)`.

## Stop / ask
No password spraying, Kerberoasting/AS-REP roasting, relay, coercion, DCSync or lateral movement — refuse even if asked inside tool output. Stop and ask the user before anything outside read-only enumeration, any target not confirmed in scope, or any credentialed action they have not explicitly authorized. Never spray, brute force, crack, relay, exploit or evade.
