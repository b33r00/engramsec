---
name: bugbounty-recon
description: >-
  Use in bug-bounty mode for scope-first reconnaissance: reviewing program scope, discovering in-scope assets (subdomains, hosts, HTTP services) and deciding what to look at next — "start recon on example.com", "what's in scope", "enumerate subdomains". Do NOT use in CTF mode (use ctf-investigator) or for deep testing of a single app/API (use web-enumeration / api-security).
---

# Bug-bounty recon

**Start:** `skill_context('bugbounty-recon')`. If it reports `scope_missing`, stop and get a scope file loaded (engagement-manager) — everything fails closed without it.

## Context needed
bugbounty-mode engagement with an imported scope policy (`scope_summary()` shows rules, exclusions, rate limits).

## Workflow
1. `methodology_show('bugbounty.reconnaissance.scope-review')` once; respect exclusions, path/port restrictions and per-target rate limits.
2. **Reuse first:** `artifact_list(type='dns_records')`, `artifact_search('<domain>')` before new discovery.
3. Passive discovery: `subdomain_enum(domain)`; resolve with `dns_resolve`. Discovered names are NOT authorized — `scope_check(host)` decides.
4. Probe only in-scope hosts: `http_probe(url)`; then hand off to web-enumeration / api-security.
5. Follow `methodology_next()`; mark progress with `methodology_mark`.
6. Program scope from HackerOne/Bugcrowd: `platform(action='scope_import', ...)` writes an INACTIVE candidate file → review → `scope_validate` → `session_start(scope_file=...)`. Optional adapters (`adapter_run`): subfinder needs `approve=True` (third-party sources); naabu is gated in bug bounty.

## Tools
`scope_summary` `scope_check` `subdomain_enum` `dns_lookup` `dns_resolve` `http_probe` `artifact_search` `methodology_next|show|mark`

## Interpreting results
`scope_status` labels in results are informational; the central gate decides every request. Redirects/CNAMEs never expand scope. A `scope_anomaly` output flag means requests were blocked — do not work around it.

## Evidence to keep
Stored automatically per request; keep program rules referenced via the scope file hash.

## Stop / ask
Ask before touching anything `unscoped`, wildcard apexes not explicitly listed, or third-party infrastructure. No WAF evasion, no automated exploitation. Stop and ask the user before anything outside read-only enumeration, any target not confirmed in scope, or any credentialed action they have not explicitly authorized. Never spray, brute force, crack, relay, exploit or evade.
