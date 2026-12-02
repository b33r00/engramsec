---
name: web-enumeration
description: >-
  Use when an HTTP(S) service or web endpoints exist and the web surface needs mapping — "enumerate the website", "find directories", "crawl the app", "check vhosts", "what's on port 8080". Works in ctf and bugbounty mode. Do NOT use for API/JWT/authz behaviour (api-security) or verifying a specific finding (finding-validation).
---

# Web enumeration

**Start:** `skill_context('web-enumeration')` — mode-filtered methodology (CTF: `ctf.web.*`; bug bounty: `bugbounty.web.*`), next steps and reusable web artifacts.

## Context needed
HTTP services (`service_inventory`, `http_probe`) or endpoints (`endpoint_inventory`). In bug bounty, scope must cover the host/path.

## Workflow
1. **Reuse first:** `artifact_list(type='web_directory_scan')`, `artifact_search('<host> /admin')`, `endpoint_inventory(host=...)`. Identical scans are served from cache unless `force=True`.
2. `methodology_next(tree='tree.web-enumeration')` → choose the branch; load one method with `methodology_show(id)`.
3. Map: `http_probe` → `sitemap_build` (crawl + robots/sitemaps) → `web_dir_scan` (wordlist is scope-filtered) → `vhost_enum` (CTF names / in-scope names) → `screenshot_capture` if useful.
4. Compare responses with `http_repeat` / `http_diff` rather than re-scanning.
   Wordlists: `wordlist_catalog(action='select', profile=...)` explains the pick; pass `wordlist_profile` (small|medium|large|api|technology:<tech>) to `web_dir_scan`/`ffuf_fuzz`. Optional engines: `adapter_run('status')` → `adapter_run('httpx'|'katana', [urls])`.
5. API or JWT signals → api-security.

## Interpreting results
Check `output_flags`: `wildcard_response`, `fake_404`, `repeated_identical`, `unusual_http` (429/403) mean results need review. Directory hits are candidates; `sensitive` names are leads, not findings.

## Evidence to keep
Requests/responses are stored sanitized; screenshots as assets. Link real issues via `finding_add(evidence_ids=...)`.

## Stop / ask
No WAF evasion, no payload fuzzing beyond discovery, respect rate limits. Stop and ask the user before anything outside read-only enumeration, any target not confirmed in scope, or any credentialed action they have not explicitly authorized. Never spray, brute force, crack, relay, exploit or evade.
