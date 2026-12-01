# Reference study: scope matching (for Step 1 — bug-bounty scope file)

_Date: 2026-11-30. Read-only study; nothing copied. Our implementation (`scope.py`) is independent._

## Studied components

| Repository (license as found) | File | Functions studied |
|---|---|---|
| pentest-skills (MIT, LICENSE not in snapshot) | `hooks/pentest-scope-guardrail.py` | `split_host_port`, `host_matches_asset`, `url_matches_asset`, `_match_any`, `classify` |
| pentest-ai (MIT, `pyproject.toml`) | `engine/scope.py` | `ScopeEnforcer._parse_target`, `check`, `allows_name`, `_is_allowed`, `_is_excluded` |
| pentest-ai (MIT, `pyproject.toml`) | `engine/bounty/scope_import.py` | `_norm`, platform importers (structure only) |

## What they do well (concepts adopted)
- **Exclusions are evaluated before inclusions** (pentest-ai). We do the same, and we also apply exclusions under the most conservative interpretation of the path.
- **Tri-state port result** (pentest-skills `PORT_UNKNOWN`). We return per-rule port restrictions with the decision. Callers that know the port pass it; callers that run port-range scans have the restrictions applied (nmap `-p` / `--exclude-ports`). Callers that cannot honour them are denied.
- **A name decision before any DNS resolution** (pentest-ai `allows_name`). Our policy never resolves names at all.
- **Typed assets with per-asset port** (pentest-skills). We add per-asset rate limits, concurrency and restrictions.

## Pitfalls observed (deliberately avoided)
1. **URL prefix confusion.** `url.startswith(value)` makes `https://app.example.com/api` match `/api-internal` and `/apiv2`, and lets `https://app.example.com` match `https://app.example.com.evil.net/`. **Ours:** scheme, host and port are compared as parsed components. Paths are matched on **segment boundaries** after normalization (percent-decoding of unreserved characters, `.`, `/`, `\`, dot-segment resolution, duplicate-slash collapse).
2. **Implicit subdomain authorization.** In both repos a bare domain authorizes all subdomains (`endswith`). **Ours:** a bare host is exact. Only `*.example.com` authorizes subdomains, on DNS label boundaries, and not the apex. Legacy inline `--scope` lists keep their historical behaviour (domain plus subdomains) for backward compatibility.
3. **`*.x` also matching the apex** (pentest-ai). **Ours:** the apex is not matched; list it explicitly.
4. **DNS-based expansion** (pentest-ai `check` resolves a name and allows it when the IP is in an in-scope CIDR). **Ours:** never. A name is only authorized by a name rule. CNAME destinations are checked as names and can only *restrict* (CNAME boundary), never authorize.
5. **URL scopes collapsed to hosts on import** (pentest-ai `_norm`), which widens path scopes to the whole host. **Ours:** URL entries keep scheme, port and path.
6. **fnmatch globs** (pentest-skills) accept patterns like `*example.com` that cross label boundaries. **Ours:** only a leading full-label `*.` is accepted. Anything else is a validation error.
7. **Userinfo / backslash parsing tricks** (not handled in either repo). **Ours:** URLs with userinfo, backslashes or control characters in the authority are refused. The HTTP client's parsed host must equal the policy's parsed host.
