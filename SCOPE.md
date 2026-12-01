# Scope policy (bug-bounty scope files)

Every active operation in every tool is checked against one engine (`scope.py`):
- the runner;
- the web client and its redirect hops;
- the scope proxy used by browsers and katana;
- DNS;
- P7 service enumeration;
- nmap port rules;
- dir-scan wordlists.

All of them go through `Config.scope_check()`.

## Starting an engagement from a scope file
```
ctf-recon --mode bugbounty session-start acme app.example.com --scope-file program.yaml
# MCP: session_start(engagement, target, scope_file="program.yaml")
```
An invalid or missing scope in bug-bounty mode means no session is started
(**fail-closed**). The file is stored per engagement:

| Path under `sessions/<slug>/scope/` | Content |
|---|---|
| `original-<sha12>.yaml` | byte-for-byte copy, read-only; its SHA-256 is re-verified on every load |
| `normalized.json` | normalized rules, the SHA-256, the source path, the import time and warnings |
| `history.ndjson` | every import |
| `validations.ndjson` | every validation result |

If the preserved original changes, or a normalized scope is copied in from
another engagement, every check fails closed.

## Interfaces

| MCP | CLI | Purpose |
|---|---|---|
| `scope_validate(path)` | `ctf-recon scope validate FILE` | all errors and warnings, SHA-256, preview. Nothing is applied; the result is recorded in the engagement's history |
| `scope_show()` | `ctf-recon scope show` | full normalized policy plus provenance and history |
| `scope_check(target, port, method)` | `ctf-recon scope check TARGET [--port N] [--method M]` | the exact decision every tool gets (exit code 3 when denied) |
| `scope_summary()` | `ctf-recon scope summary` | compact counts, SHA-256 and integrity |

Scripts: `scripts/scope/*.py`. A full example is in
`examples/scope.example.yaml`.

## Semantics

| Entry | Matches | Does **not** match |
|---|---|---|
| `example.com` | `example.com` | `www.example.com`, `evilexample.com` |
| `*.example.com` | `a.example.com`, `a.b.example.com` | `example.com` (no implicit apex), `evilexample.com`, `example.com.evil.net` |
| `10.0.0.0/24`, `2001:db8::/48`, `192.0.2.10` | addresses inside; IPv4-mapped IPv6 is normalized; a CIDR *target* must lie entirely inside | names that merely resolve to those IPs (names are never resolved) |
| `https://app.example.com/api/` | `https`, port 443, `/api`, `/api/...` | `http:`, `:8443`, `/apiv2`, `/api-internal`, `/api/../admin`, `/api/%2e%2e/admin`, double-encoded or backslash variants |
| `{target: h, ports: [...]}` | the listed ports (host-level checks get the list back) | other ports. Port-range scans are denied unless they name allowed ports |
| `{target: h, schemes: [https]}` | https on any allowed port | http, even on port 443. Protocol and port are checked independently |

**Exclusions (`out_of_scope`) always win.** They are evaluated first and
conservatively:
- every decoding of the path (raw, decoded, double-decoded, matrix parameters stripped, case-folded);
- any scheme;
- any port, unless the exclusion names ports.

A CIDR target that overlaps an exclusion is excluded. A port-specific
exclusion makes nmap add `--exclude-ports` automatically.

**Per-target restrictions** (the most restrictive matching value wins):

| Setting | Effect |
|---|---|
| `rate_limit` | per-host pacing for native requests; caps the rate given to external scanners |
| `max_concurrency` | caps concurrent requests to the target |
| `methods` | intersected across matching rules; applies even when `approve_state_change=True` |
| `forbid_tools` | enforced by the runner and the web layer |
| `allow_state_change` | `false` disables state-changing requests to the target |

A host that has path-level rules (a URL-only scope or a path exclusion) gets
stricter handling:
- host-level operations such as port scans and whole-host crawls are refused when only URL scopes cover it;
- dir-scan wordlists are filtered against the policy, and recursion is refused;
- the scope proxy refuses HTTPS `CONNECT`, because a path cannot be enforced inside a TLS tunnel.

**Never expanding authorization:**
- redirects are re-validated on every hop;
- a CNAME destination is checked only as a name, can only *restrict* (the CNAME boundary), and is never added to scope;
- discovered hosts are recorded with their scope status, never authorized;
- URLs with userinfo, backslashes or whitespace in the authority are refused, and the HTTP client's parsed host must equal the policy's.

**Isolation:**
- The active engagement is pinned per process. Another process changing the shared "current engagement" pointer cannot retarget this process's scope. `PENTEST_MCP_ENGAGEMENT=<slug>` pins parallel CLI runs explicitly.
- Inline scopes (`--scope`, `session_start(scope=[…])`, `set_mode(scope=…)`) belong to the engagement that set them and are never inherited by another one.

**CTF mode (enforced since v1.0.1):** the engagement's effective scope must
authorize every target — the supplied target, an explicit `scope=[...]` list
(exact hosts, `host:port` = TCP, `host:port/udp`), or a scope file;
exclusions always win; no scope = nothing authorized. Scope hostnames are
resolved once at `session_start` and recorded; at execution a hostname must
resolve to a recorded or in-scope address (resolution never authorizes).
See [SECURITY.md](SECURITY.md).

**Legacy inline lists (bug bounty only):** a bare domain keeps its historical
meaning (the domain plus its subdomains). CTF inline lists and all scope
**files** use the strict semantics above.
