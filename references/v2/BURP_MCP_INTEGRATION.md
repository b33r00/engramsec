# Official Burp MCP server alongside EngramSec

Date: 2026-12-02 (skill integration batch 1). Inspection only. No request was sent through Burp, no scan was
started, and no Burp setting or project data was changed.

## What was verified
| Item | Result | How |
|---|---|---|
| Endpoint `http://127.0.0.1:9876/mcp` | Live: `serverInfo` `burp-suite` 1.1.2, protocol `2025-06-18`, tools only (no resources or prompts) | MCP `initialize` + `tools/list` over HTTP from localhost |
| Registered in Claude Code | **No.** `claude mcp list` shows only `pentest-mcp` and the claude.ai connectors | Register with `claude mcp add --transport http burp http://127.0.0.1:9876/mcp` (owner's choice) |
| Tools exposed | 27 (table below) | `tools/list` |
| Source | `integrations/burp-mcp-server/` is a nested git clone of PortSwigger/mcp-server @ `2910340`, **GPL-3.0**, untracked in `v2-dev` | `LICENSE`, `git log` |
| Extensions registered in Burp | `EngramSec drop` (jar from `integrations/burp-montoya/build/libs/`), `MCP Server` (BApp), `MCP Server Scanner` (BApp), `Turbo Intruder` (BApp) | `~/.BurpSuite/UserConfigPro.json` (read-only). Its `loaded` flags show `false` for every extension, including the live MCP server, so the file does not reflect runtime state. |
| EngramSec drop directory in the running Burp | **Not configured.** Neither `PENTEST_MCP_BURP_DROP` nor `-Dengramsec.drop` is set in the Burp process | `/proc/<burp pid>/environ` and `cmdline`, read-only |

The GPL-3.0 source is a reference copy. EngramSec does not link, import or copy it. Committing it into the
EngramSec tree would vendor GPL code, so keep it untracked, or reference it by URL and commit.

## Tool surface and Burp-side controls (from source, `tools/Tools.kt` and `security/*`)
| Burp MCP tool | Touches target? | Burp-side control | EngramSec scope / evidence |
|---|---|---|---|
| `send_http1_request`, `send_http2_request` | **yes** | Approval dialog per host:port unless auto-approved (`requireHttpRequestApproval`, default on) | **none / none** |
| `create_repeater_tab`, `create_repeater_tab_http2` | no (creates a tab; the operator sends) | none | none |
| `send_to_intruder` | no (until the operator starts an attack) | none | none |
| `generate_collaborator_payload`, `get_collaborator_interactions` | indirectly (the payload is used in requests) | none; Professional only | none |
| `get_proxy_http_history[_regex]`, `get_proxy_websocket_history[_regex]`, `get_organizer_items[_regex]` | no (local data) | Data-access approval dialog (`requireDataAccessApproval`, default on; "always allow" possible) | **no scope filter, no redaction** |
| `get_scanner_issues` | no | none | none |
| `get_active_editor_contents` / `set_active_editor_contents` | no | none | none |
| `output_project_options`, `output_user_options` | no | Credential filter on output (default on) | n/a |
| `set_project_options`, `set_user_options` | changes Burp config | Refused unless "config editing" is enabled (default off). The tools are always listed. | n/a |
| `set_proxy_intercept_state`, `set_task_execution_engine_state` | changes Burp state | none | n/a |
| `url_encode/decode`, `base64_encode/decode`, `generate_random_string` | no | none | n/a |

## Security boundary
EngramSec enforces scope, rate limits, redaction and the evidence chain only inside its own tools. A
direct Burp MCP connection bypasses all of them:
1. **Target requests** (`send_http*_request`): Burp's approval dialog only asks about host:port. It does not
   check program exclusions, path rules, ports in scope files or discovered-host rules, and once a target is
   auto-approved there is no prompt at all. Use `http_repeat` and `http_diff` for any target request that
   matters to a finding.
2. **History and organizer reads** return every host in the Burp project, including out-of-scope hosts, with live
   cookies and tokens, straight into model context. Use narrow `_regex` reads only, and never store the output as
   notes or findings.
3. **Collaborator** is out-of-band interaction. The policy is `gate.oob_interaction`, but Burp does not enforce
   it, so the operator must approve it explicitly. Interactions are not recorded by EngramSec.
4. **Intruder and Turbo Intruder** can produce high-rate or brute-force traffic. Using them through Claude is
   out of policy (no brute force or spraying); `send_to_intruder` is never used by EngramSec skills.
5. **State-changing Burp tools** (`set_*_options`, intercept, task engine, editor contents) change the
   operator's tool, not the target. EngramSec skills never call them. Keep "config editing" disabled.

Not fixable inside EngramSec without new code: a scope-filtering proxy in front of the Burp MCP server would be
a second Burp MCP implementation (excluded by the work order). The existing `burp_bridge` stays the only path
by which Burp data becomes EngramSec evidence.

## Capability mapping
| Capability | Use | Where |
|---|---|---|
| Locate a request in proxy history (narrow regex, small count) | Direct Burp MCP, read-only, orientation only | `validation.evidence.evidence-hygiene` reference |
| Import a selected proxy/Repeater item as evidence | EngramSec extension → drop → `burp_bridge(action='import_drop')` | existing; needs the drop directory configured in Burp's environment |
| Reproduce or verify a finding | `http_repeat` / `http_diff` (scope-checked, recorded) | `validation.finding.finding-gate` |
| Manual operator review of a minimal reproduction | Direct `create_repeater_tab` after `scope_check` (does not send) | finding-gate and injection-verification references |
| OOB confirmation | `adapter_run('interactsh')` (recorded) or operator-approved Collaborator (not recorded; note the payload id with `session_note`) | `web.ssrf.ssrf-verification` reference |
| Scanner issues | `burp_bridge(action='import_issues')` (REST, candidates) preferred; `get_scanner_issues` is read-only orientation | existing |
| Intruder, Turbo Intruder | **Not used** | REJECT (brute-force policy) |
| Burp config, intercept, task engine, editor writes | **Not used** | operator-only |
| Scope sync EngramSec → Burp target scope | **Deferred** (Montoya design item; not implemented) | `BURP_MONTOYA_DESIGN.md` |

## Coexistence with the EngramSec Montoya extension
The two do different jobs and share nothing:
- The MCP server listens on 127.0.0.1:9876.
- The EngramSec extension opens no port. It adds one context-menu action that writes redacted, hash-manifested
  drop files.

No port, menu-name or class-name collision is possible (packages `net.portswigger.mcp` vs `engramsec.burp`). The
open item is operational: the running Burp was started without `PENTEST_MCP_BURP_DROP`, so if the extension is
loaded it logs "drop directory: NOT SET" and the send action refuses to write. To fix it, start Burp with
`PENTEST_MCP_BURP_DROP=<absolute directory, owned by you, not a symlink, not group/world-writable>` in its environment, then use the same value for
the EngramSec server. Burp also loads the extension jar from the build directory, so a rebuild replaces it on the
next reload.
