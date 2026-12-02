# Finding gate: detailed checks

License: original EngramSec text (LicenseRef-pentest-mcp-original). Concepts adopted, no text copied:
Claude-BugHunter `triage-validation` @04abf749 (MIT / CC BY 4.0, unresolved: concept only), claude-active-directory
`finding-validation` @444b2a0c (MIT, © Evaluris Solutions Group), pentest-skills `poc-building` @07769706 (MIT).

## 1. Write the attack as one request
If the reproduction cannot be written as a concrete request (method, URL, headers, body) from a realistic
attacker position, the candidate is not ready. Record what is missing with `finding_update(note=...)`.

## 2. Control for the layer that answered
A response from an earlier layer is not evidence about a later one:
- An unauthenticated request that returns a validation or parser error has not passed authentication. Send the
  simplest well-formed body first. Only a well-formed request shows where the auth layer is.
- Errors about input shape or character class come from a parser, sanitiser or WAF, not from business logic.
- Edge or CDN responses (block pages, cached objects) say nothing about the origin.
- Compare body content as well as status: an identical body under a different status is not a bypass.

## 3. Primitive vs. complete impact
- Severity follows the impact you demonstrated, not the impact the issue could lead to.
- If a later check still blocks the chain (signature, issuer, audience, ACL, approval), record the issue at
  primitive level.
- Reproduce the full path twice with fresh requests (`http_repeat`). Timing claims need repeated, interleaved
  samples against a control; one slow response is not a signal.

## 4. Minimal reproduction
Strip the reproduction to the fewest requests, parameters and setup steps that still show the effect, and
re-run after every reduction. Write down the required state (accounts, objects) and how a fresh tester gets it.
A reproduction that only works with your current session is not finished.

## 5. Verdict mapping (EngramSec fields)
| Decision | Record with |
|---|---|
| Real, in scope, reproducible, impact shown | `verification_status=verified` + evidence ids |
| Disproved | `verification_status=false_positive`, `lead_priority=dead_end`, `note` = disproving evidence + why it looked real |
| Real but smaller | keep it, lower `severity`, state the limiting control |
| Needs another finding to matter | keep each finding separate; chain composition is deferred (not in V2) |
| Out of scope or excluded class | stop; never "verify" it |

Never silently drop a disproved candidate. The `false_positive` record with its reason is the retraction, and the
report can list it.

## 6. Common false-positive causes
Non-unique markers (the marker occurs naturally in the page), status-code-only confidence, single-sample timing,
server-side blocklists mistaken for existence oracles, cached or third-party responses, your own account's data.

## Burp (optional, operator side)
If the operator has the official Burp MCP server connected, `create_repeater_tab` can put the minimal reproduction
in Repeater for manual review after `scope_check` passes. It only creates the tab. The authoritative reproduction
stays `http_repeat`, which is scope-checked and recorded as evidence. Do not use Burp `send_http*_request` for
verification; it bypasses EngramSec scope and evidence.
