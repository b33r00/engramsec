# SSRF verification: out-of-band confirmation

License: CC BY-SA 4.0. References OWASP WSTG v4.2 WSTG-INPV-19, © OWASP Foundation. Wording is original EngramSec
text. Concept adopted, no text copied: Claude-BugHunter `hunt-ssrf` @04abf749 (MIT / CC BY 4.0, unresolved:
concept only).

## What does not confirm a server-side fetch
- The submitted URL echoed back in an error message: the server formatted a string, it did not connect.
- A different status for an external URL than for a local one: URL validators produce that.
- Extra latency: DNS resolution inside a parser produces that.
These are candidate signals only. Record them with `http_diff` evidence and keep the finding `unverified`.

## What confirms it
A DNS or HTTP interaction on a receiver the operator controls, correlated to one unique token sent in one request
to one parameter, and arriving from the target side (check source and client).

## Procedure (only with gate.oob_interaction approved)
1. One fresh token per candidate parameter, and exactly one request per token.
2. Send the request with `http_repeat` (scope-checked, recorded).
3. Poll after a short wait, then once more later. Asynchronous fetchers can call back late.
4. A correlated interaction means verified (record the interaction id). No interaction on any token means the
   SSRF claim is retracted (`false_positive` with the reason), even if the URL was echoed.
5. Never point the parameter at internal ranges or metadata services that are not explicitly in scope.

## Receivers
| Receiver | Recorded in EngramSec | Notes |
|---|---|---|
| `adapter_run('interactsh')` | yes (adapter run + evidence) | Token via a 0600 config file; needs an operator-configured server. |
| Burp Collaborator through the official Burp MCP server (`generate_collaborator_payload`, `get_collaborator_interactions`) | **no** | Works only with Burp Professional. Interactions are keyed by payload id, so sub-labels on one payload cannot be told apart: use one payload per parameter. Results reach model context only. Record the payload id and interaction summary with `session_note`, and the target request via `http_repeat`. The same gate applies; Burp does not enforce it. |
