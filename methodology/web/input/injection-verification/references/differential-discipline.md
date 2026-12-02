# Injection verification: differential discipline

License: CC BY-SA 4.0. References OWASP WSTG v4.2 test IDs (WSTG-INPV-01/02/05/18, WSTG-ERRH-01), © OWASP Foundation.
Wording is original EngramSec text. Concepts adopted, no text copied: pentest-skills `vuln-hunting` @07769706 (MIT,
© Ahmad Shadi Obeidat); Claude-BugHunter `hunt-xss`, `hunt-ssti`, `hunt-sqli` @04abf749 (MIT / CC BY 4.0,
unresolved: concept only). No payload lists are shipped.

## One variable per request
1. Baseline: replay the original request unchanged (`http_repeat`), twice if responses vary. Note status, length,
   key body markers and timing.
2. Change exactly one parameter per request, and only that parameter's syntax.
3. Compare each variant with the baseline (`http_diff`). If a variant is anomalous, explain it before you test
   the next parameter.
4. A signal is real only if it repeats: the breaking variant differs, the neutral or "equal" variant matches the
   baseline, and both results reproduce.

## Pairs that isolate the cause
| Hypothesis | Neutral variant (should match baseline) | Breaking variant (should differ) |
|---|---|---|
| Query syntax reaches an interpreter | balanced quoting or an equivalent expression | unbalanced quoting |
| Template evaluation | an expression whose evaluated result differs from its literal text | the same text, escaped |
| Markup reflection | a unique, inert alphanumeric marker | the same marker inside markup characters |

Use a marker that cannot occur naturally on the page. A common word appearing in the response proves nothing.

## What is not confirmation
- Reflection that is HTML-, URL- or JS-encoded in its output context: that is correct output encoding.
- A WAF or framework block page, a generic 400 or 500, or a length-limit error.
- A single slow response. Timing needs repeated, interleaved samples against a control. Deliberate delay payloads
  are not part of V2 (no automated injection), so record a timing-only signal as `unverified`.
- Stored or blind cases with no observed execution. Confirming them needs an operator-owned interaction server
  (`gate.oob_interaction`); without one, record the finding as unverified.

## Error handling (WSTG-ERRH-01)
Malformed input (wrong type, broken structure) that returns a stack trace, file paths, query fragments or library
versions is its own information-disclosure finding. A clean generic error is correct behaviour. Record the
disclosure; do not use it to extract data.

## Burp (optional, operator side)
After `scope_check`, the operator can review a variant manually in a Burp Repeater tab (`create_repeater_tab`,
which does not send). Never use `send_to_intruder` or Burp `send_http*_request` for these checks: they bypass
EngramSec scope, rate limits and evidence, and automated payload runs are out of policy.
