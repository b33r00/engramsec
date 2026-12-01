# Authentication checklist (detail)

License: CC BY-SA 4.0 — test IDs/titles reference OWASP WSTG v4.2 (© OWASP Foundation). Wording original; not affiliated with or endorsed by OWASP.

| WSTG ID | What to establish | How (enumeration-safe) | Evidence |
|---|---|---|---|
| WSTG-ATHN-01 | Credentials never travel in cleartext | Inspect stored login requests: scheme, form action, redirects from HTTP to HTTPS | request/response evidence ids |
| WSTG-ATHN-04 | Protected pages are not reachable without a session | Replay a protected GET without cookies (`http_repeat include_credentials=false`) and `http_diff` against the authenticated response | both evidence ids + diff id |
| WSTG-ATHN-06 | Sensitive pages are not cached | Check `Cache-Control`/`Pragma` on authenticated responses already stored | response evidence |
| WSTG-ATHN-07 | Password policy | Read the registration/change form rules and server responses for your own account only | notes + evidence |
| WSTG-ATHN-09 | Reset/change flow is bound to the user | Walk the flow with your own account; note token length/lifetime/reuse | evidence per step |
| WSTG-ATHN-10 | Alternative channels (mobile API, legacy endpoints) are not weaker | Compare equivalent endpoints in the endpoint inventory | diff ids |
| WSTG-SESS-02 | Cookie attributes | Secure, HttpOnly, SameSite, scope — from stored `Set-Cookie` | response evidence |
| WSTG-SESS-07 | Session timeout | Observe expiry of your own session token (`jwt_analyze` for JWTs) | analysis evidence |

Out of policy for this toolkit: credential guessing, password spraying, automated lockout testing (WSTG-ATHN-03) unless the program explicitly authorizes a bounded manual check.
