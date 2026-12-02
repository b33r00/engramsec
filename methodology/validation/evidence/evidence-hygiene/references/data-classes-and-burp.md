# Evidence hygiene: data classes and Burp-sourced material

License: original EngramSec text (LicenseRef-pentest-mcp-original). Concept adopted, no text copied:
Claude-BugHunter `evidence-hygiene` @04abf749 (MIT / CC BY 4.0, unresolved: concept only).

## Three classes of data in evidence
| Class | Examples | Rule |
|---|---|---|
| Tester secrets | session cookies, bearer/API tokens, passwords of test accounts | Must be masked. EngramSec masks sensitive headers, secret-like keys and `secret_register` values when it stores evidence. Check with `artifact_read(id, grep='Authorization\|Cookie\|token')` that masks appear. |
| Other people's data | names, e-mails, phone numbers, addresses, IDs linkable to a person | Not masked automatically. Collect the minimum that proves the issue (field names and shape, not values) and mask values in drafts. Real-user data in evidence → `core.engagement.ethical-escalation`. |
| Triage metadata | request/trace ids, timestamps, endpoint, method, your own test-account id | Keep. It lets the program correlate the report with logs. |

Raw evidence is hash-chained and never edited. Redaction for sharing happens in the draft or export, never by
modifying stored evidence. A masked placeholder that looks like a token is not a leak.

## Burp-sourced material
| Source | Status in EngramSec |
|---|---|
| `burp_bridge(action='import_drop')`, drops written by the EngramSec Montoya extension | Evidence: SHA-256 manifest checked, each item scope-checked, redacted and hash-chained; imported as candidates only. |
| `burp_bridge(action='import_issues')` (Burp REST) | Candidates: never verified findings. |
| Official Burp MCP server (`get_proxy_http_history*`, `get_organizer_items*`, `get_scanner_issues`, `get_active_editor_contents`) | **Not evidence.** Output goes straight into model context: no EngramSec scope filter, no redaction, no hash. Use it only to locate a request, then reproduce with `http_repeat` or import it with the extension. |

Burp MCP history results can contain live cookies and tokens from every host in the Burp project, including
hosts outside scope. Prefer the `_regex` variants with a narrow, in-scope host pattern and a small `count`, and
never paste their output into findings or notes.
