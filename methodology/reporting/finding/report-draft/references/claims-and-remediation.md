# Report draft: claims, reproduction and remediation

License: original EngramSec text (LicenseRef-pentest-mcp-original). Concepts adopted, no text copied:
Claude-BugHunter `report-writing` @04abf749 (MIT / CC BY 4.0, unresolved: concept only); pentest-skills
finding write-up and `poc-building` skills @07769706 (MIT, © Ahmad Shadi Obeidat).

## Claim only what the evidence shows
- Write what happened ("returned the other account's address"), not what might happen ("could allow access").
- Each impact sentence points to an evidence id. Impact that was not demonstrated is labelled as an assumption,
  or left out.
- Severity is the operator's decision. State the precondition count, attacker position and the limiting
  controls that `validation.finding.finding-gate` recorded.

## Structure (impact first)
1. Title: weakness class + affected function + asset.
2. Summary: what an attacker gets, in one or two sentences.
3. Preconditions: accounts, roles and the object state a fresh tester needs.
4. Steps: numbered, minimal requests from the gate's minimal reproduction. Every step states the exact observable result.
5. Impact: demonstrated effect only, with evidence ids and hashes.
6. Remediation (below).
7. Evidence: ids, `evidence_verify` result, the anchor if one exists.

## Self-check before review
Read the steps as someone with no session context. If a step says "should" or "something like", or assumes a
token only you have, it is unfinished. The steps must work from a cold start with the documented preconditions.

## Remediation that can be acted on
- Name the control that is missing and where it belongs, e.g. "check object ownership in the handler for
  `/api/orders/{id}`". "Validate input" alone is not enough.
- Cite a weakness or control identifier where one fits: a CWE id (https://cwe.mitre.org/) or an OWASP ASVS
  requirement (https://owasp.org/www-project-application-security-verification-standard/). Cite by id and link; do
  not quote the text.
- Add a retest hint: the request from step 4 that must fail after the fix. `reporting.finding.retest` reuses it.
- Do not give fix deadlines; that is the program's decision.

## Platform drafts
`platform(action='report_draft')` writes a local file only. Nothing is submitted, and the operator reviews and
sends it.
