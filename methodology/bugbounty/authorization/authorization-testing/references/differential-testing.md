# Differential authorization testing (detail)

License: CC BY-SA 4.0 — references OWASP WSTG v4.2 (WSTG-ATHZ-02/03/04) and OWASP API Security Top 10 2023 (API1, API3, API5), © OWASP Foundation. Wording original.

## Account matrix
Record for each authorized test account: role, tenant, owned object IDs (session_note). Never use other people's accounts or data.

## Procedure per endpoint
1. Baseline: account A requests its own object → `http_repeat` (evidence A).
2. Cross-account: account B requests A's object ID → `http_repeat` with B's session (evidence B).
3. Unauthenticated: same request without credentials (evidence C).
4. `http_diff a_evidence_id=A b_evidence_id=B` — verdict *identical/equivalent* with object data = candidate BOLA/IDOR.
5. Function level: lower-privileged account calls admin routes found in the inventory (API5 / ATHZ-03).
6. Property level: compare fields returned per role (API3) — over-exposed attributes.

## Interpreting
- Identical 200 responses containing A's data for B → strong candidate.
- 200 with an empty/generic body → usually not a finding; check content, not status.
- 403/404 for B but 200 for unauthenticated → authentication bypass candidate (WSTG-ATHN-04).

## Safety
State-changing methods require `approve_state_change=true`, program permission and your own objects only.
