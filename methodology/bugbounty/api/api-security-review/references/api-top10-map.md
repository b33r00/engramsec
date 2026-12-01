# OWASP API Security Top 10 (2023) → toolkit mapping

License: CC BY-SA 4.0 — risk IDs/titles reference the OWASP API Security Top 10 2023 (© OWASP Foundation). Wording original.

| Risk | Enumeration-safe approach in this toolkit |
|---|---|
| API1 Broken Object Level Authorization | ID-bearing endpoints from `endpoint_inventory`; differential checks with own accounts (`http_repeat` + `http_diff`) |
| API2 Broken Authentication | token inspection (`jwt_analyze`), auth endpoint checklist |
| API3 Broken Object Property Level Authorization | compare returned fields per role; look for writable properties only with approval |
| API4 Unrestricted Resource Consumption | only when explicitly permitted; never load-test |
| API5 Broken Function Level Authorization | admin/internal routes called with a low-privilege account |
| API6 Unrestricted Access to Sensitive Business Flows | business-logic skill; requires approval |
| API7 Server Side Request Forgery | inventory URL-taking parameters as hypotheses; no out-of-band callbacks from this toolkit |
| API8 Security Misconfiguration | headers/CORS/verbose errors in stored responses |
| API9 Improper Inventory Management | old versions, docs endpoints, hosts in asset discovery |
| API10 Unsafe Consumption of APIs | review third-party integrations described in docs; manual |
