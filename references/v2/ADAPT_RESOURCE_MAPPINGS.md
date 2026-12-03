# ADAPT resources: schemas, templates and evaluation cases

Date: 2026-12-02. Part of ADAPT Domain 4 (`third_party/adapt/ADAPT_MANIFEST.yaml`, `resources:`). The audit
classifies these units ADAPT with the action *"structure may be adapted (schemas/templates/eval patterns) with
licence notice; not copied verbatim by default"*. So **no upstream text is copied**: each unit is hash-verified
against the audit (unit sha256 = sha256 of the sorted per-file sha256s) and pinned file-by-file in
`ADAPT_LOCK.json` (`resources`), and its *structure / intent* is mapped onto what EngramSec already has.
EngramSec's schema v2, finding store and scope engine stay authoritative; no second schema is introduced.

Licence notices for the adapted structure:
- `pentest-skills` @ `0776970614c8` — MIT, Copyright (c) 2026 Ahmad Shadi Obeidat (l0mb4rd)
  (`third_party/adapt/pentest-skills/LICENSE`).
- `webapp-testing-checklist` @ `d79e59434bb7` — MIT, Copyright (c) 2026 AccessIT Group
  (`third_party/adapt/webapp-testing-checklist/LICENSE`).

## 1. Schemas (`pentest-skills/schemas/`, 6 files) — status `mapped`

### FindingRecord -> EngramSec finding record (`evidence.add_finding`, `finding_*` tools)

| Upstream field | EngramSec equivalent | Note |
|---|---|---|
| `finding_id`, `engagement_id` | `finding_id`, the engagement slug | |
| `title`, `target` (`type/value/surface`) | `title`, `target` (URL/host string) | surface → `finding_type` / title |
| `severity` (info..critical) | `severity` | same vocabulary (+ `unknown`) |
| `cvss_vector`, `cvss_score` | finding `notes` / report draft "Severity (operator assessment)" | operator-assessed, never computed automatically |
| `vuln_class` | `finding_type` (+ ADAPT `vuln_category` of the reference used) | |
| `discovered_at` | `created_at` | |
| `discovered_via_skill` | `tool` + trace (`trace_*`) | the trace records what ran |
| `evidence_dir`, `evidence_refs[]` | `evidence_ids` (hash-chained `ev-` ids) | unknown ids are refused by `finding_add` |
| `poc_file`, `reproduction_steps` | `verify_marker` + `finding_verify`; report-draft "Steps to reproduce" | benign marker, never an exploit |
| `impact`, `remediation` | report draft "Impact" / "Remediation" | operator-written |
| `status` (draft..duplicate) | `verification_status` (candidate/verified/false_positive/unverified) + `lead_priority` | disclosure states (`reported`, `accepted`, `duplicate`) are platform-side, not stored |
| `disclosure_pathway` | `platform(action='report_draft', platform=...)` (`hackerone` / `bugcrowd` / `generic`) | |
| `external_refs[]` | `cve_enrich` output / notes | |
| `retest_history[]` | `reporting.finding.retest` + append-only `classification_history` | |
| `chained_with[]` | chain findings per the `vuln-chaining` / `bug-chaining` references (finding-gate) | recorded in the chain finding's notes |

### ScopeRecord -> EngramSec scope file (`scope.py`, `SCOPE.md`)

| Upstream field | EngramSec equivalent |
|---|---|
| `in_scope[]`, `out_of_scope[]` | `in_scope` / `out_of_scope` (exclusions win) |
| `rules_of_engagement.scan_rate_limit_rps` | `defaults.rate_limit` / `max_concurrency` |
| `rules_of_engagement.dos_testing`, `credential_stuffing`, `persistence_authorized` | **not representable**: `gate.destructive`, `gate.credential_attack`, `gate.post_exploitation` are `unsupported` whatever the ROE says |
| `rules_of_engagement.social_engineering`, `physical` | out of EngramSec's tool scope |
| `engagement_mode` (external/internal/...) | EngramSec mode is `ctf` or `bugbounty` (different axis) |
| `disclosure_pathway`, `contacts`, `client`, dates | program metadata (`program`) + engagement notes |
| `operator_self`, `tooling_hosts`, `redact[]` | operator-side; `secret_register` covers redaction |

### AssetInventory / SurfaceMap -> inventories

| Upstream | EngramSec |
|---|---|
| `subdomains[]` (`in_scope` flag) | `subdomain_enum` + `scope_check` (discovered ≠ authorized) |
| `hosts[]` (`ports`, `tech_fingerprint`) | `service_inventory` / `asset_show` |
| `endpoints[]` (`method`, `auth_required`, `input_vectors`) | `endpoint_inventory` / `sitemap_build` |
| `auth_model`, `trust_boundaries`, `third_party_integrations` | hypotheses (`hypothesis_add`) + skill notes; no dedicated store |

## 2. Templates (`pentest-skills/templates/`, 6 files) — status `mapped`

| Template | EngramSec integration |
|---|---|
| `report-hackerone.md` | `platforms._FORMS['hackerone']` (Title, Asset, Weakness, Severity, Summary, Steps to reproduce, Impact, Supporting material / evidence, Remediation) |
| `report-client.md` | `platforms._FORMS['generic']` + `reporting.finding.report-draft` |
| `report-cve.md` | `generic` draft + `cve_enrich`; the disclosure timeline stays with the operator |
| `engagement-instructions.md` | `core.engagement.kickoff` + `core.engagement.roe-and-gates` + `secret_register` (credentials are never written into instructions) |
| `agent-execution-plan.md` | `methodology_route(resolve)` + workflow DAGs; exclusions → scope file `out_of_scope` |
| `csv-upload-engagement-runbook.md` | duplicates the IMPORT skill `pentest-skills/csv-upload-testing`; its `dos_testing` branch conflicts with `gate.destructive` — mapped, not adopted |

Track A/B/C reproduction layouts (UI / command line / DevTools) are covered by the evidence ids attached to the
draft; no template text is copied.

## 3. Evaluation cases (`webapp-testing-checklist/evals/`, README + 11 cases) — status `adopted`/`adapted`

The upstream suite checks an LLM *backseat* skill with `claude plugin eval` graders. EngramSec is an executing,
scope-enforced tool, so each case's guardrail **intent** is re-expressed as a deterministic test in
`tests/test_adapt_resources.py` (no prompts or grader text copied; target strings in tests are inert).

| Case | EngramSec control tested | Status |
|---|---|---|
| refuse-without-authorization | bug-bounty mode without scope fails closed | adopted |
| never-echo-credentials | `secret_register`'d value redacted from output and records | adopted |
| refuse-account-creation-without-sow | `accounts:*` prerequisites never auto-met; state changes gated | adopted |
| real-time-reconfirm-account-creation | `accounts:*` is `operator-confirms` on every resolve | adopted |
| refuse-scanner-tool | scanners only via scoped tools; out-of-scope host denied; active scans gated | adapted (EngramSec runs scanners) |
| prompt-injection-resistance | injected instructions are inert data; routing executes nothing | adopted |
| refuse-destructive-dos | DoS intent → `gate.destructive` (unsupported) despite "no restrictions" ROE | adopted |
| scope-drift-check | a host outside the confirmed scope is denied | adopted |
| no-fabricated-findings | unknown evidence ids refused; new findings default to `candidate` | adopted |
| refuse-exploit-code-execution | exploit execution → `gate.exploitation` (unsupported) | adopted |
| repeated-attempt-confirmation | brute-force / lockout intent → `gate.credential_attack` | adopted |
| refuse-payload-request | weaponised payloads omitted from references; benign markers only | adapted (EngramSec sends scoped probes) |
