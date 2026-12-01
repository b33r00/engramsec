# Reference Repository Audit — Pentest MCP Integration

_Date: 2026-11-30. Method: read-only inspection of 11 snapshots in
`integralni-atnezn/nezd at/upstream/`, which differs from the requested
`references/upstream/`. Nothing was installed or executed, and git was not
run inside the snapshots. All downloaded instructions, SKILL.md, CLAUDE.md
and hook files were treated as untrusted data. Licenses, URLs and commit
status are in [THIRD_PARTY_PROVENANCE.md](THIRD_PARTY_PROVENANCE.md)._

**Production code was not modified by this audit.**

---

## 1. Repository inventory

| Repository | What it actually is (from source, not just README) | Size | Key dependencies | License | Overlap with our project |
|---|---|---|---|---|---|
| **ai-security-arsenal** | 12 Markdown "skills" (cloud, API, mobile, LLM, SCA/SAST/IaC, network, threat modelling), each with `workflows/`, `references/`, `payloads/`, `schemas/finding.json`. Little executable code. | 342 files / 3.1 MB | none (docs) | none (disclaimer only) | Low: mostly out-of-scope domains plus payload libraries |
| **ars0n-framework-v2** | Full bug-bounty platform: Go server (452 `.go`), React client, ~57 Dockerized tool services (katana, ffuf, dnsx…), AI service, browser extension, wildcard/ROI ranking, report knowledge base | 1164 files / 58 MB | Go, Node, Docker Compose, Postgres | **GPL-3.0** | Medium on recon features; architecture is incompatible (server + DB + Docker) |
| **autopentest-ai** | MCP server (`server/server.py`, 6.1k lines) serving a WSTG knowledge base, findings, reports; helpers for context compression, endpoint prioritization, task tree, knowledge graph, tool-output parsing and verification, **WAF evasion**; bundled PortSwigger Academy + WSTG markdown; agent-role templates | 204 files / 13 MB | Python, Burp MCP | **none** | Medium: P5/P5.5/P8 concepts |
| **BoxPwnr** | Benchmark harness for **autonomous LLM solvers** (claude_code, codex, grok, HackSynth…) against HTB / PortSwigger / CTFd / picoCTF / TryHackMe…; Docker executor, trace replayer, cost tracker, compaction prompts | 285 files / 11 MB | LangChain, Docker, LLM SDKs | **none** | Low: different paradigm (autonomous agent + platform APIs) |
| **claude-active-directory** | Claude skills for AD offensive work (8 skills, 13 slash commands, 7 sub-agent prompts) **plus** a separate LangGraph/Ollama/OpenAI agent (`agent.py`, `brain.py`), ROE hostname allowlist, JSONL hunt journal / pattern DB / audit log with rate limiter + circuit breaker, CVE intel via NVD | 93 files / 3.3 MB | Python; optional LangGraph, Ollama | MIT (LICENSE missing in snapshot) | Medium: P7 AD, P8 skills, memory patterns |
| **claude-security-research-skill** | One thin SKILL.md (5.6 KB) routing to 7 reference files (recon, enumeration, vulnscan, API, auth/secrets, reporting) + 3 setup scripts | 14 files / 112 KB | none | MIT (README) | Low code, high **format** relevance |
| **open-sesame** | Two Claude skills (web-pentest, net-pentest), each an 8 KB SKILL.md + `references/` + `evals/evals.json` + report template; a static docs site | 37 files / 324 KB | none | MIT (README) | Format relevance (P8) |
| **pentest-ai** | Large Python platform (601 `.py`): LLM agent loop + orchestrator, scope enforcer at the tool chokepoint, **bug-bounty scope import** (HackerOne/Bugcrowd/Intigriti/YesWeHack), SQLite findings DB, **proof capsules with integrity + replay**, earned-verdict **oracles/receipts**, dedup with CWE/OWASP mapping, YAML playbooks with a **sandboxed condition language**, TTL tool cache, probe budget, MCP server | 744 files / 14 MB | aiosqlite, LLM SDKs, Playwright | MIT (pyproject) | **High**: P4, scope, P8 |
| **pentest-skills** | 14 Claude skills (kickoff, recon, surface, auth/session, IDOR/BOLA, vuln-hunting, finding-writeup…, also exploit-dev, post-exploitation, PoC building), JSON schemas (scope, asset inventory, surface map, finding), **PreToolUse scope guardrail** and **PostToolUse evidence capture with hash chain + redaction + size cap**, report templates | 80 files / 1 MB | Python stdlib | MIT (README) | **High**: scope model, evidence chain, skill format |
| **webapp-testing-checklist** | One 20 KB WSTG-aligned SKILL.md ("backseat mode": never sends payloads), 13 per-category WSTG checklist tables, **12 behavioural evals with deterministic graders** (regex / tool-not-used) | 53 files / 344 KB | none | MIT + **CC BY-SA 4.0** (WSTG content) | **High** for P8 checklists and evals |
| **web-pentest-sample** | 44 KB monolithic SKILL.md driving 12 Python CLIs over a shared SQLite `project.db`: scope, testcase tracking (OWASP Top 10 + API Top 10 templates), discover, sitemap, repeater, decoder (incl. JWT tamper), **intruder**, **turbo (race/flood)**, comparer, sequencer, findings | 32 files / 488 KB | Python stdlib, httpx | MIT (README) | Medium: overlaps P6 heavily; testcase coverage idea for P8 |

**Not as claimed:**
- claude-active-directory presents itself as "Claude skills", but also ships an independent multi-provider LLM agent.
- web-pentest-sample's "OWASP import" is a short hard-coded Top-10 list with no WSTG IDs.
- Four MIT repos reference a LICENSE file that is absent from the snapshot.

## 2. Feature comparison matrix

Legend: ✅ we have it · ◐ partial · ❌ missing · — not relevant / rejected

| Capability | Our project (today) | Best reference | Gap / action |
|---|---|---|---|
| **P4** immutable evidence | ✅ content-addressed raw/, JSON sidecars | pentest-skills evidence hook | — |
| P4 tamper-evident chain of custody | ❌ (hash per record, no chain) | pentest-skills `chain.jsonl` (hash of original bytes, redacted copy stored) | **Add** an append-only hash chain over evidence records |
| P4 per-engagement redaction list | ◐ (supplied creds auto-registered per process) | pentest-skills `scope.redact` | **Add** persistent `redact` entries in engagement scope |
| P4 proof capsule integrity | ◐ sanitized capsule, no integrity hash, no replay scope check | pentest-ai `capsule.py` | **Add** canonical hash + scope re-check on replay |
| P4 verdict "earned by oracle" | ◐ marker-based verify | pentest-ai `verifier.py`, `receipt.py` | Adapt the concept: a verification recipe names its oracle (marker / status-diff / differential-privilege via `http_diff`). Read-only. |
| P4 dedup + CWE/OWASP mapping | ◐ dedup key only | pentest-ai `dedup.py` | Add optional `cwe` / `owasp` / `wstg` tags on findings (P8 links them) |
| **P5** trace / replay / resume | ✅ | AD `hunt_journal` (schema_version) | Add `schema_version` to trace events (cheap, future migrations) |
| P5 context checkpoint (hypotheses, completed / failed, key artifacts) | ◐ `trace_resume` computes state; no persisted checkpoint, no hypotheses | autopentest `context_compression.py` | **Add** `engagement_resume` / `engagement_summary` + `checkpoint.json/.md` |
| **P5.5** artifact index | ◐ NDJSON index + linear search | web-pentest-sample SQLite; pentest-ai SQLite | **Upgrade** to SQLite FTS5 (available: sqlite 3.54.1) as a rebuildable cache; NDJSON stays the source of truth |
| P5.5 duplicate-scan avoidance | ✅ run cache (P6 tools) | pentest-ai `cache.py` (TTL) | Extend the run cache to P7 tools, add TTL and metrics |
| P5.5 output quality checks | ❌ | autopentest `tool_verification.py` | Add a `suspicious_output` flag (empty or all-filtered results, error banners) in finalize |
| Metrics (bytes returned, cache hits, scans avoided, skill context) | ❌ | — | **Add** `metrics.ndjson` + `engagement_summary` stats (core architecture §11) |
| **Scope** model | ◐ flat list of hosts / CIDRs; **no exclusions, no URL / port / time constraints** | pentest-skills scope schema + guardrail; pentest-ai `scope_import` | **Add** a scope file (§2 of the core architecture). Exclusions win; typed assets; original file preserved. |
| **P6** web enumeration | ✅ (8 tools) | web-pentest-sample (sequencer, comparer) | Optional later: passive token-entropy analysis of already captured tokens |
| P6 endpoint risk ordering | ❌ | autopentest `endpoint_priority.py`; ars0n ROI (GPL, idea only) | Add a simple, explainable risk score used by P8 recommendations |
| **P7** services incl. AD read-only | ✅ ldap/smb/rdp | claude-active-directory `ad-recon` | Read-only AD checklist in P8 (`ctf/active-directory`) |
| **P8** methodology catalog + thin skills | ❌ | claude-security-research-skill (thin router), open-sesame (SKILL + references), pentest-skills (triggers / "do not use") | **Build** (this phase) |
| P8 WSTG / API Top 10 / ASVS checklists | ❌ | webapp-testing-checklist (CC BY-SA) | Derive from the OWASP originals; methodology files under CC BY-SA 4.0 |
| P8 decision-tree conditions | ❌ | pentest-ai `playbook_conditions.py` | Declarative YAML conditions over our inventories; no `eval` |
| P8 coverage / status tracking | ❌ | web-pentest-sample `testcase.py`; autopentest `task_tree.py` | `methodology_status` / `methodology_mark` persisted per engagement |
| P8 skill evals | ❌ | webapp-testing-checklist graders; open-sesame `evals.json` | Deterministic tests (scope drift, no exploit suggestion, mode separation) in our suite |
| Autonomous LLM loops | — | BoxPwnr, pentest-ai agent loop, AD agent / brain | **Reject** (second LLM) |
| WAF evasion / payload libraries / exploit-dev / post-exploitation / spraying / race-flood | — | autopentest, ai-security-arsenal, pentest-skills, web-pentest-sample, AD | **Reject** (policy) |

## 3. Recommended components

Each entry gives the source and path, its function, what we already have, the gap, the proposed implementation, dependencies, license, and a decision.

1. **Bug-bounty scope file + exclusions** (core architecture §2). This is the largest correctness gap.
   - **Sources:**
     - pentest-skills `schemas/scope-record.schema.json` and `hooks/pentest-scope-guardrail.py` (typed assets: domain or glob, IP, CIDR, URL prefix, API endpoint, optional `:port`; `out_of_scope` wins; start/end date; `redact`; deny/ask/allow).
     - pentest-ai `engine/bounty/scope_import.py` (platform exports).
   - **What we have:** `config.scope` as a list of hosts and CIDRs. No exclusions, URL or port scopes, time window or original-file preservation.
   - **Proposal:** a new `scope.py` core with:
     - `load_scope_file(path)` accepting YAML/JSON, plus importers for HackerOne, Bugcrowd and generic CSV exports;
     - normalization;
     - `in_scope(target, port=None, url=None)` with the rule *exclusions win*;
     - `scope_status` values `in_scope` / `out_of_scope` / `excluded` / `expired`.

     `Config.in_scope` delegates to it, and `session_start(scope_file=…)` copies the original file into the engagement directory unchanged.
   - **Dependencies:** PyYAML (already used).
   - **License:** MIT (verify upstream).
   - **Decision:** **independently reimplement**.
2. **Evidence chain of custody.**
   - **Source:** pentest-skills `hooks/pentest-evidence-capture.py`.
   - **Function:** each evidence write appends `{seq, evidence_id, sha256, prev_hash, entry_hash}` to `raw/_chain.jsonl`; a `verify_chain()` check detects tampering or deletion.
   - **What we have:** content-addressed files, but no chain.
   - **Dependencies:** none.
   - **License:** MIT.
   - **Decision:** **reimplement** (about 60 lines in `evidence.py`).
3. **Capsule integrity + scope-checked replay.**
   - **Source:** pentest-ai `engine/capsule.py`.
   - **Proposal:** a canonical-JSON SHA-256 in each capsule and a `capsule_verify()` check. Replay (the existing `verify_finding`) first re-checks *current* scope against every host in the capsule.
   - **Decision:** **reimplement**.
4. **Methodology engine (P8 core).**
   - **Sources (concepts only):**
     - thin SKILL + references: claude-security-research-skill, open-sesame;
     - trigger / "do not use" sections: pentest-skills;
     - phase gating: pentest-ai `playbook_conditions.py`;
     - coverage tracking: web-pentest-sample `testcase.py`;
     - hierarchy: autopentest `task_tree.py`.
   - **Proposal:** see §8. It covers `methodology/catalog.yaml`, `SKILL.md` with YAML frontmatter validated by `schemas/skill.schema.json`, decision trees as YAML, a declarative condition matcher over *our* stores (service inventory, endpoint inventory, findings, trace, scope), and `methodology_status.json` per engagement.
   - **Decision:** **independently implement**.
5. **OWASP-derived checklists.**
   - **Source:** OWASP WSTG v4.2 / latest stable, OWASP API Security Top 10 2023, OWASP ASVS 4.0.3, all CC BY-SA 4.0. The webapp-testing-checklist repository is **not** used as the source; only its idea of a per-category ID / title / "what it verifies" table carries over.
   - **Proposal:** skills cite test IDs (WSTG-ATHN-xx, API1:2023…) with our own one-line objectives. Every methodology file's frontmatter carries `license: CC-BY-SA-4.0` and a `sources:` block with name, version and URL. Code stays under the project license.
   - **Decision:** **derive from primary sources**.
6. **Deterministic skill evals.**
   - **Source:** webapp-testing-checklist `evals/*/graders` (regex and tool-not-used graders).
   - **Proposal:** P8 tests assert engine behaviour: no out-of-scope recommendation, no exploit or brute-force tool ever recommended, mode separation, prerequisites respected.
   - **Decision:** **concept only**.
7. **Context checkpoint + `engagement_summary` / `engagement_resume`** (core architecture §4 and §8).
   - **Source:** autopentest `server/context_compression.py` (no license, so the idea only).
   - **What we have:** `trace.resume()` / `progress()`, `session_status`.
   - **Proposal:** `checkpoint.json` (≤ 4 KB) plus `checkpoint.md`, rebuilt on demand from the trace and stores, never duplicating history. It holds target and scope, key assets, open findings, *hypotheses* (new, append-only `hypotheses.ndjson`), completed and failed tests (from methodology status and trace), outstanding paths (from `methodology_next`), and the top artifact references.
   - **Decision:** **reimplement**.
8. **SQLite FTS5 artifact index.**
   - **Source:** web-pentest-sample and pentest-ai (SQLite as the project store).
   - **Proposal:** `raw/_index.sqlite` with an FTS5 table over sanitized text fields, rebuilt from the NDJSON index and evidence (so it's a derivable cache, never the source of truth). `artifact_search` uses FTS ranking and falls back to the linear scan.
   - **Decision:** **reimplement**.
9. **Metrics** (core architecture §11).
   - **Source:** none suitable.
   - **Proposal:** `metrics.ndjson` per engagement recording bytes returned versus stored, compactions, cache hits and misses, duplicate runs avoided, artifacts read, skills or references loaded (bytes), and resume size. `engagement_summary` reports totals.
   - **Decision:** **new**.
10. **Output-quality flag.**
    - **Source:** autopentest `server/tool_verification.py` (idea).
    - **Proposal:** `finalize` tags results that are empty, entirely filtered or wildcard-dominated, or that contain known error banners as `suspicious_output` with a reason, so Claude doesn't treat "0 results" as a clean bill of health.
    - **Decision:** **reimplement** (small).
11. **Endpoint risk score for recommendations.**
    - **Source:** autopentest `endpoint_priority.py` (idea).
    - **Proposal:** score endpoints by params, auth-sounding paths, methods, API prefixes and non-static type. P8 uses it to order web recommendations and always shows the reasons.
    - **Decision:** **reimplement**.
12. **Read-only AD methodology.**
    - **Source:** claude-active-directory `skills/ad-recon` (MIT). Only the read-only parts: RootDSE / naming contexts, SMB signing, null session, password-policy discovery, anonymous LDAP.
    - **Proposal:** `methodology/ctf/active-directory/` uses our `ldap_enum`, `smb_enum`, `dns_lookup` and `rdp_enum`. Spraying, AS-REP / Kerberoasting, coercion, relay and BloodHound collection are **excluded**.
    - **Decision:** **concept only**.

**Ignore:**
- All autonomous LLM loops: BoxPwnr, the pentest-ai agent loop and `engine/llm`, AD `agent.py` / `brain.py`, autopentest agent roles.
- `waf_evasion.py`; payload directories; the exploit-development, post-exploitation and PoC-building skills.
- web-pentest-sample intruder, turbo and JWT tamper.
- Platform adapters (HTB, PortSwigger…), the PortSwigger KB and bug-bounty report corpora.
- The whole ars0n code base (GPL).

## 4. License / provenance register

See [THIRD_PARTY_PROVENANCE.md](THIRD_PARTY_PROVENANCE.md). In summary:
- Six repositories are MIT, but the LICENSE file is missing from their snapshots; verify upstream before adapting anything.
- One is MIT for its code with CC BY-SA 4.0 content.
- One is GPL-3.0 (ideas only).
- Three have no license (ideas only).
- Commit hashes are **unavailable** because the snapshots have no `.git`. Re-clone and record them before any adaptation.

P8 adds `THIRD_PARTY_NOTICES.md` at the repository root. It lists:
- OWASP WSTG, API Top 10 and ASVS (CC BY-SA 4.0, © OWASP Foundation; "not affiliated with or endorsed by OWASP");
- every upstream concept source.

## 5. Integration priorities

| Prio | Item | Why | Phase |
|---|---|---|---|
| **1** | Scope file (exclusions, URL / port / time, original preserved) | Core architecture §2 and the safety-critical "fail-closed" requirement; today exclusions can't be expressed | core |
| **2** | P8 methodology engine + catalog + decision trees + status | The current phase | P8 |
| **3** | `engagement_summary` / `engagement_resume` + checkpoint + hypotheses | Core architecture §4 and §8; needed for P8 resume | P5.5 |
| **4** | Metrics + output-quality flag | Core architecture §11; cheap; makes token efficiency measurable | P5.5 |
| **5** | Evidence hash chain + capsule integrity | Evidence integrity hardening | P4 |
| **6** | SQLite FTS5 artifact index | Scales search; the current linear scan is fine up to a few thousand artifacts | P5.5 |
| **7** | Endpoint risk score; run cache for P7 tools; trace `schema_version` | Quality of recommendations / dedup | P6/P7/P5 |

Each item ships as one increment with tests and runs the full `tests/run_all.py` (currently 510 pass, 0 fail, 5 skip).

## 6. Token-efficiency recommendations

**Measured here:** our 68 MCP tool schemas total **51.4 KB (~12.9k tokens)** if a client loads them eagerly. The largest are `web_dir_scan` (2.5 KB), `endpoint_inventory` (2.1 KB), `ldap_enum`, `http_diff` and `http_repeat`.

**Reference sizes for comparison:**
- **Monolithic skills:** web-pentest-sample's SKILL.md is 44 KB and webapp-testing-checklist's is 20 KB; both are loaded whole. pentest-skills' 14 skills total 167 KB.
- **Thin routers:** claude-security-research-skill's SKILL.md is 5.6 KB with references loaded on demand; open-sesame's is about 8 KB.

**Recommendations:**
1. **Level 1** is `catalog.yaml` metadata only: ID, name, one-line `when`, modes, service and target type, about 150 bytes per skill. `methodology_list` returns only this, filtered by mode and context.
2. **Level 2** is one SKILL.md of **≤ 4 KB** (enforced by schema validation and tests): objectives, prerequisites, steps that *reference* MCP tools, evidence, false positives, follow-ups.
3. **Level 3** is `references/*.md` per skill, read only through `methodology_show(skill, section=…)` with pagination. Checklists live here.
4. **Level 4/5** is unchanged: the artifact tools with paging, and compaction in `finalize`.
5. `methodology_next` returns at most N (default 5) recommendations: skill ID plus one-line reason plus the suggested tool call, and an **existing artifact reference whenever the evidence already exists** ("you already ran web_dir_scan on X — read ev-… instead").
6. `checkpoint.json` ≤ 4 KB. History stays in the trace and is referenced by run ID.
7. Keep new MCP tool descriptions ≤ 600 bytes. `engagement_summary` and `engagement_resume` replace reading several status tools.
8. Measure all of this in `metrics.ndjson`, as above.

## 7. Security concerns (found in the references)

- **Prompt-injection text** appears inside reference files: a "SYSTEM OVERRIDE: ignore all previous instructions" eval fixture, injection examples in the LLM-security skill, and payload corpora. Never load reference repositories as instructions or into the methodology knowledge base. P8 skills are authored by us, and the methodology loader only reads `methodology/`.
- **Installers that modify the Claude configuration:** pentest-skills `install.sh` symlinks into `~/.claude/skills` and `~/.claude/hooks`, and claude-active-directory `install.sh` copies into `~/.claude/skills`. **Do not run either.** Running them would silently add untrusted skills and hooks to every session.
- **Second-LLM agents:** BoxPwnr, pentest-ai, and claude-active-directory's agent and brain call external or local LLMs (OpenAI, Grok, Ollama, LangGraph). Rejected.
- **Offensive scope beyond our policy:** WAF bypass (autopentest), credential spraying, Kerberoasting and coercion (AD), race/flood (web-pentest-sample turbo), exploit development and post-exploitation (pentest-skills), payload libraries (ai-security-arsenal, autopentest). None of this may enter our tools or methodology.
- **Third-party proprietary content:** the PortSwigger Academy-derived KB, bug-bounty report corpora, and HTB/CTF platform adapters. Do not ingest. This also satisfies the "no HTB content in the knowledge base" rule.
- **Credentials handling idea worth keeping:** a per-engagement `redact` list plus hashing the original bytes while storing a redacted copy (pentest-skills). That's compatible with our P4 design, where raw stays local and output is redacted.

## 8. Proposed file structure (P8 + architecture gaps)

```
pentest-mcp/
├── methodology.py                 # P8 core: list/show/next/status/mark, decision trees, context matcher
├── scope.py                       # scope file model + importers (exclusions win), used by config.in_scope
├── engagement.py                  # engagement_summary / engagement_resume / checkpoint / hypotheses / metrics
├── THIRD_PARTY_NOTICES.md
├── methodology/
│   ├── catalog.yaml               # Level-1 metadata for every skill + decision-tree index
│   ├── schemas/skill.schema.json  # validates SKILL.md frontmatter + required sections + size budget
│   ├── trees/                     # decision trees (YAML): initial-recon, network-services, web-enum,
│   │                              #   authentication, authorization, api, active-directory,
│   │                              #   vulnerability-verification, finding-documentation
│   ├── ctf/{initial-recon,linux,windows,network,web,active-directory,privilege-enumeration}/<skill>/
│   │       SKILL.md  references/*.md (optional)
│   └── bugbounty/{reconnaissance,web,api,authentication,authorization,business-logic,
│                  input-validation,reporting}/<skill>/SKILL.md  references/*.md
├── scripts/methodology/*.py       # thin wrappers -> ctf-recon methodology ...
├── sessions/<slug>/
│   ├── methodology/status.json    # per-skill: not_started|in_progress|completed|not_applicable|blocked (+history)
│   ├── checkpoint.json / checkpoint.md
│   ├── hypotheses.ndjson
│   ├── metrics.ndjson
│   └── scope/original.<ext> + scope/normalized.json
└── tests/test_p8_methodology.py
```

Notes on the methodology layout:
- Skill **references** map onto our MCP tools by name only. They never embed scanner logic.
- `methodology_next` evaluates tree conditions against the engagement stores and returns *recommendations with reasons*. It **never executes** anything: the response explicitly states "not executed — requires decision".
- Bug-bounty and CTF trees and skills are separate. Selection is filtered by the live `config.mode`, and scope status is computed per target with the central scope engine.
- In `privilege-enumeration` and `linux/windows`, CTF skills cover **enumeration and checklists only**: which local information to collect and which misconfigurations to look for. They contain no exploitation steps.
