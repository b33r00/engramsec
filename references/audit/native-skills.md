# Step 5 — audit, reference study & plan (2026-12-01)

## Audit
- **Claude Code 2.1.333** is installed. `~/.claude.json` registers `pentest-mcp` as a stdio server (`.venv/bin/python server.py`, no env).
- **Deferred tool loading is active.** In live sessions the `mcp__pentest-mcp__*` tools appear only by name, and a full schema is fetched through ToolSearch on demand. So:
  - names are always in context;
  - description and schema bytes are paid when a tool is searched or loaded;
  - registered-but-unneeded tools still add names and pollute search results.
- **No `CLAUDE.md` and no `.claude/`** exist in the project.
- **Methodology engine (P8):**
  - 25 SKILL.md files (66.8 KB), 9 trees and 4 reference files (5.9 KB).
  - `catalog.yaml` is the Level-1 index. `methodology_list/show/next/status/mark` are metered (`methodology_load`).
  - `methodology_next` is already context-aware (services, endpoints, findings, executions, scope, mode).
- **MCP tool metadata baseline:** 92 tools; descriptions 20,218 B; compact input schemas 39,329 B (≈ 11 KB of that is cosmetic `title` fields; 217 `anyOf [X, null]` optional patterns). Total ≈ 59.5 KB ≈ 14.9k tokens (estimate).
  - Descriptions over 300 chars: 16 tools; over 220 chars: 37.
- **HTB:** 6 `htb_*` tools plus 4 `writeup_*` tools are always registered.
  - `HTBClient` is created lazily, inside a tool call only; `session_start` makes no HTB call.
- **Reusable pieces:** the Step 4 artifact index (`list_docs` by tool/type) and Step 3 metrics (event vocabulary).

## Reference study (read-only, ideas only; nothing copied)
- **open-sesame `.claude/skills/{web,net}-pentest` (MIT):**
  - Project-level native skills with long trigger descriptions; bodies of 7–8 KB.
  - A "where to go next" list of `references/*.md` loaded on demand.
- **webapp-testing-checklist `SKILL.md` (MIT; references are CC BY-SA):**
  - Explicit instruction not to load all 12 references up front; load per category.
  - Behavioural evals as a prompt plus graders.
- **pentest-skills (MIT):** frontmatter descriptions with "Triggers on…" plus "Do NOT use for … (that's X)" disambiguation between neighbouring skills.
- **ai-security-arsenal (no license, ideas only):** large single-file skills of 11–13 KB. This is what our progressive disclosure avoids.
- **web-pentest-sample (MIT):** one 44 KB SKILL.md. Again an anti-pattern for our token budget.
- **autopentest-ai (no license):** knowledge base loaded by the server. Not applicable; Claude Code is our reasoning engine.
- **"Pentest Kit":** not present in the snapshot.

## Design
1. **Level 1:** `CLAUDE.md` (< 3 KB) plus native skill frontmatter (name + description only, with triggers and "do not use" lines).
2. **Level 2:** `.claude/skills/<name>/SKILL.md`, 10 thin entry points (< 3 KB each). Each one:
   - first calls `skill_context(<name>)`;
   - then follows `methodology_next`, the relevant tree and the artifact index;
   - then calls the existing MCP tools.
3. **Level 3:** `methodology_show(id[, section|reference])`, only for the methodology ids that `skill_context` returns.
4. **`methodology/native_skills.yaml`:** a registry mapping each native skill to its modes, methodology ids, trees and relevant artifact tools. No methodology content is duplicated.
5. **`skills.py`:**
   - `skill_suggest` derives context signals from `methodology.Context` and `methodology_next`, and checks the artifact index for reuse first;
   - `skill_context` returns compact working context and meters the load (flagging unnecessary loads);
   - `skills_validate`;
   - `context_report` gives before/after sizes.
6. **MCP metadata reduction** (deferred loading is already on, so these cut the bytes paid when tools load):
   - shorten long descriptions, keeping security restrictions;
   - strip schema titles and collapse `anyOf [X, null]` (validation stays server-side through pydantic);
   - optional tool groups `PENTEST_MCP_TOOL_GROUPS=htb,writeup`, off by default. The functions stay intact and are enabled explicitly.
7. **Metrics:** `skill_suggest` and `skill_context` events; a skills section in `metrics_summary`.
