# Methodology & Skill Engine (P8)

Structured testing knowledge for Claude Code. **Nothing here executes tools.**
The engine (`methodology.py`) reads the engagement state and *recommends*
actions. Claude Code or the user then decides.

## Layout
```
methodology/
├── catalog.yaml              # Level 1: every skill + tree, source registry (current versions)
├── schemas/skill.schema.json # frontmatter schema (validated with jsonschema)
├── ctf/<category>/<skill>/SKILL.md          # CTF-only skills
├── bugbounty/<category>/<skill>/SKILL.md    # bug-bounty-only skills
│   └── references/*.md                      # Level 3, loaded on demand
└── trees/*.yaml              # decision trees (each branch explains "why")
```

## SKILL.md format

The YAML frontmatter contains:
- `id`, `name`, `description`, `version`, `last_reviewed`, `review_interval_days`;
- `modes`, `category`, `target_types`, `risk_level`, `priority`;
- `triggers` (when the skill is relevant);
- `prerequisites` (each `when` + `text`);
- `scope_requirements`;
- `mcp_tools`, plus `actions` (suggested tool calls with `{host}`/`{port}`/`{url}` templates);
- `follow_up`;
- `sources` (id, title, **version**, url, sections);
- `license` (SPDX + attribution).

The body must contain these sections, and the whole file must be **4 KB or less**:
- Objectives
- Enumeration steps
- Expected observations
- Evidence requirements
- False positives
- Reuse existing artifacts
- Follow-up

Validation (`ctf-recon methodology validate`) checks:
- the schema;
- required sections and the size budget;
- catalog/frontmatter id agreement;
- **mode separation**: skills under `ctf/` must be CTF-only, and skills under `bugbounty/` bug-bounty-only;
- that only known enumeration-only MCP tools are referenced;
- that follow-up ids exist and every tree branch has a `why`;
- **missing** skill files, **uncatalogued** skills, and **outdated** skills (review interval exceeded, or a cited source older than the registry's current version).

## Conditions (no `eval`)

`triggers`, `prerequisites` and tree branches use single-key mappings:

| Kind | Conditions |
|---|---|
| Logic | `all`, `any`, `not`, `always` |
| Engagement | `mode`, `scope_defined`, `target_defined`, `scan_ran` |
| Services | `service: smb` or a list, `port: {port: 53, proto: tcp}`, `http`, `os_hint: linux`, `ad_indicators` |
| Endpoints | `endpoint: auth`, `api`, `graphql`, `admin`, `upload`, `idor`, `form`, `state_changing` or `params` |
| History | `tool_ran`, `tool_not_ran`, `jwt_seen` |
| Findings and progress | `findings: {status, tool, lead_priority, title_contains, min}`, `skill_status: {skill, in}` |
| Human input | `manual: "…"`: cannot be derived and is shown as *needs confirmation* |

Facts come from the P7 service inventory, the P6 endpoint inventory, P4
findings, the P5 trace, and the live config (mode and scope). Targets that
are out of scope are dropped and reported as excluded. In bug-bounty mode
without a scope, everything except scope review is blocked (fail-closed).

## Progressive disclosure
- **L1:** `methodology_list`, metadata only.
- **L2:** `methodology_show <id>`, one SKILL.md.
- **L3:** `methodology_show <id> --reference <file>`, paged.
- **L4/L5:** engagement artifacts, referenced by id in recommendations (`existing_artifacts`).

Bytes served are logged to `sessions/<slug>/metrics.ndjson`
(`methodology_context_bytes`).

## Progress
`methodology_mark <skill> <status>` uses the statuses `not_started`,
`in_progress`, `completed`, `not_applicable` and `blocked`.

Progress is stored in `sessions/<slug>/methodology/status.json` with full
history and linked finding and run ids. Each mark is also:
- traced as a P5 op;
- back-linked on findings (`methodology_refs`).

`trace_resume` and progress include the methodology state.

## Adding a skill
1. Create `methodology/<mode>/<category>/<name>/SKILL.md`, copying an existing skill's frontmatter shape.
2. Add it to `catalog.yaml` under `skills`.
3. Run `ctf-recon methodology validate` and `.venv/bin/python tests/test_p8_methodology.py`.

Cite sources with their versions and do not paste text from licensed works.
