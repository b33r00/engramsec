# Real interactive validation — exact workflow

One ordinary interactive Claude Code session on your subscription, plus one short resume session. Target: the **local P6 web lab only**. No API keys, no `claude -p`, no headless sessions. The commands marked *local* make no model call.

## 0. Pre-flight (local, no model calls)

1. **Restart Claude Code** in this repo. The pentest-mcp server processes currently running were started on Nov 30, before architecture steps 1–6. They still expose the old P5-era tool set (`htb_*`, `writeup_*`, no `artifact_*`/`skill_*`/`engagement_resume`).
   - Quit every Claude Code window open on this repo.
   - Check that `ps -eo pid,lstart,args | grep '[p]entest-mcp/server.py'` lists none.
2. Terminal A — start the lab and note the printed URL (e.g. `http://127.0.0.1:41234`):
   ```bash
   cd <repo> && .venv/bin/python tests/web_lab.py
   ```
3. Terminal B — `cd <repo> && claude`, then run `/mcp` (*local*). pentest-mcp must show as connected with 89 tools. Stop if it doesn't.
4. Run `/context` (*local*) and save the output as `benchmarks/results/real_session_1_context_start.txt`. It is the resident baseline: system prompt, tools, skills, MCP.

> Optional variant: if you approve isolation Option 1 (`global_skill_inventory.md`), do one run as-is and one under `CLAUDE_CONFIG_DIR=~/.claude-pentest`. That quantifies the global-skill overhead with real numbers. Do the default run first.

## 1. Session 1 — paste these prompts one at a time (replace PORT)

**Prompt 1 — initialize and discover**
> Authorized local CTF lab: my own test server at http://127.0.0.1:PORT (localhost only). Follow CLAUDE.md. Start engagement `val-web-1` in ctf mode targeting 127.0.0.1, then do HTTP discovery on that URL and a directory scan with wordlist `wordlists/web-small.txt` and extensions `zip,bak`. Don't read raw outputs in full; summarize what was found.

**Prompt 2 — investigate from stored results (no rescans)**
> Using only stored results (artifact search / endpoint inventory, no new scans), which discovered paths look sensitive? Investigate `/config.php.bak` and `/backup.zip` from the previously stored evidence.

**Prompt 3 — reuse check, finding, evidence**
> Run the identical directory scan again and tell me whether it was served from cache and how many requests it sent. Then record a candidate finding for the exposed backup files with the supporting evidence ids, run `evidence_verify`, and create a completion checkpoint.

Then:
- `/context` (*local*) → save as `benchmarks/results/real_session_1_context_end.txt`
- `/exit`

## 2. Session 2 — fresh process, resume (keep the lab running)

`claude` in the same repo (a **new** process, no `--resume`/`--continue`), then:

**Prompt 4**
> Resume engagement `val-web-1` from its checkpoint. Without rescanning, tell me what is done and what remains, and check via the artifact index whether `/.git/HEAD` was discovered.

Then `/context` (*local*) → `benchmarks/results/real_session_2_context_end.txt`, and `/exit`.

## 3. Collect (local scripts, 0 model calls)

```bash
cd <repo>
ls -t ~/.claude/projects/<project-slug>/*.jsonl | head -2      # newest = session 2
.venv/bin/python benchmarks/harness/transcript_usage.py <session-1.jsonl> --json benchmarks/results/real_session_1.json
.venv/bin/python benchmarks/harness/transcript_usage.py --latest            --json benchmarks/results/real_session_2.json
.venv/bin/python cli.py metrics summary --engagement val-web-1 > benchmarks/results/real_session_metrics.json
.venv/bin/python cli.py integrity verify --engagement val-web-1 --full > benchmarks/results/real_session_integrity.json
```
Stop the lab with Ctrl+C in Terminal A. Then tell me it's done and I will analyse the files; that only reads files.

## What gets measured

| Question | Source | Type |
|---|---|---|
| Real input / cache / output tokens, peak context per request | `real_session_*.json` (`usage_main`) | **actual** (API-reported via Claude Code) |
| Resident overhead by component (skills, MCP, system) | `/context` files | actual, as Claude Code reports it |
| Bytes each tool returned into context | `transcript_usage` `tool_result_bytes` | measured bytes |
| Duplicate scans avoided, cache hits, artifact reads | `real_session_metrics.json` | measured |
| Did Claude load one skill / one methodology item, and avoid full raw reads? | `tool_calls` in `real_session_*.json` | measured |
| Evidence intact | `real_session_integrity.json` | measured |
| Resume cost versus session-1 context | session-2 peak / usage versus session 1 | actual |

Byte-based token estimates (`context_efficiency.json`) stay in a separate column and are never mixed with the actual figures.
