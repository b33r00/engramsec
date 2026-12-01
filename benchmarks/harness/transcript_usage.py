#!/usr/bin/env python3
"""Summarize ACTUAL token usage from an existing Claude Code session transcript.

Zero model calls: it only reads the JSONL that Claude Code already writes under
~/.claude/projects/<project>/<session>.jsonl. Use it after an ordinary
interactive investigation to see where the context went.

  .venv/bin/python benchmarks/harness/transcript_usage.py [<session.jsonl>|--latest] [--json out.json]

Reported (usage fields are the API's own numbers, not estimates):
  * turns, peak context per request (input + cache_read + cache_creation)
  * totals: uncached input, cache read, cache write, output (+thinking)
  * tool-result bytes per tool (measured), incl. mcp__pentest-mcp__* vs Bash/Read
  * Skill / methodology / artifact tool calls
Usage is counted per API request id (a request spanning several JSONL lines is
counted once). Subagent (sidechain) turns are reported separately.
"""
from __future__ import annotations

import json
import os
import sys
from collections import defaultdict
from pathlib import Path

_CFG = Path(os.environ.get("CLAUDE_CONFIG_DIR") or (Path.home() / ".claude"))
REPO = Path(__file__).resolve().parents[2]
PROJ = _CFG / "projects" / ("-" + str(REPO).strip("/").replace("/", "-"))


def _bytes(content) -> int:
    if isinstance(content, str):
        return len(content.encode())
    return len(json.dumps(content, default=str).encode())


def summarize(path: Path) -> dict:
    seen_req = set()
    tot = defaultdict(int)
    side = defaultdict(int)
    peak = 0
    turns = 0
    tool_names: dict[str, str] = {}
    calls = defaultdict(int)
    result_bytes = defaultdict(int)
    for line in path.open(errors="replace"):
        try:
            d = json.loads(line)
        except ValueError:
            continue
        msg = d.get("message") or {}
        if d.get("type") == "assistant":
            for c in msg.get("content") or []:
                if isinstance(c, dict) and c.get("type") == "tool_use":
                    tool_names[c["id"]] = c["name"]
                    calls[c["name"]] += 1
            u = msg.get("usage")
            rid = d.get("requestId") or d.get("uuid")
            if u and rid not in seen_req:
                seen_req.add(rid)
                bucket = side if d.get("isSidechain") else tot
                for k in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens", "output_tokens"):
                    bucket[k] += int(u.get(k) or 0)
                bucket["thinking_tokens"] += int((u.get("output_tokens_details") or {}).get("thinking_tokens") or 0)
                if not d.get("isSidechain"):
                    turns += 1
                    ctx = sum(int(u.get(k) or 0) for k in ("input_tokens", "cache_read_input_tokens",
                                                            "cache_creation_input_tokens"))
                    peak = max(peak, ctx)
        elif d.get("type") == "user":
            for c in msg.get("content") or [] if isinstance(msg.get("content"), list) else []:
                if isinstance(c, dict) and c.get("type") == "tool_result":
                    name = tool_names.get(c.get("tool_use_id"), "?")
                    result_bytes[name] += _bytes(c.get("content"))
    mcp = {k: v for k, v in result_bytes.items() if k.startswith("mcp__pentest-mcp__")}
    return {
        "transcript": str(path),
        "model_calls_made_by_this_script": 0,
        "requests_main": turns,
        "peak_context_tokens_main": peak,
        "usage_main": dict(tot),
        "usage_subagents": dict(side),
        "tool_calls": dict(sorted(calls.items(), key=lambda x: -x[1])),
        "tool_result_bytes": dict(sorted(result_bytes.items(), key=lambda x: -x[1])),
        "tool_result_bytes_pentest_mcp_total": sum(mcp.values()),
        "tool_result_bytes_total": sum(result_bytes.values()),
        "note": "usage_* are API-reported tokens. tool_result_bytes are measured bytes (not tokens).",
    }


def main(argv: list[str]) -> int:
    out = None
    if "--json" in argv:
        i = argv.index("--json")
        out = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    if not argv or argv[0] == "--latest":
        files = sorted(PROJ.glob("*.jsonl"), key=lambda p: p.stat().st_mtime)
        if not files:
            print("no transcripts found", file=sys.stderr)
            return 1
        path = files[-1]
    else:
        path = Path(argv[0])
    s = summarize(path)
    txt = json.dumps(s, indent=2)
    if out:
        Path(out).write_text(txt)
    print(txt)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
