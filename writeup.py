"""Writeup ingestion — the piece none of pentestMCP/HackSynth/BoxPwnr document
having. You hand it a walkthrough (yours or a retired-machine writeup); this
module does dumb, honest structuring (headings -> sections, fenced code
blocks -> candidate commands) and hands that back to the driving AI. It does
NOT try to be clever about deciding what to run — the target's actual state
(different IP, patched service, slightly different output) means blindly
replaying commands is wrong often enough that a human-grade reader (the LLM
you're already talking to) should be the one adapting each step, not a
regex parser.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

import session

HEADING_RE = re.compile(r"^(#{1,6}\s+.*)$", re.MULTILINE)
CODE_BLOCK_RE = re.compile(r"```(?:[^\n]*)\n(.*?)```", re.DOTALL)


def _extract_commands(text: str) -> tuple[list[str], str]:
    blocks = [b.strip() for b in CODE_BLOCK_RE.findall(text) if b.strip()]
    prose = CODE_BLOCK_RE.sub("", text).strip()
    return blocks, prose


def _structure(text: str) -> list[dict]:
    parts = HEADING_RE.split(text)
    sections: list[tuple[Optional[str], str]] = []

    if parts[0].strip():
        sections.append((None, parts[0]))
    for i in range(1, len(parts), 2):
        heading = parts[i].lstrip("#").strip()
        content = parts[i + 1] if i + 1 < len(parts) else ""
        sections.append((heading, content))

    steps = []
    for heading, content in sections:
        commands, prose = _extract_commands(content)
        if not commands and not prose:
            continue
        steps.append(
            {
                "index": len(steps),
                "section": heading,
                "prose": prose,
                "commands": commands,
                "status": "pending",
                "note": None,
            }
        )

    if not steps and text.strip():
        steps.append(
            {"index": 0, "section": None, "prose": text.strip(), "commands": [], "status": "pending", "note": None}
        )

    return steps


def writeup_load_text(text: str, engagement: Optional[str] = None) -> dict:
    """Load a writeup from raw text (markdown or plain), structure it into
    candidate steps, and store it against the (current or given) session.
    Requires session_start() to have been called first."""
    steps = _structure(text)
    result = session.save_writeup(text, steps, engagement)
    if result.get("status") != "ok":
        return result
    return {"status": "ok", "step_count": len(steps), "steps": steps}


def writeup_load_file(path: str, engagement: Optional[str] = None) -> dict:
    """Load a writeup from a local file path (e.g. a markdown export or your
    own notes.md) — same structuring as writeup_load_text."""
    p = Path(path).expanduser()
    if not p.exists():
        return {"status": "error", "message": f"File not found: {p}"}
    text = p.read_text(errors="replace")
    return writeup_load_text(text, engagement)


def writeup_get_steps(engagement: Optional[str] = None) -> dict:
    """Return the currently loaded writeup's structured steps and their
    pending/done/skipped/adapted status (for resuming mid-writeup)."""
    state = session.get_state(engagement)
    if state is None:
        return {"status": "error", "message": "No active session."}
    writeup = state.get("writeup")
    if not writeup:
        return {"status": "error", "message": "No writeup loaded for this session yet."}
    return {"status": "ok", "steps": writeup["steps"], "loaded_at": writeup["loaded_at"]}


def writeup_mark_step(index: int, status: str, note: Optional[str] = None, engagement: Optional[str] = None) -> dict:
    """Mark a writeup step's outcome: 'done', 'skipped', or 'adapted' (ran,
    but not exactly as written — put what changed in `note`). Powers
    resuming a writeup-guided run without re-doing completed steps."""
    valid = {"pending", "done", "skipped", "adapted"}
    if status not in valid:
        return {"status": "error", "message": f"status must be one of {sorted(valid)}"}
    return session.update_writeup_step(index, status, note, engagement)
