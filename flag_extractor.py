"""Flag extraction from tool output — the CTF-specific recon-output parser.

This is enumeration-output parsing, not exploitation: it scans text a scanner
already produced (HTTP bodies, service banners, file listings) for CTF flag
formats and surfaces them. Patterns are configurable per engagement via
config.yaml (different CTFs use different flag formats).

Runs automatically on every tool's stdout/stderr when flag extraction is on
(CTF mode by default); results ride back on the tool result under "flags".
"""
from __future__ import annotations

import re
from typing import Optional

from config import DEFAULT_FLAG_PATTERNS, get_config

_CONTEXT_CHARS = 40


def _compile(patterns: list[str]) -> list[tuple[str, re.Pattern]]:
    compiled = []
    for p in patterns:
        try:
            compiled.append((p, re.compile(p)))
        except re.error:
            # a bad user-supplied pattern shouldn't kill extraction for the rest
            continue
    return compiled


def extract_flags(text: str, patterns: Optional[list[str]] = None) -> list[dict]:
    """Return a de-duplicated list of flags found in `text`.

    Each entry: {"flag": <matched string>, "pattern": <source regex>,
    "context": <surrounding text>}. Dedup is by flag value (first occurrence's
    context wins). `patterns` defaults to the active config's flag_patterns.
    """
    if not text:
        return []
    if patterns is None:
        try:
            patterns = get_config().flag_patterns
        except Exception:  # noqa: BLE001 - never let config loading break extraction
            patterns = list(DEFAULT_FLAG_PATTERNS)

    found: dict[str, dict] = {}
    for source, rx in _compile(patterns):
        for m in rx.finditer(text):
            value = m.group(0)
            if value in found:
                continue
            start = max(0, m.start() - _CONTEXT_CHARS)
            end = min(len(text), m.end() + _CONTEXT_CHARS)
            context = text[start:end].replace("\n", " ").strip()
            found[value] = {"flag": value, "pattern": source, "context": context}
    return list(found.values())


def extract_from_result(result: dict, patterns: Optional[list[str]] = None) -> list[dict]:
    """Convenience: pull flags from a run_command result's stdout + stderr."""
    if not isinstance(result, dict):
        return []
    blob = (result.get("stdout") or "") + "\n" + (result.get("stderr") or "")
    return extract_flags(blob, patterns)
