#!/usr/bin/env python3
"""trace_summary — counts of trace events by status and tool.

    python scripts/trace/trace_summary.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_sync
import trace as tracemod


def _add_args(p):
    p.add_argument("--engagement")


def main() -> int:
    return run_sync(_add_args, lambda a: tracemod.summary(engagement=a.engagement), __doc__)


if __name__ == "__main__":
    sys.exit(main())
