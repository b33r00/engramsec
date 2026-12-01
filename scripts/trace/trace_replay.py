#!/usr/bin/env python3
"""trace_replay — read-only reconstruction of the investigation (never re-runs).

    python scripts/trace/trace_replay.py
    python scripts/trace/trace_replay.py --with-output --run-id run-000003-ab12cd
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_sync
import trace as tracemod


def _add_args(p):
    p.add_argument("--run-id", dest="run_id")
    p.add_argument("--with-output", action="store_true")
    p.add_argument("--engagement")


def main() -> int:
    return run_sync(_add_args,
                    lambda a: tracemod.replay(engagement=a.engagement, run_id=a.run_id,
                                              include_output=a.with_output), __doc__)


if __name__ == "__main__":
    sys.exit(main())
