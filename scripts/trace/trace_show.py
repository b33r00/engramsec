#!/usr/bin/env python3
"""trace_show — show one trace event by run_id / event_id.

    python scripts/trace/trace_show.py run-000003-ab12cd
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_sync
import trace as tracemod


def _add_args(p):
    p.add_argument("run_id")
    p.add_argument("--engagement")


def main() -> int:
    return run_sync(_add_args,
                    lambda a: tracemod.get_event(a.run_id, engagement=a.engagement)
                    or {"status": "error", "message": "not found"}, __doc__)


if __name__ == "__main__":
    sys.exit(main())
