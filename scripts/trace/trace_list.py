#!/usr/bin/env python3
"""trace_list — list execution-trace events for the current engagement.

    python scripts/trace/trace_list.py --status denied
    python scripts/trace/trace_list.py --tool scan_quick --limit 10
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_sync
import trace as tracemod


def _add_args(p):
    p.add_argument("--status")
    p.add_argument("--tool")
    p.add_argument("--limit", type=int)
    p.add_argument("--engagement")


def main() -> int:
    def core(a):
        evs = tracemod.list_events(engagement=a.engagement, status=a.status, tool=a.tool, limit=a.limit)
        return {"status": "ok", "count": len(evs), "events": evs}
    return run_sync(_add_args, core, __doc__)


if __name__ == "__main__":
    sys.exit(main())
