#!/usr/bin/env python3
"""finding_add — create a candidate finding in the current engagement.

    python scripts/findings/finding_add.py "open 80/http" --target 10.10.10.3 --tool nmap --severity medium
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_sync
import evidence


def _add_args(p):
    p.add_argument("title")
    p.add_argument("--target", required=True)
    p.add_argument("--tool")
    p.add_argument("--severity", default="unknown", choices=sorted(evidence.SEVERITIES))
    p.add_argument("--priority", default="medium", choices=sorted(evidence.LEAD_PRIORITIES))
    p.add_argument("--status", default="candidate", choices=sorted(evidence.VERIFICATION))
    p.add_argument("--marker")
    p.add_argument("--notes", default="")
    p.add_argument("--engagement")


def main() -> int:
    return run_sync(_add_args, lambda a: evidence.add_finding(
        a.title, a.target, tool=a.tool, severity=a.severity, lead_priority=a.priority,
        verification_status=a.status, verify_marker=a.marker, notes=a.notes,
        engagement=a.engagement), __doc__)


if __name__ == "__main__":
    sys.exit(main())
