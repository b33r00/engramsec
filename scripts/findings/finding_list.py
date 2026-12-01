#!/usr/bin/env python3
"""finding_list — list findings in the current engagement (filterable).

    python scripts/findings/finding_list.py --priority high
    python scripts/findings/finding_list.py --status verified
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_sync
import evidence


def _add_args(p):
    p.add_argument("--priority", choices=sorted(evidence.LEAD_PRIORITIES))
    p.add_argument("--status", choices=sorted(evidence.VERIFICATION))
    p.add_argument("--severity", choices=sorted(evidence.SEVERITIES))
    p.add_argument("--engagement")


def main() -> int:
    def core(a):
        rows = evidence.list_findings(engagement=a.engagement, lead_priority=a.priority,
                                      verification_status=a.status, severity=a.severity)
        return {"status": "ok", "count": len(rows), "findings": rows}
    return run_sync(_add_args, core, __doc__)


if __name__ == "__main__":
    sys.exit(main())
