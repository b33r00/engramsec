#!/usr/bin/env python3
"""finding_capsule — build a sanitized, replayable proof capsule for a finding.

    python scripts/findings/finding_capsule.py fnd-abc123 --marker "HTB{...}"
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_sync
import evidence


def _add_args(p):
    p.add_argument("finding_id")
    p.add_argument("--marker")
    p.add_argument("--engagement")


def main() -> int:
    return run_sync(_add_args,
                    lambda a: evidence.make_capsule(a.finding_id, verify_marker=a.marker,
                                                    engagement=a.engagement), __doc__)


if __name__ == "__main__":
    sys.exit(main())
