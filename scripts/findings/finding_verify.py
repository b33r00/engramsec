#!/usr/bin/env python3
"""finding_verify — enumeration-safe re-run verification of a finding.

    python scripts/findings/finding_verify.py fnd-abc123 --marker "HTB{...}"
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import run_script
import evidence


def _add_args(p):
    p.add_argument("finding_id")
    p.add_argument("--marker")
    p.add_argument("--engagement")


def main() -> int:
    return run_script(_add_args,
                      lambda a: evidence.verify_finding(a.finding_id, marker=a.marker,
                                                        engagement=a.engagement), __doc__)


if __name__ == "__main__":
    sys.exit(main())
