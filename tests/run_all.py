#!/usr/bin/env python3
"""Run every regression suite (each is a standalone script) and print a total.

    .venv/bin/python tests/run_all.py
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SUITES = ["test_local_first.py", "test_p4_evidence.py", "test_p5_replay.py", "test_p5_trace.py",
          "test_phase3_dns.py", "test_regression_tools.py", "test_p6_web.py", "test_p6_closeout.py",
          "test_p7_services.py", "test_p8_methodology.py", "test_scope.py",
          "test_engagement_state.py", "test_metrics.py",
          "test_artifact_index.py", "test_native_skills.py",
          "test_evidence_integrity.py", "test_evidence_field_collisions.py",
          "test_step8_stabilization.py", "test_v101_hotfix.py",
          # EngramSec V2
          "test_v2_wordlists.py", "test_v2_skills.py", "test_v2_adapters.py", "test_v2_integrations.py",
          # EngramSec V2.1 hardening
          "test_v21_hardening.py", "test_v21_ad_migration.py", "test_v21_local_validation.py",
          # EngramSec V2 upstream skill import batch 1
          "test_upstream_import.py",
          # EngramSec V2 upstream skill ADAPT batch 1 (web injection & input handling)
          "test_adapt_import.py",
          # EngramSec V2 ADAPT Domain 4 resources (schemas / templates / eval cases)
          "test_adapt_resources.py",
          # private local skill library + wordlist intelligence (hermetic: synthetic fixtures only)
          "test_private_skills.py",
          "test_private_wordlists.py"]


def _real_sessions_snapshot() -> dict:
    """(size, mtime_ns) of every file under the real sessions/ dir."""
    root = HERE.parent / "sessions"
    out = {}
    for p in root.rglob("*"):
        if p.is_file() and p.name != "_shell_sessions.json":
            st = p.stat()
            out[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns)
    return out


def main() -> int:
    import os
    import tempfile
    # every suite gets a throwaway session store: no suite may ever read or
    # write a real engagement under sessions/ (Step 8 isolation fix)
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tempfile.mkdtemp(prefix="runall-sessions-")}
    env.pop("PENTEST_MCP_ENGAGEMENT", None)
    # Hermeticity: the private skill/wordlist library is machine-global (~/.config, ~/.local/share).
    # Point every suite at nonexistent paths so the shared resolver stays inert regardless of the
    # developer's machine; the two private_* suites set their own temp paths at runtime.
    _np = tempfile.mkdtemp(prefix="runall-noprivate-")
    for var in ("ENGRAMSEC_PRIVATE_SKILL_CONFIG", "ENGRAMSEC_PRIVATE_SKILL_INDEX",
                "ENGRAMSEC_PRIVATE_SKILL_OPTIN",
                "ENGRAMSEC_PRIVATE_WORDLIST_CONFIG", "ENGRAMSEC_PRIVATE_WORDLIST_INDEX"):
        env[var] = os.path.join(_np, var.lower() + "-absent")
    before = _real_sessions_snapshot()
    tot = {"PASS": 0, "FAIL": 0, "SKIP": 0}
    failed = []
    for s in SUITES:
        r = subprocess.run([sys.executable, str(HERE / s)], capture_output=True, text=True, timeout=2400, env=env)
        line = next((ln for ln in r.stdout.splitlines() if ln.startswith("PASS=")), "PASS=0 FAIL=1")
        nums = dict(re.findall(r"(PASS|FAIL|SKIP)=(\d+)", line))
        for k in tot:
            tot[k] += int(nums.get(k, 0))
        if r.returncode != 0 or int(nums.get("FAIL", 0)):
            failed.append(s)
            logdir = HERE / "logs"
            logdir.mkdir(exist_ok=True)
            (logdir / f"{s}.log").write_text(r.stdout + "\n--- stderr ---\n" + r.stderr)
        print(f"{s:28s} {line}")
    after = _real_sessions_snapshot()
    touched = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    if touched:
        failed.append("REAL sessions/ modified by the test run: " + ", ".join(touched[:10]))
    print("-" * 60)
    print(f"real sessions/ untouched: {not touched}")
    print(f"TOTAL  PASS={tot['PASS']}  FAIL={tot['FAIL']}  SKIP={tot['SKIP']}")
    if failed:
        print("FAILED SUITES:", ", ".join(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
