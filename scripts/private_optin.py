#!/usr/bin/env python3
"""Manage the private-skill local-use opt-in registry (~/.config/engramsec/private-skill-optin.yaml).

The opt-in is operator authorisation to USE a quarantined (needs_review, local-only) source locally,
on demand. It is NOT a licence or redistribution grant and does not change provenance. This tool only
edits the local registry; it copies nothing and loads no skill content.

    python -I scripts/private_optin.py status
    python -I scripts/private_optin.py add-repo Claude-BugHunter
    python -I scripts/private_optin.py add-skill private.Claude-BugHunter.skills-hunt-xss
    python -I scripts/private_optin.py hold private.Claude-BugHunter.skills-foo      # block via opt-in
    python -I scripts/private_optin.py unhold private.Claude-BugHunter.skills-foo
    python -I scripts/private_optin.py remove-repo ai-security-arsenal
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import yaml

REG = Path(os.environ.get("ENGRAMSEC_PRIVATE_SKILL_OPTIN")
          or os.path.expanduser("~/.config/engramsec/private-skill-optin.yaml"))
HEADER = ("# EngramSec private skill — OPERATIONAL LOCAL-USE OPT-IN. LOCAL ONLY; never committed.\n"
          "# Not a copyright licence or redistribution grant; does not change needs_review/local-only.\n")


def _load() -> dict:
    if not REG.exists():
        return {"version": 1, "repositories": [], "skills": [], "hold": []}
    d = yaml.safe_load(REG.read_text()) or {}
    for k in ("repositories", "skills", "hold"):
        d.setdefault(k, [])
    d.setdefault("version", 1)
    return d


def _save(d: dict):
    REG.parent.mkdir(parents=True, exist_ok=True)
    for k in ("repositories", "skills", "hold"):
        d[k] = sorted(set(d.get(k) or []))
    REG.write_text(HEADER + yaml.safe_dump(d, sort_keys=True))


def main(argv):
    if not argv:
        print(__doc__)
        return 1
    cmd, args = argv[0], argv[1:]
    d = _load()
    if cmd == "status":
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import private_skills as P
        import json
        print(json.dumps(P.optin_status(), indent=1))
        return 0
    field = {"add-repo": "repositories", "remove-repo": "repositories",
             "add-skill": "skills", "remove-skill": "skills",
             "hold": "hold", "unhold": "hold"}.get(cmd)
    if field is None or not args:
        print(__doc__)
        return 1
    lst = d[field]
    for a in args:
        if cmd.startswith(("remove", "unhold")):
            if a in lst:
                lst.remove(a)
        elif a not in lst:
            lst.append(a)
    _save(d)
    print(f"{cmd}: {args} -> {field}={sorted(set(lst))}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
