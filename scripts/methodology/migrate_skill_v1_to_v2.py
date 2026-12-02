#!/usr/bin/env python3
"""Migrate schema-v1 methodology skills to schema v2 WITHOUT changing their routing.

Usage:
  migrate_skill_v1_to_v2.py --inventory           # print the migration inventory (no writes)
  migrate_skill_v1_to_v2.py --apply [--only ID]   # rewrite frontmatter in place (bodies untouched)

Mechanical mapping (per skill):
  schema_version     2
  negative_triggers  {always: false}  -> never fires; v1 trigger semantics are unchanged
  capabilities       derived from mcp_tools via methodology/capabilities.yaml:
                     required = capabilities with status 'available' whose modes cover every mode of
                     the skill AND that are the only capability of one of its tools; optional = other
                     compatible capabilities. A required capability can never make the skill
                     'unavailable' (it is available in all of the skill's modes).
  completion         {notes: manual via methodology_mark}  (v1 completion semantics)
  context_budget     {skill_bytes: <body bytes rounded up to 256>, load: on_demand}
  provenance         ORIGINAL (EngramSec); OWASP-citing skills keep their CC-BY-SA licence block
  version            minor bump (x.y.z -> x.(y+1).0); last_reviewed -> today
Manual mapping (MANUAL_GATES below): risk_gates taken from each skill's OWN text (e.g. a skill that
already says state-changing requests need approval gets gate.state_change). Every other skill: [].

New keys are inserted as compact flow-style YAML before the closing '---' so the diff is small,
comments survive and the body is byte-identical. Refuses to write a file that would exceed 4096 bytes.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import yaml  # noqa: E402

MANUAL_GATES = {
    # "needs explicit approval ... state-changing replay: approve_state_change=true"
    "bugbounty.business-logic.business-logic-review": ["gate.state_change"],
    # "State-changing methods only with approve_state_change and program permission"
    "bugbounty.authorization.authorization-testing": ["gate.state_change"],
}
MAX_BYTES = 4096


def _split(text: str) -> tuple[str, str]:
    if not text.startswith("---\n"):
        raise ValueError("missing frontmatter")
    end = text.index("\n---", 3)
    return text[4:end + 1], text[end + 1:]


def _flow(v) -> str:
    return yaml.safe_dump(v, default_flow_style=True, width=10_000, sort_keys=False).strip()


def plan(sk: dict, caps: dict) -> dict:
    m = sk["meta"]
    modes = set(m["modes"])
    tool_caps: dict = {}
    for cid, c in caps.items():
        for t in c.get("tools") or []:
            tool_caps.setdefault(t, []).append(cid)

    def compatible(cid):
        c = caps[cid]
        return c.get("status") == "available" and modes <= set(c.get("modes") or modes)
    required, optional, notes = [], [], []
    for t in m.get("mcp_tools") or []:
        cs = tool_caps.get(t) or []
        ok = [c for c in cs if compatible(c)]
        if len(cs) == 1 and ok:
            required.append(ok[0])
        else:
            optional += ok
        skipped = sorted(set(cs) - set(ok))
        if skipped:
            notes.append(f"{t}: {skipped} not available in {sorted(modes)} -> not required")
        if not cs:
            notes.append(f"{t}: no capability lists this tool")
    required = list(dict.fromkeys(required))
    optional = [c for c in dict.fromkeys(optional) if c not in required]
    body_bytes = len(sk["body"].encode())
    v = str(m.get("version", "1.0.0")).split(".")
    new_version = f"{v[0]}.{int(v[1]) + 1}.0" if len(v) == 3 and v[1].isdigit() else m.get("version")
    return {"id": m["id"], "modes": sorted(modes), "version": [m.get("version"), new_version],
            "capabilities": {"required": required, "optional": optional},
            "risk_gates": MANUAL_GATES.get(m["id"], []), "risk_level": m.get("risk_level"),
            "manual": "risk_gates from skill text" if m["id"] in MANUAL_GATES else None,
            "context_budget": {"skill_bytes": -(-max(body_bytes, 1) // 256) * 256, "load": "on_demand"},
            "license": m["license"]["spdx"], "notes": notes, "bytes_before": sk["bytes"]}


def render(path: Path, p: dict, today: str) -> str:
    text = path.read_text()
    fm, body = _split(text)
    fm = re.sub(r"(?m)^version: .*$", f"version: {p['version'][1]}", fm, count=1)
    fm = re.sub(r"(?m)^last_reviewed: .*$", f"last_reviewed: '{today}'", fm, count=1)
    prov = [{"source": "engramsec", "decision": "ORIGINAL",
             "note": "v1 skill; migrated to schema v2 in V2.1 without routing changes"}]
    add = [f"schema_version: 2",
           f"negative_triggers: {_flow({'always': False})}",
           f"capabilities: {_flow(p['capabilities'])}",
           f"risk_gates: {_flow(p['risk_gates'])}",
           f"completion: {_flow({'notes': 'manual via methodology_mark (v1 semantics)'})}",
           f"context_budget: {_flow(p['context_budget'])}",
           f"provenance: {_flow(prov)}"]
    if re.search(r"(?m)^schema_version:", fm):
        raise ValueError("already schema v2")
    return "---\n" + fm + "\n".join(add) + "\n" + body


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--inventory", action="store_true")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--only")
    a = ap.parse_args()
    import methodology as M
    import methodology_v2 as mv2
    _, skills, _ = M._load_all()
    caps = mv2.capabilities()
    v1 = sorted((s for s in skills.values() if s["meta"].get("schema_version") != 2
                 and (not a.only or s["meta"]["id"] == a.only)), key=lambda s: s["meta"]["id"])
    plans = [plan(s, caps) for s in v1]
    if a.inventory or not a.apply:
        print(json.dumps(plans, indent=1))
        return 0
    today = _dt.date.today().isoformat()
    written = []
    for s, p in zip(v1, plans):
        path = Path(s["path"])
        new = render(path, p, today)
        if len(new.encode()) > MAX_BYTES:
            print(f"REFUSED {p['id']}: {len(new.encode())} bytes > {MAX_BYTES}", file=sys.stderr)
            continue
        path.write_text(new)
        written.append({"id": p["id"], "bytes": len(new.encode())})
    print(json.dumps({"migrated": written, "count": len(written)}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
