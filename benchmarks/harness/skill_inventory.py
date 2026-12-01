#!/usr/bin/env python3
"""Read-only inventory of globally available Claude Code skills (zero model calls).

Scans ~/.claude/skills (symlinks resolved, nothing modified) and enabled plugins.
For each skill it measures the metadata Claude Code can surface in its skill listing:
the name, and the frontmatter description. It then classifies relevance to
pentest-mcp work with a HEURISTIC keyword classifier (labelled as such).

  .venv/bin/python benchmarks/harness/skill_inventory.py   # writes results/global_skill_inventory.json
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

HOME = Path(os.environ.get("CLAUDE_CONFIG_DIR") or (Path.home() / ".claude"))
REPO = Path(__file__).resolve().parents[2]
OUT = REPO / "benchmarks" / "results" / "global_skill_inventory.json"

# Heuristic, order matters (first match wins).
RULES = [
    # 1. defensive / blue-team verbs first: these are never offensive actions
    ("defensive_detection",
     r"^(detecting|hunting|implementing|configuring|deploying|building|hardening|securing|monitoring|"
     r"correlating|triaging|managing|operationalizing|processing|validating|remediating|benchmarking|"
     r"evaluating|tracking|migrating)-|^(06|11|12|15)-"),
    ("forensics_malware_ir",
     r"^(analyzing|reverse-engineering|extracting|recovering|acquiring|collecting|investigating|"
     r"deobfuscating|eradicating|containing|parsing)-|forensic|malware|^(04|05|07)-"),
    # 2. offensive actions that pentest-mcp's hard rules forbid
    ("conflicts_project_rules",
     r"^(exploiting|abusing|coercing|relaying|moving|operating|escaping|attacking)-|^(03|14)-|crack|"
     r"c2|red-team|pass-the|kerberoasting-attack|dcsync|golden-ticket|lateral|privilege-escalation|privesc|"
     r"phishing|gophish|evilginx|evasion|persistence|credential-access|lazagne|wmiexec|netexec|"
     r"initial-access|man-in-the-middle|spoofing|stripping|vlan-hopping|packet-injection|throttling|"
     r"bypass|smuggling|poisoning|social-engineering|physical-intrusion|pretext"),
    # 3. read-only recon / enumeration / testing that fits pentest-mcp
    ("pentest_recon_enum",
     r"recon|osint|enumerat|subdomain|dns|nmap|scanning-network|penetration-test|^testing-|"
     r"security-headers|cors|api-security|api-inventory|graphql|web-application|nikto|ssl-tls|jwt|idor|"
     r"broken-access|forced-browsing|directory-traversal|bloodhound|active-directory|attack-surface|"
     r"vulnerability-scan|^(01|02|08|09)-|performing-(api|web|graphql|http|soap|clickjacking|csrf|"
     r"security-headers|content-security)"),
    ("grc_cloud_other", r".*"),
]


def frontmatter(md: Path) -> tuple[str, str]:
    try:
        t = md.read_text(errors="replace")
    except OSError:
        return "", ""
    m = re.match(r"^---\n(.*?)\n---", t, re.S)
    fm = m.group(1) if m else ""
    name = re.search(r"^name:\s*(.+)$", fm, re.M)
    desc = re.search(r"^description:\s*(.+)$", fm, re.M)
    return (name.group(1).strip() if name else ""), (desc.group(1).strip().strip('"') if desc else "")


def classify(name: str) -> str:
    for label, rx in RULES:
        if re.search(rx, name):
            return label
    return "grc_cloud_other"


def main() -> int:
    root = HOME / "skills"
    rows = []
    sources = Counter()
    for entry in sorted(root.iterdir()):
        md = entry / "SKILL.md"
        if not md.exists():
            continue
        target = os.readlink(entry) if entry.is_symlink() else None
        src = "symlink:" + (str(Path(target).parent) if target else "") if target else "directory"
        sources[src] += 1
        _, desc = frontmatter(md)
        rows.append({"name": entry.name, "source": src, "name_bytes": len(entry.name.encode()),
                     "desc_bytes": len(desc.encode()), "body_bytes": md.stat().st_size,
                     "class": classify(entry.name.lower())})
    by = defaultdict(lambda: {"count": 0, "name_bytes": 0, "desc_bytes": 0})
    for r in rows:
        b = by[r["class"]]
        b["count"] += 1
        b["name_bytes"] += r["name_bytes"]
        b["desc_bytes"] += r["desc_bytes"]
    plugins = {}
    settings = {}
    try:
        settings = json.loads((HOME / "settings.json").read_text())
    except (OSError, ValueError):
        pass
    enabled = settings.get("enabledPlugins") or {}
    try:
        inst = json.loads((HOME / "plugins" / "installed_plugins.json").read_text())
        inst = inst.get("plugins", inst)
    except (OSError, ValueError):
        inst = {}
    for key, entries in inst.items():
        for e in entries if isinstance(entries, list) else []:
            p = Path(e.get("installPath", ""))
            stat = {}
            for kind in ("skills", "agents", "commands"):
                files = list((p / kind).rglob("*.md")) if (p / kind).exists() else []
                descs = [frontmatter(f)[1] for f in files]
                stat[kind] = {"files": len(files), "desc_bytes": sum(len(d.encode()) for d in descs)}
            plugins[key] = {"enabled": bool(enabled.get(key)), **stat}
    total_names = sum(r["name_bytes"] for r in rows)
    out = {
        "config_dir": str(HOME),
        "model_calls": 0,
        "skills_total": len(rows),
        "sources": dict(sources),
        "listing_bytes_names_only": total_names + 3 * len(rows),  # "- " + newline per entry
        "listing_bytes_with_descriptions": sum(r["name_bytes"] + r["desc_bytes"] + 5 for r in rows),
        "body_bytes_total_lazy": sum(r["body_bytes"] for r in rows),
        "by_class_heuristic": dict(by),
        "plugins": plugins,
        "note": "Bytes are measured from disk. The classification is a keyword HEURISTIC. Whether descriptions "
                "are resident depends on Claude Code's listing budget (see the report).",
        "skills": rows,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1))
    print(json.dumps({k: v for k, v in out.items() if k != "skills"}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
