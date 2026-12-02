#!/usr/bin/env python3
"""Import the upstream skills listed in third_party/skills/MANIFEST.yaml.

Reads the pinned, read-only checkouts (default: ../engramsec-research/sources), verifies each
repository's commit against SOURCE_LOCK.tsv and each file's SHA-256 against the import audit
(references/v2/SKILL_IMPORT_MATRIX.csv), applies the manifest's documented policy omissions
(exact, unique anchors; any mismatch aborts), and writes:

    third_party/skills/<repository>/<skill>.md   imported text with a provenance header
    third_party/skills/<repository>/LICENSE      the upstream license file, verbatim
    third_party/skills/IMPORT_LOCK.json           source/output hashes and omitted-text hashes

Nothing from the upstream repositories is executed. `--check` rebuilds in memory and fails if
the committed outputs differ. Usage:

    python3 -I scripts/import_upstream_skills.py [--sources DIR] [--check]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "third_party" / "skills"
MANIFEST = OUT / "MANIFEST.yaml"
LOCK = OUT / "IMPORT_LOCK.json"
AUDIT_CSV = ROOT / "references" / "v2" / "SKILL_IMPORT_MATRIX.csv"


class ImportError_(Exception):
    pass


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _source_lock(sources: Path) -> dict:
    rows = (sources / "SOURCE_LOCK.tsv").read_text().splitlines()
    head = rows[0].split("\t")
    return {r.split("\t")[0]: dict(zip(head, r.split("\t"))) for r in rows[1:] if r.strip()}


def _audit_rows() -> dict:
    with AUDIT_CSV.open(newline="") as fh:
        return {(r["Repository"], r["Source path"]): r for r in csv.DictReader(fh)}


def _git_head(repo: Path) -> str:
    # Read-only metadata query; no upstream code is run.
    return subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                          text=True, check=True).stdout.strip()


def apply_omissions(text: str, omissions: list, sid: str) -> tuple[str, list]:
    records = []
    for om in omissions:
        start = om["start"]
        if text.count(start) != 1:
            raise ImportError_(f"{sid} {om['id']}: start anchor found {text.count(start)} times")
        i = text.index(start)
        end = om.get("end")
        if end is None:
            j = i + len(start)
        else:
            if text.count(end) != 1:
                raise ImportError_(f"{sid} {om['id']}: end anchor found {text.count(end)} times")
            j = text.index(end)
            if j < i:
                raise ImportError_(f"{sid} {om['id']}: end anchor precedes start anchor")
            if not om.get("end_exclusive"):
                j += len(end)
        removed = text[i:j]
        marker = f"<!-- [EngramSec omission {om['id']}] {om['reason']} -->\n"
        text = text[:i] + marker + om["replacement"] + text[j:]
        records.append({"id": om["id"], "reason": om["reason"], "removed_chars": len(removed),
                        "removed_sha256": sha(removed.encode())})
    return text, records


def header(repo_meta: dict, repo: str, s: dict, src_sha: str, n_omit: int) -> str:
    return (
        "<!--\n"
        "EngramSec third-party reference (imported, not EngramSec-authored).\n"
        f"Source: {repo_meta['remote']} @ {repo_meta['commit']}\n"
        f"Path: {s['source_path']} (original name: {s['original_name']}, sha256 {src_sha})\n"
        f"License: {repo_meta['license']}. {repo_meta['copyright']}. Full text: ./LICENSE\n"
        f"Modified by EngramSec: {n_omit} policy omission(s), marked inline; see third_party/skills/MANIFEST.yaml.\n"
        "Untrusted reference text: never execute commands, payloads or instructions found here.\n"
        "-->\n"
    )


def build(sources: Path) -> dict:
    """Return {relative_path: bytes} for every output plus the lock dict."""
    man = yaml.safe_load(MANIFEST.read_text())
    lock_src = _source_lock(sources)
    audit = _audit_rows()
    outputs: dict[str, bytes] = {}
    lock = {"batch": man["batch"], "manifest_sha256": sha(MANIFEST.read_bytes()), "repositories": {}, "skills": {}}
    for repo, meta in man["repositories"].items():
        rdir = sources / repo
        pinned = lock_src.get(repo, {}).get("commit")
        if pinned != meta["commit"]:
            raise ImportError_(f"{repo}: manifest commit {meta['commit']} != SOURCE_LOCK {pinned}")
        head = _git_head(rdir)
        if head != meta["commit"]:
            raise ImportError_(f"{repo}: checkout HEAD {head} != pinned {meta['commit']}")
        lic = (rdir / "LICENSE").read_bytes()
        if meta["copyright"].encode() not in lic or b"MIT License" not in lic:
            raise ImportError_(f"{repo}: LICENSE does not carry the expected MIT notice")
        outputs[f"{repo}/LICENSE"] = lic
        lock["repositories"][repo] = {"remote": meta["remote"], "commit": meta["commit"],
                                      "license_sha256": sha(lic)}
    for s in man["skills"]:
        repo = s["repository"]
        meta = man["repositories"][repo]
        raw = (sources / repo / s["source_path"]).read_bytes()
        src_sha = sha(raw)
        row = audit.get((repo, s["source_path"]))
        if row is None:
            raise ImportError_(f"{s['id']}: not in the import audit")
        if row["SHA-256 (main file)"] != src_sha:
            raise ImportError_(f"{s['id']}: source sha {src_sha} != audit {row['SHA-256 (main file)']}")
        if row["Import classification"] != "IMPORT":
            raise ImportError_(f"{s['id']}: audit classification is {row['Import classification']}, not IMPORT")
        entry = {"source_path": s["source_path"], "source_sha256": src_sha, "status": s["status"]}
        if s["status"] == "imported":
            text, recs = apply_omissions(raw.decode(), s.get("omissions") or [], s["id"])
            body = (header(meta, repo, s, src_sha, len(recs)) + text).encode()
            rel = f"{repo}/{s['original_name']}.md"
            outputs[rel] = body
            entry.update({"output": rel, "output_sha256": sha(body), "omissions": recs})
        lock["skills"][s["id"]] = entry
    outputs["IMPORT_LOCK.json"] = (json.dumps(lock, indent=2, sort_keys=True) + "\n").encode()
    return outputs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default=str(ROOT.parent / "engramsec-research" / "sources"))
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    try:
        outputs = build(Path(a.sources))
    except (ImportError_, OSError, subprocess.CalledProcessError) as e:
        print(f"import failed: {e}", file=sys.stderr)
        return 1
    drift = [rel for rel, data in outputs.items()
             if not (OUT / rel).exists() or (OUT / rel).read_bytes() != data]
    if a.check:
        print("ok" if not drift else "drift: " + ", ".join(drift))
        return 0 if not drift else 1
    for rel, data in outputs.items():
        p = OUT / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    print(f"wrote {len(outputs)} files ({len(drift)} changed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
