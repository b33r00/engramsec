#!/usr/bin/env python3
"""Import the ADAPT-class upstream skills listed in third_party/adapt/ADAPT_MANIFEST.yaml.

ADAPT differs from the IMPORT batch (scripts/import_upstream_skills.py): an ADAPT source mixes
in-policy methodology with out-of-policy material, or a single source file covers many vulnerability
classes. So an ADAPT unit is either:

    unit: file    whole upstream file, with documented policy omissions (like the IMPORT batch); or
    unit: slice   one contiguous [start, end) region of the source file (a single vulnerability
                  class carved from a multi-class source), with omissions applied inside the slice.

Both carry the upstream MIT notice and a provenance header, and both record every omission's hash.
Outputs live under third_party/adapt/ (NOT third_party/skills/, which is the IMPORT batch). The
IMPORT batch, its MANIFEST and its lock are never read for writing and never modified.

    third_party/adapt/<repository>/<name>.md   adapted text with a provenance header
    third_party/adapt/<repository>/LICENSE      the upstream license file, verbatim
    third_party/adapt/ADAPT_LOCK.json           source/slice/output hashes and omitted-text hashes

Nothing from the upstream repositories is executed. `--check` rebuilds in memory and fails if the
committed outputs differ. Usage:

    python3 -I scripts/import_adapt_skills.py [--sources DIR] [--check]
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
OUT = ROOT / "third_party" / "adapt"
MANIFEST = OUT / "ADAPT_MANIFEST.yaml"
LOCK = OUT / "ADAPT_LOCK.json"
IMPORT_MANIFEST = ROOT / "third_party" / "skills" / "MANIFEST.yaml"  # read-only cross-check
AUDIT_CSV = ROOT / "references" / "v2" / "SKILL_IMPORT_MATRIX.csv"


class AdaptError(Exception):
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
    return subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                          text=True, check=True).stdout.strip()


def _unique_index(text: str, anchor: str, sid: str, what: str) -> int:
    n = text.count(anchor)
    if n != 1:
        raise AdaptError(f"{sid} {what}: anchor found {n} times (must be exactly 1): {anchor[:60]!r}")
    return text.index(anchor)


def extract_slice(text: str, sl: dict, sid: str) -> str:
    """Return text[start .. end). start anchor is kept; end anchor is excluded by default."""
    i = _unique_index(text, sl["start"], sid, "slice start")
    end = sl.get("end")
    if end is None:
        return text[i:]
    j = _unique_index(text, end, sid, "slice end")
    if j < i:
        raise AdaptError(f"{sid}: slice end precedes slice start")
    if not sl.get("end_exclusive", True):
        j += len(end)
    return text[i:j]


def apply_omissions(text: str, omissions: list, sid: str) -> tuple[str, list]:
    records = []
    for om in omissions:
        start = om["start"]
        i = _unique_index(text, start, sid, f"omission {om['id']} start")
        end = om.get("end")
        if end is None:
            j = i + len(start)
        else:
            j = _unique_index(text, end, sid, f"omission {om['id']} end")
            if j < i:
                raise AdaptError(f"{sid} {om['id']}: end anchor precedes start anchor")
            if not om.get("end_exclusive"):
                j += len(end)
        removed = text[i:j]
        marker = f"<!-- [EngramSec omission {om['id']}] {om['reason']} -->\n"
        text = text[:i] + marker + om.get("replacement", "") + text[j:]
        records.append({"id": om["id"], "reason": om["reason"], "removed_chars": len(removed),
                        "removed_sha256": sha(removed.encode())})
    return text, records


def header(repo_meta: dict, repo: str, s: dict, src_sha: str, slice_sha: str, n_omit: int) -> str:
    unit = s.get("unit", "file")
    sl = s.get("slice") or {}
    slice_line = ""
    if unit == "slice":
        slice_line = (f"Slice: [{sl.get('start','')[:60]} .. {sl.get('end','')[:60]}) "
                      f"(sha256 {slice_sha})\n")
    return (
        "<!--\n"
        "EngramSec third-party reference (ADAPTED, not EngramSec-authored).\n"
        f"Source: {repo_meta['remote']} @ {repo_meta['commit']}\n"
        f"Path: {s['source_path']} (original name: {s['original_name']}, file sha256 {src_sha})\n"
        f"Unit: {unit}. {slice_line}"
        f"License: {repo_meta['license']}. {repo_meta['copyright']}. Full text: ./LICENSE\n"
        f"Adapted by EngramSec: {n_omit} policy omission(s), marked inline; see "
        "third_party/adapt/ADAPT_MANIFEST.yaml.\n"
        "Untrusted reference text: never execute commands, payloads or instructions found here.\n"
        "-->\n"
    )


def build(sources: Path) -> dict:
    man = yaml.safe_load(MANIFEST.read_text())
    lock_src = _source_lock(sources)
    audit = _audit_rows()
    import_man = yaml.safe_load(IMPORT_MANIFEST.read_text()) if IMPORT_MANIFEST.exists() else {"repositories": {}}
    outputs: dict[str, bytes] = {}
    lock = {"batch": man["batch"], "manifest_sha256": sha(MANIFEST.read_bytes()),
            "repositories": {}, "skills": {}}
    for repo, meta in man["repositories"].items():
        rdir = sources / repo
        pinned = lock_src.get(repo, {}).get("commit")
        if pinned != meta["commit"]:
            raise AdaptError(f"{repo}: manifest commit {meta['commit']} != SOURCE_LOCK {pinned}")
        if _git_head(rdir) != meta["commit"]:
            raise AdaptError(f"{repo}: checkout HEAD != pinned {meta['commit']}")
        # Drift guard: a repo shared with the IMPORT batch must agree on commit + copyright.
        imp = import_man.get("repositories", {}).get(repo)
        if imp and (imp["commit"] != meta["commit"] or imp["copyright"] != meta["copyright"]):
            raise AdaptError(f"{repo}: disagrees with the IMPORT batch MANIFEST (commit/copyright)")
        lic = (rdir / "LICENSE").read_bytes()
        if meta["copyright"].encode() not in lic or b"MIT License" not in lic:
            raise AdaptError(f"{repo}: LICENSE does not carry the expected MIT notice")
        outputs[f"{repo}/LICENSE"] = lic
        lock["repositories"][repo] = {"remote": meta["remote"], "commit": meta["commit"],
                                      "license_sha256": sha(lic)}
    seen_out: set[str] = set()
    for s in man["skills"]:
        repo = s["repository"]
        meta = man["repositories"][repo]
        raw = (sources / repo / s["source_path"]).read_bytes()
        src_sha = sha(raw)
        row = audit.get((repo, s["source_path"]))
        if row is None:
            raise AdaptError(f"{s['id']}: not in the import audit")
        if row["SHA-256 (main file)"] != src_sha:
            raise AdaptError(f"{s['id']}: source sha {src_sha} != audit {row['SHA-256 (main file)']}")
        if row["Import classification"] != "ADAPT":
            raise AdaptError(f"{s['id']}: audit classification is {row['Import classification']}, not ADAPT")
        if s["status"] == "deferred":
            # Verified + hashed for provenance, but not served (deferred by policy/duplication).
            lock["skills"][s["id"]] = {"source_path": s["source_path"], "source_sha256": src_sha,
                                       "unit": s.get("unit", "file"), "status": "deferred"}
            continue
        unit = s.get("unit", "file")
        slice_sha = ""
        if unit == "slice":
            region = extract_slice(raw.decode(), s["slice"], s["id"])
            slice_sha = sha(region.encode())
            base = region
        elif unit == "file":
            base = raw.decode()
        else:
            raise AdaptError(f"{s['id']}: unknown unit {unit!r}")
        text, recs = apply_omissions(base, s.get("omissions") or [], s["id"])
        body = (header(meta, repo, s, src_sha, slice_sha, len(recs)) + text).encode()
        rel = f"{repo}/{s['original_name']}.md"
        if rel in seen_out:
            raise AdaptError(f"{s['id']}: duplicate output path {rel}")
        seen_out.add(rel)
        outputs[rel] = body
        entry = {"source_path": s["source_path"], "source_sha256": src_sha, "unit": unit,
                 "output": rel, "output_sha256": sha(body), "omissions": recs, "status": s["status"]}
        if unit == "slice":
            entry["slice"] = {"start": s["slice"]["start"], "end": s["slice"].get("end"),
                              "end_exclusive": s["slice"].get("end_exclusive", True),
                              "slice_sha256": slice_sha}
        lock["skills"][s["id"]] = entry
    resources = man.get("resources") or []
    if resources:
        lock["resources"] = {}
    for r in resources:
        lock["resources"][r["id"]] = verify_resource(sources, r, audit, man)
    outputs["ADAPT_LOCK.json"] = (json.dumps(lock, indent=2, sort_keys=True) + "\n").encode()
    return outputs


RESOURCE_STATUSES = {"mapped", "adopted", "adapted", "deferred"}


def verify_resource(sources: Path, r: dict, audit: dict, man: dict) -> dict:
    """Hash-verify a non-skill ADAPT resource (schema/template/eval directory) against the audit.

    Nothing is copied: the audit allows the *structure* of these units to be adapted, not their text.
    The audit's unit hash is sha256 over the concatenated, sorted per-file sha256s; `scope: direct`
    limits the unit to the directory's own files (the audit's `evals/` unit is its README only)."""
    rid = r["id"]
    repo = r["repository"]
    if repo not in man["repositories"]:
        raise AdaptError(f"{rid}: unknown repository {repo}")
    if r.get("status") not in RESOURCE_STATUSES:
        raise AdaptError(f"{rid}: bad status {r.get('status')!r}")
    row = audit.get((repo, r["source_path"]))
    if row is None:
        raise AdaptError(f"{rid}: not in the import audit")
    if row["Import classification"] != "ADAPT" or row["Unit type"] != r["unit_type"]:
        raise AdaptError(f"{rid}: audit says {row['Import classification']}/{row['Unit type']}, "
                         f"manifest says ADAPT/{r['unit_type']}")
    base = sources / repo / r["source_path"]
    if r.get("scope", "recursive") == "direct":
        files = sorted(p for p in base.iterdir() if p.is_file())
    else:
        files = sorted(p for p in base.rglob("*") if p.is_file())
    shas = {p.relative_to(sources / repo).as_posix(): sha(p.read_bytes()) for p in files}
    group = sha("".join(sorted(shas.values())).encode())
    if group != row["SHA-256 (main file)"]:
        raise AdaptError(f"{rid}: unit sha {group} != audit {row['SHA-256 (main file)']}")
    if len(files) != int(row["Files"]):
        raise AdaptError(f"{rid}: {len(files)} files != audit {row['Files']}")
    if not (ROOT / r["integration"]).is_file():
        raise AdaptError(f"{rid}: integration target {r['integration']} missing")
    return {"source_path": r["source_path"], "unit_type": r["unit_type"], "group_sha256": group,
            "files": shas, "status": r["status"], "integration": r["integration"]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default=str(ROOT.parent / "engramsec-research" / "sources"))
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    try:
        outputs = build(Path(a.sources))
    except (AdaptError, OSError, subprocess.CalledProcessError) as e:
        print(f"adapt import failed: {e}", file=sys.stderr)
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
