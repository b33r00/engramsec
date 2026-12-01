"""Evidence integrity: append-only SHA-256 hash chain & tamper detection (Step 6).

    sessions/<slug>/integrity/
        manifest.jsonl   append-only hash chain (one canonical JSON event per line)
        manifest.lock    flock covering read-tail + append (no two writers chain
                         onto the same predecessor)
        state.json       incremental-verification cache (stat -> sha), invalidated
                         whenever (inode, mtime_ns, size) changes
        anchors/         exported chain-head checkpoints
        reports/         full verification reports (compact summaries go to Claude)
        incidents/       detailed tamper incident records
        exports/         manifest exports
        torn/            preserved fragments of torn (incomplete) final records

Event (canonical JSON: sorted keys, ',' ':' separators, UTF-8):
    {"v":1,"seq":n,"event":..., "engagement":slug, "artifact_id":id|null,
     "relative_path":path|null, "content_sha256":hex|null, "file_size":int|null,
     "ts":iso, "meta":{...}, "prev_hash":"GENESIS"|hex, "event_hash":hex}
    event_hash = SHA-256(canonical(event without event_hash))

Threat model (honest): the chain makes accidental corruption and partial or
naive tampering detectable (modified/removed/reordered/missing records,
modified evidence, metadata, capsules, findings edited out-of-band, rewritten
trace history). An attacker with unrestricted write access to the engagement
directory can rebuild the WHOLE chain consistently; only an anchor (chain
head) stored independently of the engagement directory detects that. Hashes
give integrity, not authenticity (no signatures/keys).

Rules: hashing streams files; original evidence is never modified or
normalized; broken manifests are reported, never auto-rewritten; a torn final
record (crash mid-append) is preserved under torn/ and a `recovery` event is
appended — valid history is untouched; no network access.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import session as sessionmod

VERSION = 1
GENESIS = "GENESIS"
FSYNC = os.environ.get("PENTEST_MCP_INTEGRITY_FSYNC", "1") != "0"
_EV_FILE = re.compile(r"^ev-[0-9a-f]{16}\.json$")
_EV_BLOB = re.compile(r"^(ev-[0-9a-f]{16})\.(?!json$)[A-Za-z0-9.]{1,20}$")
_SAFE_META = re.compile(r"^[A-Za-z0-9_.:@/#=+\-]{0,200}$")
TAMPER_ISSUES = {"modified_content", "removed_evidence", "event_modified", "broken_link", "missing_events",
                 "reordered_events", "unparseable_record", "cross_engagement_event", "capsule_modified",
                 "capsule_compromised", "finding_modified_out_of_band", "trace_history_modified",
                 "chain_rewritten_since_anchor", "chain_truncated_since_anchor", "payload_hash_mismatch",
                 "symlink", "cross_engagement_reference", "anchor_foreign"}


class IntegrityError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: Path) -> tuple[str, int]:
    """Streaming SHA-256 + size (never loads the file at once)."""
    import artifact_index
    return artifact_index.sha256_file(path), path.stat().st_size


def event_hash(ev: dict) -> str:
    return sha256_bytes(canonical({k: v for k, v in ev.items() if k != "event_hash"}))


def _slug(engagement: Optional[str]) -> str:
    slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
    if not slug:
        raise IntegrityError("No active engagement. Call session_start() first (or pass engagement=).")
    return slug


def _base(slug: str) -> Path:
    return sessionmod.SESSIONS_DIR / slug


def _dir(slug: str) -> Path:
    d = _base(slug) / "integrity"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _rel(slug: str, p: Path) -> str:
    return str(Path(os.path.abspath(p)).relative_to(os.path.abspath(_base(slug))))


@contextmanager
def _locked(slug: str):
    lock = open(_dir(slug) / "manifest.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def _clean_meta(meta: Optional[dict]) -> dict:
    """Integrity metadata carries ids, statuses, counts and hashes only."""
    out = {}
    import evidence
    for k, v in (meta or {}).items():
        if v is None or isinstance(v, (bool, int, float)):
            out[k] = v
        elif isinstance(v, list):
            out[k] = [x for x in (evidence.sanitize_text(str(i))[:120] for i in v[:50]) if _SAFE_META.match(x)]
        else:
            s = evidence.sanitize_text(str(v))[:200]
            out[k] = s if _SAFE_META.match(s) else "<redacted:free-text>"
    return out


# ====================================================================== append


def _tail(path: Path) -> tuple[Optional[dict], Optional[bytes], int]:
    """(last complete parsed event, torn fragment bytes, offset of fragment).
    A torn fragment is trailing bytes without a final newline."""
    if not path.exists() or path.stat().st_size == 0:
        return None, None, 0
    size = path.stat().st_size
    with open(path, "rb") as f:
        back = min(size, 1 << 20)
        f.seek(size - back)
        data = f.read()
    torn, torn_off = None, size
    if not data.endswith(b"\n"):
        cut = data.rfind(b"\n") + 1
        torn, torn_off = data[cut:], size - back + cut
        data = data[:cut]
    lines = [ln for ln in data.split(b"\n") if ln.strip()]
    last = None
    if lines:
        try:
            last = json.loads(lines[-1])
        except ValueError:
            last = {"_unparseable": True, "_raw_sha256": sha256_bytes(lines[-1]), "seq": None}
    return last, torn, torn_off


def _append_locked(slug: str, event: str, artifact_id=None, relative_path=None, content_sha256=None,
                   file_size=None, meta=None) -> dict:
    path = _dir(slug) / "manifest.jsonl"
    last, torn, torn_off = _tail(path)
    if torn:
        name = _recover_torn(slug, path, torn, torn_off)
        last, _, _ = _tail(path)
        _append_raw(path, _build(slug, last, "recovery", None, "integrity/manifest.jsonl", sha256_bytes(torn),
                                 len(torn), {"reason": "torn final record preserved; valid history unchanged",
                                             "preserved_as": f"torn/{name}"}))
        last, _, _ = _tail(path)
    ev = _build(slug, last, event, artifact_id, relative_path, content_sha256, file_size, meta)
    _append_raw(path, ev)
    return ev


def _recover_torn(slug: str, path: Path, torn: bytes, offset: int) -> str:
    """Preserve the fragment byte-for-byte, then cut it off the manifest so the
    next record starts on a fresh line. Only the incomplete trailing bytes
    (never a complete record) are removed; a `recovery` event documents it."""
    td = _dir(slug) / "torn"
    td.mkdir(exist_ok=True)
    name = f"manifest-torn-{int(time.time() * 1000)}-{offset}.bin"
    (td / name).write_bytes(torn)
    with open(path, "r+b") as f:
        f.truncate(offset)
        if FSYNC:
            os.fsync(f.fileno())
    return name


def _build(slug, last, event, artifact_id, relative_path, content_sha256, file_size, meta) -> dict:
    if last is None:
        seq, prev = 1, GENESIS
    elif last.get("_unparseable"):
        seq, prev = None, "UNPARSEABLE:" + last["_raw_sha256"]
    else:
        seq, prev = int(last.get("seq") or 0) + 1, last.get("event_hash") or GENESIS
    if seq is None:  # predecessor unreadable: continue counting from the line count, flag in meta
        seq = sum(1 for _ in open(_dir(slug) / "manifest.jsonl", "rb")) + 1
        meta = {**(meta or {}), "prev_unparseable": True}
    ev = {"v": VERSION, "seq": seq, "event": event, "engagement": slug, "artifact_id": artifact_id,
          "relative_path": relative_path, "content_sha256": content_sha256, "file_size": file_size,
          "ts": _now(), "meta": _clean_meta(meta), "prev_hash": prev}
    ev["event_hash"] = event_hash(ev)
    return ev


def _append_raw(path: Path, ev: dict) -> None:
    line = canonical(ev) + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    try:
        os.write(fd, line)  # single write of one complete line (O_APPEND)
        if FSYNC:
            os.fdatasync(fd)
    finally:
        os.close(fd)


def record(event: str, engagement: Optional[str] = None, artifact_id: Optional[str] = None,
           relative_path: Optional[str] = None, content_sha256: Optional[str] = None,
           file_size: Optional[int] = None, meta: Optional[dict] = None) -> Optional[dict]:
    """Append one chained event. Never raises into callers."""
    try:
        slug = _slug(engagement)
        with _locked(slug):
            return _append_locked(slug, event, artifact_id, relative_path, content_sha256, file_size, meta)
    except Exception:  # noqa: BLE001 - integrity bookkeeping must not break evidence storage
        return None


def record_file(event: str, path: Path, engagement: Optional[str] = None, artifact_id: Optional[str] = None,
                meta: Optional[dict] = None) -> Optional[dict]:
    """Hash a file (streaming) and chain an event for it."""
    try:
        path = Path(path)
        slug = sessionmod._slugify(engagement) if engagement else _slug_of_path(path)
        if path.is_symlink() or not path.exists():
            return None
        sha, size = sha256_file(path)
        return record(event, slug, artifact_id or path.name.split(".")[0], _rel(slug, path), sha, size, meta)
    except Exception:  # noqa: BLE001
        return None


def _slug_of_path(path: Path) -> str:
    rel = Path(os.path.abspath(path)).relative_to(os.path.abspath(sessionmod.SESSIONS_DIR))
    return rel.parts[0]


# ====================================================================== incremental cache


def _state_path(slug: str) -> Path:
    return _dir(slug) / "state.json"


def _load_state(slug: str) -> dict:
    try:
        st = json.loads(_state_path(slug).read_text())
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(slug: str, st: dict) -> None:
    p = _state_path(slug)
    tmp = p.with_name(p.name + f".tmp{os.getpid()}")
    tmp.write_text(json.dumps(st, separators=(",", ":")))
    tmp.replace(p)


def _sig(p: Path) -> list:
    s = p.stat()
    return [s.st_ino, s.st_mtime_ns, s.st_size]


def _hash_cached(slug: str, p: Path, cache: dict, full: bool, stats: dict) -> str:
    rel = _rel(slug, p)
    sig = _sig(p)
    c = cache.get(rel)
    if not full and c and c[:3] == sig:
        stats["cached"] += 1
        return c[3]
    sha, size = sha256_file(p)
    stats["hashed"] += 1
    stats["bytes"] += size
    cache[rel] = sig + [sha]
    return sha


# ====================================================================== reading the chain


def read_events(slug: str) -> tuple[list[dict], list[dict]]:
    """(events, problems) — problems for unparseable lines / torn tail."""
    path = _dir(slug) / "manifest.jsonl"
    events, problems = [], []
    if not path.exists():
        return events, problems
    with open(path, "rb") as f:
        data = f.read()
    lines = data.split(b"\n")
    torn = lines[-1] if lines and lines[-1] else b""
    for i, ln in enumerate(lines[:-1] if lines else [], start=1):
        if not ln.strip():
            continue
        try:
            ev = json.loads(ln)
            if not isinstance(ev, dict):
                raise ValueError
            ev["_line"] = i
            events.append(ev)
        except ValueError:
            problems.append({"issue": "unparseable_record", "line": i, "sha256": sha256_bytes(ln)})
    if torn:
        problems.append({"issue": "torn_final_record", "line": len(lines), "bytes": len(torn),
                         "note": "incomplete final write; preserved and recovered on the next append"})
    return events, problems


def _verify_chain(slug: str, events: list[dict]) -> list[dict]:
    issues = []
    prev_hash, prev_seq = GENESIS, 0
    for ev in events:
        body = {k: v for k, v in ev.items() if k != "_line"}
        seq = ev.get("seq")
        if ev.get("engagement") != slug:
            issues.append({"issue": "cross_engagement_event", "seq": seq, "line": ev["_line"],
                           "engagement": str(ev.get("engagement"))[:80]})
        if event_hash(body) != ev.get("event_hash"):
            issues.append({"issue": "event_modified", "seq": seq, "line": ev["_line"]})
        if not isinstance(seq, int):
            issues.append({"issue": "event_modified", "seq": seq, "line": ev["_line"], "detail": "bad seq"})
        elif seq <= prev_seq:
            issues.append({"issue": "reordered_events", "seq": seq, "after_seq": prev_seq, "line": ev["_line"]})
        elif seq != prev_seq + 1:
            issues.append({"issue": "missing_events", "seq": seq, "expected": prev_seq + 1, "line": ev["_line"],
                           "missing": seq - prev_seq - 1})
        if ev.get("prev_hash") != prev_hash and not str(ev.get("prev_hash", "")).startswith("UNPARSEABLE:"):
            issues.append({"issue": "broken_link", "seq": seq, "line": ev["_line"]})
        prev_hash = ev.get("event_hash")
        if isinstance(seq, int):
            prev_seq = max(prev_seq, seq)
    return issues


def head(slug: str) -> dict:
    events, _ = read_events(slug)
    if not events:
        return {"seq": 0, "event_hash": GENESIS}
    e = events[-1]
    return {"seq": e.get("seq"), "event_hash": e.get("event_hash"), "ts": e.get("ts")}


# ====================================================================== adoption of pre-existing files


def _evidence_files(slug: str) -> list[Path]:
    raw = _base(slug) / "raw"
    if not raw.exists():
        return []
    # symlinks (also dangling ones) are listed so verification can flag them; never followed
    return sorted(p for p in raw.iterdir() if (p.is_symlink() or p.is_file())
                  and (_EV_FILE.match(p.name) or _EV_BLOB.match(p.name)))


def _capsule_files(slug: str) -> list[Path]:
    d = _base(slug) / "findings" / "capsules"
    return sorted(p for p in d.glob("cap-*.json") if p.is_symlink() or p.is_file()) if d.exists() else []


def _finding_files(slug: str) -> list[Path]:
    d = _base(slug) / "findings"
    return sorted(d.glob("fnd-*.json")) if d.exists() else []


def adopt(engagement: Optional[str] = None) -> dict:
    """Record files that predate the manifest (evidence stored before Step 6)
    after checking their content address. Files whose payload hash fails are
    NOT adopted; they are reported as tampered instead."""
    import artifact_index as ai
    slug = _slug(engagement)
    events, _ = read_events(slug)
    known = {e.get("relative_path") for e in events if e.get("relative_path")}
    adopted, refused = 0, []
    raw = _base(slug) / "raw"
    for p in _evidence_files(slug) + _capsule_files(slug) + _finding_files(slug):
        rel = _rel(slug, p)
        if rel in known or p.is_symlink():
            continue
        if _EV_FILE.match(p.name):
            try:
                st, detail = ai.verify_record(json.loads(p.read_text()), p, raw)
            except (ValueError, OSError):
                st, detail = "modified", "unreadable"
            if st != "verified":
                refused.append({"path": rel, "status": st})
                continue
        ev = record_file("evidence_adopted" if p.parent.name == "raw" else
                         "capsule_adopted" if p.parent.name == "capsules" else "finding_adopted", p, slug,
                         meta={"note": "pre-existing file baselined at adoption"})
        adopted += 1 if ev else 0
    return {"adopted": adopted, "refused": refused}


# ====================================================================== capsules


def capsule_integrity(capsule: dict) -> str:
    return sha256_bytes(canonical({k: v for k, v in capsule.items()
                                   if k not in ("integrity_sha256", "integrity_status")}))


def evidence_file_hashes(evidence_id: str, engagement: Optional[str] = None) -> Optional[dict]:
    """Current file SHA-256 of an evidence sidecar (+ blob) — streaming."""
    slug = _slug(engagement)
    raw = _base(slug) / "raw"
    p = raw / f"{evidence_id}.json"
    if not re.fullmatch(r"ev-[0-9a-f]{16}", evidence_id or "") or not p.exists() or p.is_symlink():
        return None
    sha, size = sha256_file(p)
    out = {"evidence_id": evidence_id, "relative_path": _rel(slug, p), "file_sha256": sha, "file_size": size}
    try:
        bp = json.loads(p.read_text()).get("blob_path")
    except (ValueError, OSError):
        bp = None
    if bp:
        b = Path(bp)
        if b.exists() and not b.is_symlink() and os.path.abspath(b).startswith(os.path.abspath(raw) + os.sep):
            bsha, bsize = sha256_file(b)
            out.update({"blob_relative_path": _rel(slug, b), "blob_sha256": bsha, "blob_size": bsize})
    return out


def check_evidence(evidence_id: str, engagement: Optional[str] = None) -> dict:
    """Independent checks for one evidence id: content address (payload) +
    manifest file hash (covers metadata). {status: verified|modified|missing|
    unrecorded|unsafe, ...}. Uses the stat cache when the file is unchanged."""
    import artifact_index as ai
    slug = _slug(engagement)
    v = ai.verify_evidence(evidence_id, slug)
    if v["status"] != "verified":
        return {"status": v["status"], "id": evidence_id, "detail": v.get("detail")}
    p = _base(slug) / "raw" / f"{evidence_id}.json"
    rel = _rel(slug, p)
    latest = _latest_by_path(slug).get(rel)
    if latest is None:
        return {"status": "unrecorded", "id": evidence_id, "detail": "not yet in the integrity manifest"}
    st = _load_state(slug)
    stats = {"cached": 0, "hashed": 0, "bytes": 0}
    cache = st.setdefault("files", {})
    sha = _hash_cached(slug, p, cache, False, stats)
    if stats["hashed"]:
        _save_state(slug, st)
    if sha != latest.get("content_sha256"):
        return {"status": "modified", "id": evidence_id, "detail": "file hash differs from the manifest "
                                                                    "(content or metadata changed)"}
    return {"status": "verified", "id": evidence_id, "manifest_seq": latest.get("seq")}


_LATEST: dict = {}


def _latest_by_path(slug: str) -> dict:
    """{relative_path: latest event} — cached per manifest size."""
    p = _dir(slug) / "manifest.jsonl"
    size = p.stat().st_size if p.exists() else 0
    ino = p.stat().st_ino if p.exists() else 0
    c = _LATEST.get(slug)
    if c and c[0] == size and c[2] == ino:
        return c[1]
    events, _ = read_events(slug)
    out = {}
    for e in events:
        if e.get("relative_path") and e.get("event") not in ("tamper_detected", "recovery", "export",
                                                              "anchor_exported", "verification"):
            out[e["relative_path"]] = e
    _LATEST[slug] = (size, out, ino)
    return out


def verify_capsule(capsule: dict, engagement: Optional[str] = None) -> dict:
    """valid | compromised | legacy (pre-Step-6 capsule without hashes)."""
    slug = _slug(engagement)
    problems = []
    if capsule.get("integrity_sha256") is None:
        return {"status": "legacy", "problems": ["capsule predates integrity hashing (no integrity_sha256)"]}
    if capsule_integrity(capsule) != capsule.get("integrity_sha256"):
        problems.append("capsule content changed after creation (integrity hash mismatch)")
    if capsule.get("engagement") != slug:
        problems.append(f"capsule belongs to engagement {capsule.get('engagement')!r}")
    for ref in capsule.get("evidence_hashes") or []:
        cur = evidence_file_hashes(ref.get("evidence_id"), slug)
        if cur is None:
            problems.append(f"{ref.get('evidence_id')}: evidence missing")
            continue
        if cur["file_sha256"] != ref.get("file_sha256"):
            problems.append(f"{ref['evidence_id']}: evidence file changed since the capsule was built")
        if ref.get("blob_sha256") and cur.get("blob_sha256") != ref.get("blob_sha256"):
            problems.append(f"{ref['evidence_id']}: evidence blob changed since the capsule was built")
    return {"status": "compromised" if problems else "valid", "problems": problems}


# ====================================================================== verification


def _metric(slug, op, nbytes, secs):
    try:
        import metrics
        metrics.record("integrity", slug, op=op, bytes=nbytes, seconds=round(secs, 4))
    except Exception:  # noqa: BLE001
        pass


def evidence_verify(engagement: Optional[str] = None, full: bool = False, anchor: Optional[str] = None,
                    record_incidents: bool = True) -> dict:
    """Verify chain continuity + event hashes + evidence/capsule/finding/trace
    hashes + engagement ownership (+ anchor). Incremental by default (unchanged
    files served from the stat cache); full=True re-hashes everything. Returns
    a compact summary; the full report is written under integrity/reports/."""
    import artifact_index as ai
    import evidence
    slug = _slug(engagement)
    t0 = time.monotonic()
    adoption = adopt(slug)
    events, problems = read_events(slug)
    issues = list(problems) + _verify_chain(slug, events)
    latest = {}
    removed_ok = set()
    for e in events:
        rp = e.get("relative_path")
        if e.get("event") == "evidence_removed" and rp:
            removed_ok.add(rp)
        if rp and e.get("event") not in ("tamper_detected", "recovery", "export", "anchor_exported", "verification"):
            latest[rp] = e
    st = _load_state(slug)
    cache = st.setdefault("files", {})
    stats = {"cached": 0, "hashed": 0, "bytes": 0}
    base = _base(slug)
    raw = base / "raw"
    counts = {"evidence_files": 0, "verified": 0, "missing": 0, "modified": 0, "unrecorded": 0,
              "capsules_valid": 0, "capsules_invalid": 0, "capsules_legacy": 0, "findings": 0}
    present = set()
    for p in _evidence_files(slug) + _capsule_files(slug) + _finding_files(slug):
        rel = _rel(slug, p)
        present.add(rel)
        is_ev = p.parent.name == "raw"
        if is_ev:
            counts["evidence_files"] += 1
        if p.is_symlink():
            issues.append({"issue": "symlink", "path": rel})
            if is_ev:
                counts["modified"] += 1
            continue
        sha = _hash_cached(slug, p, cache, full, stats)
        ref = latest.get(rel)
        if ref is None:
            if is_ev:
                counts["unrecorded"] += 1
            issues.append({"issue": "unrecorded_file", "path": rel, "sha256": sha})
            continue
        if sha != ref.get("content_sha256"):
            kind = "capsule_modified" if p.parent.name == "capsules" else \
                "finding_modified_out_of_band" if p.parent.name == "findings" else "modified_content"
            issues.append({"issue": kind, "path": rel, "expected": ref.get("content_sha256"), "actual": sha,
                           "manifest_seq": ref.get("seq")})
            if is_ev:
                counts["modified"] += 1
            continue
        if is_ev and _EV_FILE.match(p.name):
            try:
                pst, detail = ai.verify_record(json.loads(p.read_text()), p, raw)
            except (ValueError, OSError):
                pst, detail = "modified", "unreadable"
            if pst != "verified":
                issues.append({"issue": "payload_hash_mismatch", "path": rel, "detail": detail})
                counts["modified"] += 1
                continue
        if is_ev:
            counts["verified"] += 1
    for rel, ev in latest.items():
        if rel in present or rel in removed_ok:
            continue
        if rel.startswith("raw/"):
            counts["missing"] += 1
            issues.append({"issue": "removed_evidence", "path": rel, "artifact_id": ev.get("artifact_id"),
                           "manifest_seq": ev.get("seq")})
        elif rel.startswith("findings/"):
            issues.append({"issue": "removed_evidence", "path": rel, "manifest_seq": ev.get("seq")})
    # capsules: integrity hash + referenced evidence
    capsules = []
    for p in _capsule_files(slug):
        try:
            cap = json.loads(p.read_text())
        except (ValueError, OSError):
            counts["capsules_invalid"] += 1
            issues.append({"issue": "capsule_modified", "path": _rel(slug, p), "detail": "unreadable"})
            continue
        v = verify_capsule(cap, slug)
        capsules.append({"capsule_id": cap.get("capsule_id"), "status": v["status"]})
        if v["status"] == "valid":
            counts["capsules_valid"] += 1
        elif v["status"] == "legacy":
            counts["capsules_legacy"] += 1
        else:
            counts["capsules_invalid"] += 1
            issues.append({"issue": "capsule_compromised", "capsule_id": cap.get("capsule_id"),
                           "problems": v["problems"][:5]})
    # findings: referenced evidence must exist in THIS engagement
    try:
        for f in evidence.list_findings(engagement=slug):
            counts["findings"] += 1
            for eid in f.get("evidence_ids") or []:
                if (raw / f"{eid}.json").exists():
                    continue
                other = [d.name for d in sessionmod.SESSIONS_DIR.iterdir()
                         if d.is_dir() and d.name != slug and (d / "raw" / f"{eid}.json").exists()]
                issues.append({"issue": "cross_engagement_reference" if other else "missing_evidence_reference",
                               "finding_id": f["finding_id"], "evidence_id": eid,
                               **({"other_engagement": other[0]} if other else {})})
    except evidence.EvidenceError:
        pass
    # trace history: every snapshot's prefix must still hash the same
    trace = base / "trace.ndjson"
    snaps = [e for e in events if e.get("event") == "trace_snapshot"]
    if snaps:
        s = snaps[-1]
        size = int(s.get("file_size") or 0)
        if not trace.exists() or trace.stat().st_size < size:
            issues.append({"issue": "trace_history_modified", "detail": "trace shorter than at snapshot",
                           "manifest_seq": s.get("seq")})
        elif _prefix_sha(trace, size) != s.get("content_sha256"):
            issues.append({"issue": "trace_history_modified", "detail": "trace prefix hash differs from snapshot",
                           "manifest_seq": s.get("seq")})
        stats["bytes"] += size
    anchor_result = compare_anchor(slug, anchor, events) if anchor else None
    if anchor_result and anchor_result.get("issue"):
        issues.append(anchor_result)
    _save_state(slug, st)
    tamper = [i for i in issues if i["issue"] in TAMPER_ISSUES or i["issue"] == "missing_evidence_reference"]
    status = "tampered" if tamper else ("warnings" if issues else "ok")
    hd = {"seq": events[-1].get("seq"), "event_hash": events[-1].get("event_hash")} if events else \
        {"seq": 0, "event_hash": GENESIS}
    secs = time.monotonic() - t0
    report = {"engagement": slug, "verified_at": _now(), "mode": "full" if full else "incremental",
              "status": status, "chain_head": hd, "events": len(events), "counts": counts,
              "issues": issues, "capsules": capsules, "adoption": adoption, "anchor": anchor_result,
              "hashing": {**stats, "seconds": round(secs, 3)}}
    rdir = _dir(slug) / "reports"
    rdir.mkdir(exist_ok=True)
    rpath = rdir / f"verify-{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}-{int(time.time() * 1000) % 1000}.json"
    rpath.write_text(json.dumps(report, indent=1, default=str))
    incident = None
    if tamper and record_incidents:
        incident = _incident(slug, tamper, rpath)
    _metric(slug, "verify_full" if full else "verify", stats["bytes"], secs)
    by_issue: dict = {}
    for i in issues:
        by_issue[i["issue"]] = by_issue.get(i["issue"], 0) + 1
    return {"status": "ok", "integrity": status, "engagement": slug, "mode": report["mode"],
            "chain_head": hd, "events": len(events), "counts": counts, "issues_by_type": by_issue,
            "issues_sample": issues[:8], "issues_total": len(issues), "anchor": anchor_result,
            "hashing": report["hashing"], "report_path": _rel(slug, rpath),
            "incident_path": incident,
            "note": "Integrity, not authenticity: a full chain rebuild by someone with write access is only "
                    "detectable against an independently stored anchor (evidence_anchor)."}


def _prefix_sha(path: Path, size: int) -> str:
    h = hashlib.sha256()
    left = size
    with open(path, "rb") as f:
        while left > 0:
            b = f.read(min(1 << 20, left))
            if not b:
                break
            h.update(b)
            left -= len(b)
    return h.hexdigest()


def _incident(slug: str, tamper: list, report_path: Path) -> str:
    """Detailed incident record + one chained tamper_detected event per NEW
    issue (issues already recorded earlier are not re-chained). Original
    files are never touched."""
    events, _ = read_events(slug)
    seen = {(e.get("meta") or {}).get("fingerprint") for e in events if e.get("event") == "tamper_detected"}
    idir = _dir(slug) / "incidents"
    idir.mkdir(exist_ok=True)
    path = idir / f"incident-{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}.json"
    path.write_text(json.dumps({"engagement": slug, "detected_at": _now(), "issues": tamper,
                                "verification_report": _rel(slug, report_path),
                                "preservation": "original files left in place, unmodified; copies are not "
                                                "made automatically — snapshot the engagement directory "
                                                "before investigating",
                                "next_steps": ["compare with an independently stored anchor (evidence_anchor)",
                                               "do not present affected evidence or capsules as verified",
                                               "re-acquire evidence if the target is still in scope"]},
                               indent=1, default=str))
    for i in tamper:
        fp = sha256_bytes(canonical({k: v for k, v in i.items() if k not in ("line",)}))[:24]
        if fp in seen:
            continue
        seen.add(fp)
        record("tamper_detected", slug, i.get("artifact_id") or i.get("capsule_id") or i.get("finding_id"),
               i.get("path"), i.get("actual"), None,
               {"issue": i["issue"], "fingerprint": fp, "incident": path.name, "manifest_seq": i.get("manifest_seq")})
    return _rel(slug, path)


def evidence_integrity_status(engagement: Optional[str] = None) -> dict:
    """Compact status (incremental verification; no incident events)."""
    v = evidence_verify(engagement, full=False, record_incidents=False)
    c = v["counts"]
    return {"status": "ok", "engagement": v["engagement"], "overall": v["integrity"],
            "evidence_files": c["evidence_files"], "verified_files": c["verified"], "missing_files": c["missing"],
            "modified_files": c["modified"], "unrecorded_files": c["unrecorded"],
            "valid_capsules": c["capsules_valid"], "invalid_capsules": c["capsules_invalid"],
            "legacy_capsules": c["capsules_legacy"], "integrity_events": v["events"], "chain_head": v["chain_head"],
            "issues_by_type": v["issues_by_type"], "report_path": v["report_path"]}


# ====================================================================== manifest export & anchors


def evidence_manifest(engagement: Optional[str] = None, export: bool = True, seq_from: Optional[int] = None,
                      limit: int = 20, event: Optional[str] = None, issues_only: bool = False) -> dict:
    """Export the full manifest to integrity/exports/ (returns the path, not the
    content) and/or return a small selective page of events."""
    slug = _slug(engagement)
    events, problems = read_events(slug)
    out = {"status": "ok", "engagement": slug, "events": len(events), "chain_head": head(slug),
           "problems": problems[:10]}
    if export:
        xd = _dir(slug) / "exports"
        xd.mkdir(exist_ok=True)
        src = _dir(slug) / "manifest.jsonl"
        dst = xd / f"manifest-{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}.jsonl"
        data = src.read_bytes() if src.exists() else b""
        dst.write_bytes(data)  # byte-identical copy; originals untouched
        out["export_path"] = _rel(slug, dst)
        out["export_sha256"] = sha256_bytes(data)
        out["export_bytes"] = len(data)
        record("export", slug, None, _rel(slug, dst), out["export_sha256"], len(data), {"what": "manifest"})
    sel = events
    if seq_from is not None:
        sel = [e for e in sel if isinstance(e.get("seq"), int) and e["seq"] >= int(seq_from)]
    if event:
        sel = [e for e in sel if e.get("event") == event]
    if issues_only:
        sel = [e for e in sel if e.get("event") in ("tamper_detected", "recovery", "tamper_quarantined")]
    out["page"] = [{k: v for k, v in e.items() if k != "_line"} for e in sel[:max(0, min(int(limit), 200))]]
    out["page_total"] = len(sel)
    return out


def _trace_snapshot(slug: str) -> Optional[dict]:
    trace = _base(slug) / "trace.ndjson"
    if not trace.exists():
        return None
    size = trace.stat().st_size
    sha = _prefix_sha(trace, size)
    events, _ = read_events(slug)
    snaps = [e for e in events if e.get("event") == "trace_snapshot"]
    if snaps and snaps[-1].get("file_size") == size and snaps[-1].get("content_sha256") == sha:
        return snaps[-1]
    return record("trace_snapshot", slug, "trace", "trace.ndjson", sha, size, {"note": "append-only prefix"})


def evidence_anchor(engagement: Optional[str] = None, out_path: Optional[str] = None) -> dict:
    """Export a chain-head checkpoint. Store a copy OUTSIDE the engagement
    directory (other disk, password manager, ticket, printed hash) — only an
    independently stored anchor can reveal a complete chain rebuild."""
    slug = _slug(engagement)
    _trace_snapshot(slug)
    hd = head(slug)
    events, _ = read_events(slug)
    anchor = {"type": "pentest-mcp/integrity-anchor/v1", "engagement": slug, "seq": hd["seq"],
              "event_hash": hd["event_hash"], "events": len(events), "created_at": _now(),
              "evidence_files": len([p for p in _evidence_files(slug) if _EV_FILE.match(p.name)])}
    anchor["anchor_sha256"] = sha256_bytes(canonical(anchor))
    ad = _dir(slug) / "anchors"
    ad.mkdir(exist_ok=True)
    local = ad / f"anchor-{hd['seq']}-{time.strftime('%Y%m%dT%H%M%S')}.json"
    local.write_text(json.dumps(anchor, indent=1))
    written = [_rel(slug, local)]
    if out_path:
        op = Path(out_path).expanduser()
        if op.is_dir():
            op = op / local.name
        if op.exists() and op.is_symlink():
            raise IntegrityError("refusing to write the anchor through a symlink")
        op.write_text(json.dumps(anchor, indent=1))
        written.append(str(op))
    record("anchor_exported", slug, None, _rel(slug, local), anchor["anchor_sha256"], None,
           {"anchored_seq": hd["seq"], "external_copy": bool(out_path)})
    return {"status": "ok", "anchor": anchor, "written": written,
            "advice": "Keep a copy outside this machine/engagement directory; verify later with "
                      "evidence_verify(anchor=<path>)."}


def compare_anchor(slug: str, anchor_path: str, events: Optional[list] = None) -> dict:
    try:
        a = json.loads(Path(anchor_path).expanduser().read_text())
    except (OSError, ValueError) as e:
        return {"issue": "anchor_unreadable", "detail": str(e)[:120]}
    body = {k: v for k, v in a.items() if k != "anchor_sha256"}
    if sha256_bytes(canonical(body)) != a.get("anchor_sha256"):
        return {"issue": "anchor_unreadable", "detail": "anchor file itself was modified"}
    if a.get("engagement") != slug:
        return {"issue": "anchor_foreign", "detail": f"anchor is for engagement {a.get('engagement')!r}"}
    if events is None:
        events, _ = read_events(slug)
    by_seq = {e.get("seq"): e for e in events}
    seq = a.get("seq")
    if seq == 0:
        return {"anchor_match": True, "anchored_seq": 0}
    e = by_seq.get(seq)
    if e is None:
        return {"issue": "chain_truncated_since_anchor", "anchored_seq": seq,
                "current_head": events[-1].get("seq") if events else 0}
    if e.get("event_hash") != a.get("event_hash"):
        return {"issue": "chain_rewritten_since_anchor", "anchored_seq": seq,
                "detail": "the event at the anchored sequence has a different hash — history was rebuilt"}
    return {"anchor_match": True, "anchored_seq": seq, "events_since": (events[-1].get("seq") or 0) - seq}
