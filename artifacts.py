"""Generic artifact retrieval over the engagement's local storage (P6 close-out).

Five read-only operations, shared by the MCP server, the ctf-recon CLI and the
standalone scripts:

    artifact_list      compact, filtered, paginated rows (id, kind, tool, target,
                       created_at, size, path, one-line summary) — newest first
    artifact_search    text/regex search across evidence (+ blob text files and
                       findings); returns ids + bounded, sanitized snippets
    artifact_read      SELECTIVE read of one artifact: a dotted field, a char
                       window (offset/length) or a line window, or grep lines —
                       always paginated and sanitized, never the whole blob
    artifact_metadata  structure + sizes of an artifact (field tree), hashes,
                       paths and back-references (findings, trace runs,
                       inventory endpoints) — no content
    asset_show         binary assets (screenshots, raw output files): path, type,
                       size, image dimensions — never the bytes; open the file
                       with a viewer/Read tool if needed

Design
------
* Uses the existing P4 layout (sessions/<slug>/raw/ev-*.json + blobs, findings/,
  findings/capsules/); nothing is moved. A small append-only index
  (raw/_index.ndjson) caches per-artifact metadata; it is reconciled against the
  directory on every call, so evidence written by any process (or before this
  module existed) is picked up automatically.
* Large raw outputs never enter the model context implicitly: list/search/
  metadata return compact rows; read returns at most MAX_READ chars per call
  with next_offset / next_line for paging.
* Everything returned is passed through the shared redaction (tokens, JWTs,
  auth headers, sensitive key=value pairs). Raw evidence on disk stays verbatim.
"""
from __future__ import annotations

import fcntl
import json
import re
import struct
from pathlib import Path
from typing import Any, Optional

import evidence
import session as sessionmod

DEFAULT_READ = 4000
MAX_READ = 20000
MAX_SEARCH_FILE = 20 * 1024 * 1024
_EV_RE = re.compile(r"^ev-[0-9a-f]{16}\.json$")
_TEXT_EXT = {".txt", ".json", ".jsonl", ".ndjson", ".xml", ".html", ".csv", ".log", ".md"}
_IMG_MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
             ".webp": "image/webp"}


class ArtifactError(RuntimeError):
    pass


def _redact(text: str, content_type: str = "") -> str:
    from tools import webcore  # lazy: keep artifacts importable without the web stack loaded
    return webcore.sanitize_body(text, content_type)


def _raw_dir(engagement: Optional[str]) -> Path:
    base = sessionmod.engagement_dir(engagement)
    if base is None:
        raise ArtifactError("No active engagement. Call session_start() first (or pass engagement=).")
    d = base / "raw"
    d.mkdir(parents=True, exist_ok=True)
    return d


# ---- index ----


def _summarize(rec: dict) -> str:
    kind = rec.get("kind")
    try:
        if kind == "command":
            cmd = " ".join(evidence.sanitize_cmd(rec.get("command") or [])[:8])
            return f"$ {cmd[:120]} -> rc={rec.get('returncode')}, stdout {len(rec.get('stdout') or '')} chars"
        if kind == "http":
            rq, rs = rec.get("request") or {}, rec.get("response") or {}
            from tools import webcore
            st = rs.get("status") if rs else f"error: {str(rec.get('error'))[:60]}"
            return f"{rq.get('method')} {webcore.sanitize_url(rq.get('url', ''))[:120]} -> {st} " \
                   f"({rs.get('body_length', 0) if rs else 0} bytes)"
        if kind == "web_results":
            return f"{len(rec.get('discoveries') or rec.get('found') or [])} normalized discoveries"
        if kind == "http_diff":
            return f"diff verdict={((rec.get('comparison') or {}).get('verdict'))}"
        if kind == "jwt_analysis":
            return f"{len(rec.get('analyses') or [])} JWT analysis(es)"
        if kind == "proxy_log":
            n = sum(len(a.get("log") or []) for a in rec.get("attempts") or [])
            return f"scope-proxy log, {n} decisions"
        if rec.get("blob_path"):
            meta = rec.get("meta") or {}
            return f"{kind} blob {Path(rec['blob_path']).suffix} " + \
                   ", ".join(f"{k}={v}" for k, v in list(meta.items())[:3] if not isinstance(v, (dict, list)))
        if kind == "tool_output":
            out = rec.get("output") or {}
            return f"tool output status={out.get('status')} keys={list(out)[:6]}"
    except Exception:  # noqa: BLE001 - a summary must never break listing
        pass
    return "keys: " + ", ".join(k for k in list(rec)[:8])


def _entry(path: Path, rec: dict) -> dict:
    blob = rec.get("blob_path")
    size = path.stat().st_size + (Path(blob).stat().st_size if blob and Path(blob).exists() else 0)
    target = rec.get("target") or ""
    if "://" in str(target):
        from tools import webcore
        target = webcore.sanitize_url(target)
    return {"id": rec.get("evidence_id") or path.stem, "kind": rec.get("kind"), "tool": rec.get("tool"),
            "target": evidence.sanitize_text(str(target))[:200], "created_at": rec.get("created_at"),
            "size_bytes": size, "path": str(path), "blob_path": blob, "summary": _summarize(rec)}


def _index(engagement: Optional[str]) -> list[dict]:
    raw = _raw_dir(engagement)
    idx_path, lock_path = raw / "_index.ndjson", raw / "_index.lock"
    with open(lock_path, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            entries: dict[str, dict] = {}
            if idx_path.exists():
                for ln in idx_path.read_text().splitlines():
                    try:
                        e = json.loads(ln)
                        entries[e["id"]] = e
                    except (ValueError, KeyError):
                        continue
            new = []
            for p in raw.iterdir():
                if not _EV_RE.match(p.name) or p.stem in entries:
                    continue
                try:
                    rec = json.loads(p.read_text())
                except (ValueError, OSError):
                    continue
                if not isinstance(rec, dict) or "evidence_id" not in rec:
                    continue  # legacy raw .json blob without sidecar
                e = _entry(p, rec)
                entries[e["id"]] = e
                new.append(e)
            if new:
                with open(idx_path, "a") as f:
                    for e in new:
                        f.write(json.dumps(e, default=str) + "\n")
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
    try:  # Step 3: index metadata cache effectiveness
        import metrics
        metrics.record("artifact_index", engagement, hits=len(entries) - len(new), misses=len(new))
    except Exception:  # noqa: BLE001
        pass
    return sorted(entries.values(), key=lambda e: e.get("created_at") or "", reverse=True)


def _load(aid: str, engagement: Optional[str]) -> tuple[dict, Path]:
    if not re.fullmatch(r"ev-[0-9a-f]{16}", aid or ""):
        if re.fullmatch(r"cap-[0-9a-f]{12}", aid or ""):
            cap = evidence.get_capsule(aid, engagement)
            if cap:
                return {"evidence_id": aid, "kind": "capsule", **cap}, \
                    _raw_dir(engagement).parent / "findings" / "capsules" / f"{aid}.json"
        raise ArtifactError(f"not an artifact id: {aid!r} (expected ev-<16 hex> or cap-<12 hex>)")
    raw = _raw_dir(engagement)
    p = raw / f"{aid}.json"
    if not p.exists():
        raise ArtifactError(f"no such artifact: {aid}")
    if p.is_symlink() or not p.resolve().is_relative_to(raw.resolve()):
        raise ArtifactError(f"refusing {aid}: symlink or path outside the engagement evidence directory")
    rec = json.loads(p.read_text())
    bp = rec.get("blob_path")
    if bp and (Path(bp).is_symlink() or not Path(bp).resolve().is_relative_to(raw.resolve())):
        rec = {**rec, "blob_path": None, "blob_path_rejected": "outside engagement evidence directory or symlink"}
    return rec, p


# ---- list ----


def artifact_list(kind: Optional[str] = None, tool: Optional[str] = None,
                  target_contains: Optional[str] = None, since: Optional[str] = None,
                  limit: int = 20, offset: int = 0, engagement: Optional[str] = None,
                  type: Optional[str] = None, scope_status: Optional[str] = None, until: Optional[str] = None,
                  finding: Optional[str] = None, service: Optional[str] = None, endpoint: Optional[str] = None,
                  doc_type: str = "evidence") -> dict:
    """Compact rows from the SQLite artifact index (Step 4), newest first.
    doc_type: evidence (default) | finding | hypothesis | endpoint | service |
    web_service | vhost | capsule | methodology | run | all."""
    import artifact_index as ai
    limit = max(1, min(int(limit), 200))
    res = ai.list_docs(engagement, limit=limit, offset=offset, kind=kind, tool=tool, target=target_contains,
                       since=since, until=until, type=type, scope_status=scope_status, finding=finding,
                       service=service, endpoint=endpoint, doc_types=None if doc_type == "all" else [doc_type])
    keys = ("id", "kind", "tool", "target", "created_at", "size_bytes", "summary", "name", "type", "scope_status")
    rows = [{k: r.get(k) for k in keys} | ({"doc_type": r["doc_type"]} if doc_type == "all" else {})
            | ({"integrity": r["integrity"]} if r.get("integrity") else {}) for r in res["rows"]]
    return {"status": "ok", "total": res["total"], "offset": offset, "count": len(rows),
            "more": offset + len(rows) < res["total"], "by_kind": res["by_kind"], "by_type": res["by_type"],
            "artifacts": rows,
            "hint": "artifact_metadata(id) for structure, artifact_read(id, field=..) for content, "
                    "artifact_related(id) for provenance."}


# ---- metadata ----


def _tree(v: Any, depth: int = 0) -> Any:
    if isinstance(v, dict):
        if depth >= 3:
            return {"type": "object", "keys": len(v)}
        return {k: _tree(x, depth + 1) for k, x in list(v.items())[:60]}
    if isinstance(v, list):
        out = {"type": "list", "len": len(v)}
        if v and depth < 3:
            out["item"] = _tree(v[0], depth + 1)
        return out
    if isinstance(v, str):
        return {"type": "str", "chars": len(v), "lines": v.count("\n") + 1 if v else 0}
    return {"type": type(v).__name__}


def _references(aid: str, engagement: Optional[str]) -> dict:
    import artifact_index as ai
    refs = {"findings": [], "trace_runs": [], "endpoints": [], "services": [], "hypotheses": [], "capsules": []}
    try:
        ai.sync(engagement)
        for e in ai.relations(aid, engagement)["edges"]:
            other = e["src"] if e["dst"] == aid else e["dst"]
            for prefix, key in (("fnd-", "findings"), ("run-", "trace_runs"), ("ep-", "endpoints"),
                                ("srv-", "services"), ("svc-", "services"), ("hyp-", "hypotheses"),
                                ("cap-", "capsules")):
                if other.startswith(prefix) and other not in refs[key]:
                    refs[key].append(other)
    except Exception:  # noqa: BLE001
        pass
    return {k: v[:50] for k, v in refs.items()}


def artifact_metadata(artifact_id: str, engagement: Optional[str] = None) -> dict:
    rec, path = _load(artifact_id, engagement)
    blob = rec.get("blob_path")
    fields = {k: _tree(v) for k, v in rec.items()
              if k not in ("evidence_id", "kind", "tool", "target", "created_at", "sha256", "immutable",
                           "blob_path")}
    out = {"status": "ok", "id": artifact_id, "kind": rec.get("kind"), "tool": rec.get("tool"),
           "target": evidence.sanitize_text(str(rec.get("target") or ""))[:200],
           "created_at": rec.get("created_at"), "sha256": rec.get("sha256"),
           "immutable": rec.get("immutable"), "path": str(path), "size_bytes": path.stat().st_size,
           "fields": fields, "references": _references(artifact_id, engagement)}
    if blob:
        bp = Path(blob)
        out["blob"] = {"path": blob, "size_bytes": bp.stat().st_size if bp.exists() else None,
                       "text": bp.suffix.lower() in _TEXT_EXT or bp.name.endswith(".raw.json")}
    try:
        import artifact_index as ai
        row = ai.get_docs([artifact_id], engagement, do_sync=False).get(artifact_id) or {}
        out["index"] = {k: row.get(k) for k in ("name", "type", "scope_status")} if row else None
        if artifact_id.startswith("ev-"):
            out["integrity"] = ai.verify_evidence(artifact_id, engagement)["status"]
    except Exception:  # noqa: BLE001
        pass
    out["read_hint"] = {"default_field": _default_field(rec),
                        "example": f"artifact_read('{artifact_id}', field='{_default_field(rec) or ''}', "
                                   f"limit={DEFAULT_READ})"}
    return out


# ---- read ----


def _default_field(rec: dict) -> Optional[str]:
    kind = rec.get("kind")
    if rec.get("blob_path"):
        return "blob"
    if kind == "command":
        return "stdout"
    if kind == "http":
        return "response.body"
    if kind == "http_diff":
        return "unified_diff"
    return None


def _resolve(rec: dict, field: str) -> Any:
    cur: Any = rec
    for part in field.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.lstrip("-").isdigit() and -len(cur) <= int(part) < len(cur):
            cur = cur[int(part)]
        else:
            raise ArtifactError(f"field {field!r} not found (failed at {part!r}); see artifact_metadata")
    return cur


def _field_text(rec: dict, field: Optional[str]) -> tuple[str, str]:
    """Return (text, content_type) for the selected field."""
    field = field or _default_field(rec)
    if field == "blob":
        bp = Path(rec.get("blob_path") or "")
        if not bp.exists():
            raise ArtifactError("artifact has no blob file")
        if not (bp.suffix.lower() in _TEXT_EXT or bp.name.endswith(".raw.json")):
            raise ArtifactError(f"blob is binary ({bp.suffix}); use asset_show for its path/metadata")
        return bp.read_text(errors="replace"), "application/json" if ".json" in bp.name else "text/plain"
    if field is None:
        val: Any = {k: v for k, v in rec.items() if k != "blob_path"}
    else:
        val = _resolve(rec, field)
    if isinstance(val, str):
        ct = ""
        if field and field.endswith("body"):
            hdrs = (rec.get("response") or {}).get("headers") or {}
            ct = next((v for k, v in hdrs.items() if k.lower() == "content-type"), "")
        return val, ct
    return json.dumps(val, indent=1, default=str), "application/json"


def artifact_read(artifact_id: str, field: Optional[str] = None, offset: int = 0,
                  limit: int = DEFAULT_READ, start_line: Optional[int] = None,
                  max_lines: Optional[int] = None, grep: Optional[str] = None,
                  engagement: Optional[str] = None, allow_unverified: bool = False) -> dict:
    """Selective, paginated, sanitized read of one artifact field.
    Modes: char window (offset/limit) | line window (start_line/max_lines) |
    grep (regex -> matching lines with numbers, max 200). Evidence integrity is
    verified first (cached per file state); modified evidence is refused unless
    allow_unverified=True, in which case the response is marked."""
    integrity = None
    if re.fullmatch(r"ev-[0-9a-f]{16}", artifact_id or ""):
        import evidence_integrity as ei  # content address + manifest file hash (covers metadata)
        v = ei.check_evidence(artifact_id, engagement)
        integrity = "verified" if v["status"] in ("verified", "unrecorded") else v["status"]
        if integrity == "missing":
            raise ArtifactError(f"no such artifact: {artifact_id}")
        if integrity != "verified" and not allow_unverified:
            raise ArtifactError(f"integrity check failed for {artifact_id}: {integrity} ({v.get('detail')}). "
                                "The original file is preserved; pass allow_unverified=True to inspect it anyway.")
    sink: dict = {}
    out = _artifact_read(artifact_id, field, offset, limit, start_line, max_lines, grep, engagement, sink)
    if integrity:
        out["integrity"] = integrity
    try:
        import metrics
        full = out.get("mode") in ("chars", "lines") and out.get("next_offset") is None \
            and out.get("next_line") is None and (out.get("offset", 0) == 0) and (out.get("start_line", 1) == 1)
        metrics.record("artifact_read", engagement, artifact_id=artifact_id, bytes_read=sink.get("bytes_read", 0),
                       bytes_returned=len(json.dumps(out, default=str).encode()), full=bool(full),
                       kind=out.get("mode"))
    except Exception:  # noqa: BLE001
        pass
    return out


def _artifact_read(artifact_id, field, offset, limit, start_line, max_lines, grep, engagement, sink) -> dict:
    rec, _ = _load(artifact_id, engagement)
    raw_text, ct = _field_text(rec, field)
    sink["bytes_read"] = len(raw_text.encode(errors="replace"))
    text = _redact(raw_text, ct)
    total_chars = len(text)
    lines = text.splitlines()
    base = {"status": "ok", "id": artifact_id, "field": field or _default_field(rec) or "(record)",
            "total_chars": total_chars, "total_lines": len(lines), "sanitized": True}
    if grep:
        try:
            rx = re.compile(grep, re.I)
        except re.error as e:
            raise ArtifactError(f"bad regex: {e}")
        hits = [{"line": i + 1, "text": ln[:400]} for i, ln in enumerate(lines) if rx.search(ln)]
        return {**base, "mode": "grep", "pattern": grep, "matches": len(hits), "lines": hits[:200],
                "truncated": len(hits) > 200}
    if start_line is not None or max_lines is not None:
        s = max(1, int(start_line or 1))
        n = max(1, min(int(max_lines or 100), 1000))
        chunk = lines[s - 1: s - 1 + n]
        body = "\n".join(chunk)
        if len(body) > MAX_READ:
            body = body[:MAX_READ]
        nxt = s + len(chunk)
        return {**base, "mode": "lines", "start_line": s, "returned_lines": len(chunk), "text": body,
                "next_line": nxt if nxt <= len(lines) else None}
    offset = max(0, int(offset))
    limit = max(1, min(int(limit), MAX_READ))
    chunk = text[offset: offset + limit]
    nxt = offset + len(chunk)
    return {**base, "mode": "chars", "offset": offset, "returned_chars": len(chunk), "text": chunk,
            "next_offset": nxt if nxt < total_chars else None}


# ---- search ----


def _walk_strings(v: Any, path: str = ""):
    if isinstance(v, dict):
        for k, x in v.items():
            if k == "body_b64":
                continue
            yield from _walk_strings(x, f"{path}.{k}" if path else str(k))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from _walk_strings(x, f"{path}.{i}")
    elif isinstance(v, str):
        yield path, v


def artifact_search(query: str, regex: bool = False, kind: Optional[str] = None, tool: Optional[str] = None,
                    include_findings: bool = True, limit: int = 20, per_artifact: int = 3,
                    context: int = 80, engagement: Optional[str] = None, offset: int = 0,
                    target: Optional[str] = None, type: Optional[str] = None, finding: Optional[str] = None,
                    service: Optional[str] = None, endpoint: Optional[str] = None, since: Optional[str] = None,
                    until: Optional[str] = None, scope_status: Optional[str] = None,
                    doc_types: Optional[list] = None, snippets: bool = True, metadata_only: bool = False) -> dict:
    """Full-text search (SQLite FTS5, bm25 relevance) over this engagement's
    evidence, findings, hypotheses, endpoints, services, methodology progress
    and runs. Terms are ANDed; "quoted phrases" and prefix* supported.
    Returns compact rows (id, name, type, target, scope_status, summary,
    relevance, path, snippet) — never full content. regex=True uses the
    legacy linear scan over evidence."""
    if not query:
        raise ArtifactError("query required")
    if regex:
        return _legacy_search(query, regex, kind, tool, include_findings, limit, per_artifact, context, engagement)
    import artifact_index as ai
    import metrics
    try:
        res = ai.search(query, engagement, limit=limit, offset=offset, snippets=snippets and not metadata_only,
                        context=min(int(context), 120), target=target, type=type, tool=tool, kind=kind,
                        finding=finding, service=service, endpoint=endpoint, since=since, until=until,
                        scope_status=scope_status, doc_types=doc_types)
    except ai.IndexError_ as e:
        raise ArtifactError(str(e))
    rows = res["results"]
    if metadata_only:
        rows = [{k: r.get(k) for k in ("id", "doc_type", "type", "target", "relevance")} for r in rows]
    hits = [r for r in rows if r.get("doc_type") in ("evidence", "capsule")]
    findings = [{"finding_id": r["id"], "title": r.get("name"), "verification_status": r.get("kind"),
                 "relevance": r.get("relevance")} for r in rows if r.get("doc_type") == "finding"] \
        if include_findings else []
    other = [r for r in rows if r.get("doc_type") not in ("evidence", "capsule", "finding")]
    out = {"status": "ok", "query": query, "engine": "fts5", "total": res["total"], "offset": offset,
           "more": res["more"], "matches": len(hits), "hits": hits, "findings": findings, "documents": other,
           "truncated": res["more"],
           "hint": "artifact_read(id, field=<field>, grep=<pattern>) to see more; artifact_related(id) for "
                   "connected findings/services/endpoints."}
    metrics.record("artifact_search", engagement, query_sha=metrics.sha(query), results=res["total"],
                   scanned=len(rows))
    return out


def _legacy_search(query: str, regex: bool = False, kind: Optional[str] = None, tool: Optional[str] = None,
                   include_findings: bool = True, limit: int = 20, per_artifact: int = 3,
                   context: int = 80, engagement: Optional[str] = None) -> dict:
    """Linear substring/regex scan (regex mode)."""
    if not query:
        raise ArtifactError("query required")
    try:
        rx = re.compile(query if regex else re.escape(query), re.I)
    except re.error as e:
        raise ArtifactError(f"bad regex: {e}")
    limit = max(1, min(int(limit), 100))
    hits: list[dict] = []
    scanned = 0
    for e in _index(engagement):
        if kind and e.get("kind") != kind:
            continue
        if tool and e.get("tool") != tool:
            continue
        scanned += 1
        try:
            rec = json.loads(Path(e["path"]).read_text())
        except (OSError, ValueError):
            continue
        sources = list(_walk_strings({k: v for k, v in rec.items() if k != "blob_path"}))
        bp = Path(rec.get("blob_path") or "")
        if rec.get("blob_path") and bp.exists() and (bp.suffix.lower() in _TEXT_EXT or
                                                     bp.name.endswith(".raw.json")) \
                and bp.stat().st_size <= MAX_SEARCH_FILE:
            sources.append(("blob", bp.read_text(errors="replace")))
        n = 0
        for fpath, text in sources:
            for m in rx.finditer(text):
                a, b = max(0, m.start() - context), min(len(text), m.end() + context)
                line_no = text.count("\n", 0, m.start()) + 1
                hits.append({"id": e["id"], "kind": e.get("kind"), "tool": e.get("tool"), "field": fpath,
                             "line": line_no, "snippet": _redact(text[a:b]).replace("\n", "⏎")})
                n += 1
                if n >= per_artifact or len(hits) >= limit:
                    break
            if n >= per_artifact or len(hits) >= limit:
                break
        if len(hits) >= limit:
            break
    finding_hits = []
    if include_findings:
        try:
            for f in evidence.list_findings(engagement=engagement):
                blob = " ".join(str(f.get(k) or "") for k in ("title", "target", "notes"))
                if rx.search(blob):
                    finding_hits.append({"finding_id": f["finding_id"], "title": f["title"][:160],
                                         "verification_status": f["verification_status"]})
        except evidence.EvidenceError:
            pass
    out = {"status": "ok", "query": query, "regex": regex, "engine": "linear", "artifacts_scanned": scanned,
           "matches": len(hits), "truncated": len(hits) >= limit, "hits": hits,
           "findings": finding_hits[:limit],
           "hint": "artifact_read(id, field=<field>, grep=<pattern>) to see more around a hit."}
    try:
        import metrics
        metrics.record("artifact_search", engagement, query_sha=metrics.sha(query), results=len(hits),
                       scanned=scanned)
    except Exception:  # noqa: BLE001
        pass
    return out


# ---- assets ----


def _image_dims(p: Path) -> Optional[dict]:
    try:
        with open(p, "rb") as f:
            head = f.read(64 * 1024)
        if head[:8] == b"\x89PNG\r\n\x1a\n":
            w, h = struct.unpack(">II", head[16:24])
            return {"width": w, "height": h}
        if head[:2] == b"\xff\xd8":
            i = 2
            while i < len(head) - 9:
                if head[i] != 0xFF:
                    i += 1
                    continue
                marker = head[i + 1]
                if marker in (0xC0, 0xC1, 0xC2):
                    h, w = struct.unpack(">HH", head[i + 5:i + 9])
                    return {"width": w, "height": h}
                seg = struct.unpack(">H", head[i + 2:i + 4])[0]
                i += 2 + seg
    except (OSError, struct.error):
        pass
    return None


def asset_show(artifact_id: str, engagement: Optional[str] = None) -> dict:
    """Metadata for a binary/blob asset — path, mime, size, sha256, image
    dimensions, source metadata, references. Never returns the bytes."""
    rec, path = _load(artifact_id, engagement)
    blob = rec.get("blob_path")
    if not blob:
        return {"status": "error", "id": artifact_id,
                "message": f"{artifact_id} ({rec.get('kind')}) has no binary asset; use artifact_metadata / "
                           "artifact_read"}
    bp = Path(blob)
    ext = bp.suffix.lower()
    out = {"status": "ok", "id": artifact_id, "kind": rec.get("kind"), "tool": rec.get("tool"),
           "path": blob, "exists": bp.exists(), "size_bytes": bp.stat().st_size if bp.exists() else None,
           "mime": _IMG_MIME.get(ext) or ("application/json" if ".json" in bp.name else
                                          "text/plain" if ext in _TEXT_EXT else "application/octet-stream"),
           "sha256": rec.get("sha256"), "created_at": rec.get("created_at"),
           "meta": json.loads(_redact(json.dumps(rec.get("meta") or {}), "application/json")),
           "references": _references(artifact_id, engagement),
           "note": "Bytes are not returned. Open `path` with an image viewer / file Read tool if you "
                   "need to see it; text blobs can be paged with artifact_read(id, field='blob')."}
    dims = _image_dims(bp) if bp.exists() and ext in _IMG_MIME else None
    if dims:
        out["image"] = dims
    return out


# ---- Step 4: relationships, reindex, history ----


def artifact_related(artifact_id: str, depth: int = 2, limit: int = 40, doc_types: Optional[list] = None,
                     engagement: Optional[str] = None) -> dict:
    """Connected items (runs, evidence, findings, endpoints, services,
    hypotheses, capsules, methodology) via provenance edges — ids + one-line
    descriptions only."""
    import artifact_index as ai
    if not re.fullmatch(r"[A-Za-z0-9:._\-]{3,200}", artifact_id or ""):
        raise ArtifactError("invalid id")
    try:
        r = ai.related(artifact_id, engagement, depth=depth, limit=limit, doc_types=doc_types)
    except ai.IndexError_ as e:
        raise ArtifactError(str(e))
    return {"status": "ok", "id": artifact_id, **r}


def artifact_reindex(full: bool = False, engagement: Optional[str] = None) -> dict:
    """Rebuild the derived SQLite index from the filesystem (full=True drops it first)."""
    import artifact_index as ai
    try:
        out = ai.reindex(engagement, full=full)
        out["index"] = ai.stats(engagement)
        out["integrity_issues"] = ai.integrity_issues(engagement, limit=10)
        out["duplicates"] = ai.duplicates(engagement, limit=10)
        return out
    except ai.IndexError_ as e:
        raise ArtifactError(str(e))


def artifact_search_history(limit: int = 20, engagement: Optional[str] = None) -> dict:
    import artifact_index as ai
    try:
        return {"status": "ok", "searches": ai.search_history(engagement, limit)}
    except ai.IndexError_ as e:
        raise ArtifactError(str(e))
