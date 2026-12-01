"""SQLite FTS5 artifact index (core architecture Step 4).

A DERIVED, rebuildable search + metadata index over an engagement's stores.
The filesystem stays authoritative; deleting the database loses nothing.

    sessions/<slug>/state/artifact_index.sqlite   (WAL; one per engagement)

Tables
    docs      one row per indexed document: evidence records/blobs, capsules,
              findings, hypotheses, P6 endpoints + web services + vhosts, P7
              services, methodology progress, trace runs. Metadata only:
              id, name, type, kind, tool, target, host, scope_status, created_at,
              relative path, size, file SHA-256, summary, integrity.
    fts       CONTENTLESS FTS5 (name, body): only the inverted index of
              sanitized, secret-redacted text is stored — never a copy of raw
              evidence. Snippets are cut from the source file at query time
              for the returned page only, then redacted again.
    rel       provenance edges (src, rel, dst, origin): run->evidence,
              run->finding, run->parent run, finding->evidence/run/endpoint/
              skill, hypothesis->refs, endpoint->evidence/run/finding,
              service->evidence/run/finding.
    sources   per source file: mtime, size, sha256 (change detection), offset
              (append-only trace).
    integrity raw-evidence anomalies seen during sync (modified/removed).
    verify    cached evidence verification keyed by (path, mtime, size).
    search_log  redacted query history (optional retrieval).

Sync is incremental: a cheap stat pass before each query; SHA-256 is only
computed when (mtime, size) changed; unchanged files are never re-indexed.
Store hooks (evidence, findings, hypotheses) index new items immediately.
A corrupt/missing/foreign-schema database is quarantined and rebuilt.

The index never grants authorization: scope_status is an informational label
computed from the CURRENT policy (relabelled when the scope hash changes);
every tool still goes through the central scope gate.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

import session as sessionmod

SCHEMA_VERSION = "4"
INDEX_TEXT_CAP = 256 * 1024          # chars of sanitized text tokenized per document
BLOB_INDEX_MAX = 8 * 1024 * 1024     # text blobs larger than this are indexed by metadata only
_EV_FILE = re.compile(r"^ev-[0-9a-f]{16}\.json$")
_TEXT_EXT = {".txt", ".json", ".jsonl", ".ndjson", ".xml", ".html", ".csv", ".log", ".md", ".gnmap", ".nmap"}
_SENSITIVE_KEY = re.compile(r"(?i)(passw|secret|token|authorization|cookie|api[-_]?key|community|credential|"
                            r"private[-_]?key|session)")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}")
_EV_META = ("evidence_id", "kind", "tool", "target", "created_at", "sha256", "immutable")
_NMAP = {"nmap_scan", "scan_quick", "scan_tcp", "scan_udp"}
_WEBDIR = {"web_dir_scan", "ffuf_fuzz", "feroxbuster", "dirsearch", "gobuster"}
_DNS = {"dns_lookup", "dns_resolve", "dns_zone_transfer", "subdomain_enum", "dns_enum"}
_SURFACE = {"sitemap_build", "crawl", "web_crawl", "url_collect", "web_surface", "vhost_enum"}


class IndexError_(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _slug(engagement: Optional[str]) -> str:
    slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
    if not slug:
        raise IndexError_("No active engagement. Call session_start() first (or pass engagement=).")
    return slug


def _base(slug: str) -> Path:
    return sessionmod.SESSIONS_DIR / slug


def _db_path(slug: str) -> Path:
    d = _base(slug) / "state"
    d.mkdir(parents=True, exist_ok=True)
    return d / "artifact_index.sqlite"


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    """Streaming SHA-256 (never loads the whole file)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


# ====================================================================== connection / schema

_DDL = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS docs(
  rowid INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, doc_type TEXT NOT NULL, name TEXT, type TEXT, kind TEXT,
  tool TEXT, target TEXT, host TEXT, scope_status TEXT, created_at TEXT, path TEXT, size INTEGER,
  sha256 TEXT, file_sha256 TEXT, summary TEXT, source TEXT NOT NULL, integrity TEXT DEFAULT 'ok');
CREATE INDEX IF NOT EXISTS docs_type ON docs(doc_type, type);
CREATE INDEX IF NOT EXISTS docs_tool ON docs(tool);
CREATE INDEX IF NOT EXISTS docs_created ON docs(created_at);
CREATE INDEX IF NOT EXISTS docs_source ON docs(source);
CREATE INDEX IF NOT EXISTS docs_sha ON docs(file_sha256);
CREATE TABLE IF NOT EXISTS rel(src TEXT NOT NULL, rel TEXT NOT NULL, dst TEXT NOT NULL, origin TEXT NOT NULL,
  PRIMARY KEY(src, rel, dst, origin));
CREATE INDEX IF NOT EXISTS rel_dst ON rel(dst);
CREATE INDEX IF NOT EXISTS rel_origin ON rel(origin);
CREATE TABLE IF NOT EXISTS sources(path TEXT PRIMARY KEY, mtime REAL, size INTEGER, sha256 TEXT, offset INTEGER);
CREATE TABLE IF NOT EXISTS integrity(id INTEGER PRIMARY KEY, path TEXT, doc_id TEXT, issue TEXT,
  old_sha256 TEXT, new_sha256 TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS verify(path TEXT PRIMARY KEY, mtime REAL, size INTEGER, status TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS search_log(id INTEGER PRIMARY KEY, ts TEXT, query TEXT, query_sha TEXT,
  filters TEXT, results INTEGER);
CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(name, body, content='', contentless_delete=1,
  tokenize="unicode61 remove_diacritics 2");
"""


def _quarantine(slug: str, reason: str) -> Optional[str]:
    p = _db_path(slug)
    dst = None
    for suffix in ("", "-wal", "-shm"):
        q = Path(str(p) + suffix)
        if q.exists():
            tgt = q.with_name(f"corrupt-{int(time.time() * 1000)}-{q.name}")
            q.replace(tgt)
            dst = dst or str(tgt)
    _log_integrity_file(slug, f"index quarantined: {reason}")
    return dst


def _log_integrity_file(slug: str, msg: str) -> None:
    try:
        with open(_base(slug) / "state" / "artifact_index.log", "a") as f:
            f.write(json.dumps({"ts": _now(), "event": msg[:300]}) + "\n")
    except OSError:
        pass


def _open(slug: str) -> sqlite3.Connection:
    p = _db_path(slug)
    con = sqlite3.connect(str(p), timeout=30, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout=30000")
    try:  # the WAL is checkpointed automatically (1000 pages); skip the costly checkpoint on every close
        con.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
    except (AttributeError, sqlite3.Error):
        pass
    try:
        row = con.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
    except sqlite3.OperationalError:  # no meta table
        n = con.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
        if n:  # tables exist but not ours -> foreign/corrupt, never adopt it
            con.close()
            raise sqlite3.DatabaseError("unknown schema")
        row = None
    if row is None:
        con.execute("PRAGMA journal_mode=WAL")
        con.executescript(_DDL)
        row = con.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
    # derived, rebuildable cache: no fsync per commit (app crashes are safe in WAL; an OS crash
    # can corrupt it -> detected by quick_check in artifact_reindex and rebuilt from the filesystem)
    con.execute("PRAGMA synchronous=OFF")
    con.execute("PRAGMA journal_size_limit=4194304")
    if row is None:
        con.execute("INSERT OR REPLACE INTO meta VALUES('schema', ?)", (SCHEMA_VERSION,))
        con.execute("INSERT OR REPLACE INTO meta VALUES('engagement', ?)", (slug,))
        con.execute("INSERT OR REPLACE INTO meta VALUES('created_at', ?)", (_now(),))
    else:
        eng = con.execute("SELECT value FROM meta WHERE key='engagement'").fetchone()
        if row["value"] != SCHEMA_VERSION or (eng and eng["value"] != slug):
            con.close()
            raise sqlite3.DatabaseError("schema/engagement mismatch")
    return con


@contextmanager
def connect(slug: str):
    """Open the engagement's index; quarantine + recreate on corruption."""
    try:
        con = _open(slug)
    except sqlite3.DatabaseError as e:
        _quarantine(slug, f"{type(e).__name__}: {e}")
        con = _open(slug)
    try:
        yield con
    finally:
        con.close()


@contextmanager
def _sync_lock(slug: str):
    lock = open(_base(slug) / "state" / "artifact_index.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


# ====================================================================== sanitizing / extraction


def _clean(text: str, content_type: str = "") -> str:
    from tools import webcore
    import evidence
    return evidence.redact_secrets(webcore.sanitize_body(text, content_type) or "")


def _walk(v: Any, path: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(v, dict):
        for k, x in v.items():
            if _SENSITIVE_KEY.search(str(k)):
                # credentials never enter the searchable index; only a type marker for JWTs
                if isinstance(x, str) and _JWT_RE.search(x):
                    yield (f"{path}.{k}" if path else str(k)), "<redacted:jwt>"
                continue
            yield from _walk(x, f"{path}.{k}" if path else str(k))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from _walk(x, f"{path}.{i}")
    elif isinstance(v, (str, int, float)) and not isinstance(v, bool):
        s = str(v)
        if s:
            yield path, s


def _scope_label(target: Optional[str]) -> Optional[str]:
    if not target:
        return None
    try:
        from config import get_config
        return get_config().scope_status(str(target))
    except Exception:  # noqa: BLE001
        return None


def _host_of(target: Optional[str]) -> Optional[str]:
    if not target:
        return None
    t = str(target)
    if "://" in t:
        from urllib.parse import urlsplit
        return (urlsplit(t).hostname or "").lower() or None
    return t.rsplit(":", 1)[0].strip("[]").lower() if t.count(":") == 1 else t.lower()


def artifact_type(rec: dict) -> str:
    kind, tool = rec.get("kind") or "", rec.get("tool") or ""
    bp = str(rec.get("blob_path") or "")
    if bp.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".webp")):
        return "screenshot"
    if tool in _NMAP:
        return "nmap_scan"
    if tool in _WEBDIR:
        return "web_directory_scan"
    if tool in _DNS:
        return "dns_records"
    if tool in _SURFACE or kind == "web_results":
        return "endpoint_discovery"
    if tool.endswith("_enum"):
        return "service_enumeration"
    if kind == "http":
        return "http_response"
    if kind == "http_diff":
        return "http_comparison"
    if kind == "jwt_analysis":
        return "jwt_analysis"
    if kind == "proxy_log":
        return "proxy_log"
    return kind or "artifact"


def _rel(base: Path, p: Path) -> str:
    try:
        return str(p.resolve().relative_to(base.resolve()))
    except ValueError:
        return str(p)


def _inside(base: Path, p: Path) -> bool:
    try:
        rp = p.resolve()
        return rp.is_relative_to(base.resolve()) and not p.is_symlink()
    except OSError:
        return False


def evidence_text(rec: dict, raw_dir: Path, cap: int = INDEX_TEXT_CAP) -> list[tuple[str, str]]:
    """Sanitized (field, text) pairs of one evidence record incl. a text blob."""
    parts = [(f, t) for f, t in _walk({k: v for k, v in rec.items() if k not in _EV_META + ("blob_path",)})]
    bp = rec.get("blob_path")
    if bp:
        p = Path(bp)
        if _inside(raw_dir, p) and p.exists() and (p.suffix.lower() in _TEXT_EXT or p.name.endswith(".raw.json")) \
                and p.stat().st_size <= BLOB_INDEX_MAX:
            with open(p, "r", errors="replace") as f:
                parts.append(("blob", f.read(cap)))
    out, used = [], 0
    for f, t in parts:
        t = _clean(t)
        if used >= cap:
            break
        t = t[: cap - used]
        used += len(t)
        out.append((f, t))
    return out


# ====================================================================== evidence verification


def verify_record(rec: dict, path: Path, raw_dir: Path) -> tuple[str, str]:
    """('verified'|'modified'|'missing'|'unsafe', detail). JSON records: the
    canonical payload hash must equal the stored sha256 and the id. Blobs: the
    streamed SHA-256 of the bytes must equal the recorded sha256."""
    eid = rec.get("evidence_id") or path.stem
    sha = rec.get("sha256") or ""
    if rec.get("blob_path"):
        bp = Path(rec["blob_path"])
        if not _inside(raw_dir, bp):
            return "unsafe", "blob path outside the engagement evidence directory or a symlink"
        if not bp.exists():
            return "missing", "blob file missing"
        got = sha256_file(bp)
    else:
        payload = {k: v for k, v in rec.items() if k not in _EV_META}
        canonical = json.dumps({k: payload[k] for k in sorted(payload)}, sort_keys=True, default=str)
        got = hashlib.sha256(canonical.encode()).hexdigest()
    if got != sha:
        return "modified", f"content hash {got[:16]}… != recorded {sha[:16]}…"
    if eid != "ev-" + sha[:16]:
        return "modified", "evidence id does not match its content hash"
    return "verified", "sha256 match"


def verify_evidence(evidence_id: str, engagement: Optional[str] = None) -> dict:
    """Integrity check before serving evidence; cached per (path, mtime, size)
    so unchanged files are not re-hashed, and invalidated on any change."""
    slug = _slug(engagement)
    if not re.fullmatch(r"ev-[0-9a-f]{16}", evidence_id or ""):
        return {"status": "invalid_id", "id": evidence_id}
    raw = _base(slug) / "raw"
    p = raw / f"{evidence_id}.json"
    if not p.exists():
        return {"status": "missing", "id": evidence_id}
    if not _inside(raw, p):
        return {"status": "unsafe", "id": evidence_id, "detail": "symlink or path outside engagement"}
    st = p.stat()
    rec = None
    blob_sig = ""
    try:
        rec = json.loads(p.read_text())
        if rec.get("blob_path") and Path(rec["blob_path"]).exists():
            bs = Path(rec["blob_path"]).stat()
            blob_sig = f"|{bs.st_mtime}|{bs.st_size}"
    except (ValueError, OSError):
        return {"status": "modified", "id": evidence_id, "detail": "unreadable / not JSON"}
    key = (str(p), st.st_mtime, st.st_size)
    with connect(slug) as con:
        row = con.execute("SELECT * FROM verify WHERE path=?", (str(p),)).fetchone()
        if row and row["mtime"] == st.st_mtime and row["size"] == st.st_size and \
                (row["detail"] or "").endswith(blob_sig or "|"):
            return {"status": row["status"], "id": evidence_id, "cached": True,
                    "detail": (row["detail"] or "").split("|")[0]}
        status, detail = verify_record(rec, p, raw)
        con.execute("INSERT OR REPLACE INTO verify VALUES(?,?,?,?,?)",
                    (key[0], key[1], key[2], status, detail + (blob_sig or "|")))
    return {"status": status, "id": evidence_id, "cached": False, "detail": detail}


# ====================================================================== document writers


def _del_source(con, source: str) -> None:
    for r in con.execute("SELECT rowid FROM docs WHERE source=?", (source,)).fetchall():
        con.execute("DELETE FROM fts WHERE rowid=?", (r["rowid"],))
    con.execute("DELETE FROM docs WHERE source=?", (source,))
    con.execute("DELETE FROM rel WHERE origin=?", (source,))


def _put(con, source: str, d: dict, text: str) -> None:
    cols = ("id", "doc_type", "name", "type", "kind", "tool", "target", "host", "scope_status", "created_at",
            "path", "size", "sha256", "file_sha256", "summary", "source", "integrity")
    old = con.execute("SELECT rowid FROM docs WHERE id=?", (d["id"],)).fetchone()
    if old:
        con.execute("DELETE FROM fts WHERE rowid=?", (old["rowid"],))
        con.execute("DELETE FROM docs WHERE rowid=?", (old["rowid"],))
    vals = [d.get(c) for c in cols]
    vals[cols.index("source")] = source
    vals[cols.index("integrity")] = d.get("integrity") or "ok"
    cur = con.execute(f"INSERT INTO docs({','.join(cols)}) VALUES({','.join('?' * len(cols))})", vals)
    con.execute("INSERT INTO fts(rowid, name, body) VALUES(?,?,?)", (cur.lastrowid, d.get("name") or "", text))


def _edge(con, src, rel, dst, origin) -> None:
    if src and dst and src != dst:
        con.execute("INSERT OR IGNORE INTO rel VALUES(?,?,?,?)", (str(src), rel, str(dst), origin))


def _index_evidence(con, slug: str, path: Path, file_sha: str) -> Optional[dict]:
    import artifacts as artmod
    base, raw = _base(slug), _base(slug) / "raw"
    try:
        rec = json.loads(path.read_text())
    except (ValueError, OSError):
        return None
    if not isinstance(rec, dict) or "evidence_id" not in rec:
        return None
    pairs = evidence_text(rec, raw)
    text = "\n".join(t for _, t in pairs)
    tgt = rec.get("target") or ""
    from tools import webcore
    tgt_s = webcore.sanitize_url(tgt) if "://" in str(tgt) else _clean(str(tgt))[:200]
    typ = artifact_type(rec)
    summary = artmod._summarize(rec)
    size = path.stat().st_size
    bp = rec.get("blob_path")
    if bp and Path(bp).exists() and _inside(raw, Path(bp)):
        size += Path(bp).stat().st_size
    d = {"id": rec["evidence_id"], "doc_type": "evidence", "type": typ, "kind": rec.get("kind"),
         "tool": rec.get("tool"), "target": tgt_s, "host": _host_of(tgt_s), "scope_status": _scope_label(tgt),
         "created_at": rec.get("created_at"), "path": _rel(base, path), "size": size, "sha256": rec.get("sha256"),
         "file_sha256": file_sha, "summary": summary[:300],
         "name": f"{rec.get('tool')} {typ.replace('_', ' ')} — {tgt_s}"[:200]}
    _put(con, _rel(base, path), d, text)
    return d


def _index_json_store(con, slug: str, source: str, path: Path) -> int:
    """Findings, capsules, hypotheses, inventories, methodology, by path."""
    base = _base(slug)
    try:
        data = json.loads(path.read_text())
    except (ValueError, OSError):
        return 0
    n = 0
    name = path.name
    if path.parent.name == "findings" and name.startswith("fnd-"):
        f = data
        fid = f.get("finding_id")
        if not fid:
            return 0
        text = _clean(" ".join(str(f.get(k) or "") for k in ("title", "target", "notes", "severity",
                                                             "lead_priority", "verification_status", "tool")))
        for note in (f.get("classification_history") or []) + (f.get("history") or []):
            text += " " + _clean(str(note.get("note") or ""))[:500]
        _put(con, source, {"id": fid, "doc_type": "finding", "type": "finding", "kind": f.get("verification_status"),
                           "tool": f.get("tool"), "target": _clean(str(f.get("target") or ""))[:200],
                           "host": _host_of(f.get("target")), "scope_status": _scope_label(f.get("target")),
                           "created_at": f.get("created_at"), "path": _rel(base, path),
                           "name": _clean(f.get("title") or "")[:200],
                           "summary": f"{f.get('lead_priority')}/{f.get('verification_status')} "
                                      f"{f.get('severity')}"}, text)
        for e in f.get("evidence_ids") or []:
            _edge(con, fid, "evidence", e, source)
        for r in f.get("run_refs") or []:
            _edge(con, fid, "run", r, source)
        for ep in f.get("endpoint_refs") or []:
            _edge(con, fid, "endpoint", ep, source)
        for sk in f.get("methodology_refs") or []:
            _edge(con, fid, "methodology", f"meth:{sk}", source)
        return 1
    if path.parent.name == "capsules" and name.startswith("cap-"):
        c = data
        cid = c.get("capsule_id")
        if not cid:
            return 0
        _put(con, source, {"id": cid, "doc_type": "capsule", "type": "proof_capsule", "tool": c.get("tool"),
                           "target": _clean(str(c.get("target") or ""))[:200], "created_at": c.get("created_at"),
                           "path": _rel(base, path), "name": f"proof capsule {cid} for {c.get('finding_id')}",
                           "summary": f"capsule for {c.get('finding_id')}"},
             _clean(json.dumps({k: v for k, v in c.items() if k not in ("evidence",)}, default=str))[:INDEX_TEXT_CAP])
        _edge(con, cid, "finding", c.get("finding_id"), source)
        for e in c.get("evidence") or []:
            _edge(con, cid, "evidence", e.get("evidence_id") if isinstance(e, dict) else e, source)
        return 1
    if name == "hypotheses.json":
        for h in (data.get("hypotheses") or {}).values():
            text = _clean(" ".join([h.get("title") or "", h.get("description") or "", h.get("target") or ""] +
                                   [n.get("text") or "" for n in h.get("notes") or []]))
            _put(con, source, {"id": h["id"], "doc_type": "hypothesis", "type": "hypothesis", "kind": h.get("status"),
                               "target": _clean(str(h.get("target") or ""))[:200], "host": _host_of(h.get("target")),
                               "scope_status": _scope_label(h.get("target")), "created_at": h.get("created_at"),
                               "path": _rel(base, path), "name": _clean(h.get("title") or "")[:200],
                               "summary": f"{h.get('status')}: {len(h.get('supporting_refs') or [])} supporting, "
                                          f"{len(h.get('contradicting_refs') or [])} contradicting"}, text)
            for r in h.get("supporting_refs") or []:
                _edge(con, h["id"], "supports", r, source)
            for r in h.get("contradicting_refs") or []:
                _edge(con, h["id"], "contradicts", r, source)
            for r in h.get("related_findings") or []:
                _edge(con, h["id"], "finding", r, source)
            n += 1
        return n
    if path.parent.name == "web" and name == "inventory.json":
        for ep in (data.get("endpoints") or {}).values():
            params = list((ep.get("query_params") or {})) + list((ep.get("form_params") or {}))
            text = _clean(" ".join([ep.get("method") or "", ep.get("url_template") or "", ep.get("kind") or "",
                                    " ".join(params), " ".join(map(str, ep.get("statuses") or [])),
                                    " ".join(ep.get("content_types") or []), " ".join(ep.get("sources") or [])]))
            _put(con, source, {"id": ep["endpoint_id"], "doc_type": "endpoint", "type": "endpoint",
                               "kind": ep.get("kind"), "tool": ",".join((ep.get("sources") or [])[:3])[:100],
                               "target": ep.get("url_template"), "host": ep.get("host"),
                               "scope_status": ep.get("scope_status"), "created_at": ep.get("first_seen"),
                               "path": _rel(base, path), "name": f"{ep.get('method')} {ep.get('url_template')}"[:200],
                               "summary": f"status {ep.get('status_last')}, {len(params)} params"}, text)
            for e in ep.get("evidence_refs") or []:
                _edge(con, ep["endpoint_id"], "evidence", e, source)
            for r in ep.get("run_refs") or []:
                _edge(con, ep["endpoint_id"], "run", r, source)
            for f in (ep.get("finding_refs") or []) + (ep.get("observation_refs") or []):
                _edge(con, ep["endpoint_id"], "finding", f, source)
            if ep.get("service_id"):
                _edge(con, ep["service_id"], "endpoint", ep["endpoint_id"], source)
            n += 1
        for sid, s in (data.get("services") or {}).items():
            origin = s.get("origin") or sid
            _put(con, source, {"id": s.get("service_id") or sid, "doc_type": "web_service", "type": "web_service",
                               "target": origin, "host": s.get("host"), "scope_status": _scope_label(origin),
                               "created_at": s.get("first_seen"), "path": _rel(base, path),
                               "name": f"web service {origin}"[:200], "summary": ", ".join(s.get("tech") or [])[:200]
                               if isinstance(s.get("tech"), list) else None},
                 _clean(json.dumps({k: v for k, v in s.items() if k not in ("endpoints",)}, default=str))[:20000])
            for r in s.get("run_refs") or []:
                _edge(con, s.get("service_id") or sid, "run", r, source)
            n += 1
        for vh, v in (data.get("vhosts") or {}).items():
            vid = f"vh:{vh}"
            _put(con, source, {"id": vid, "doc_type": "vhost", "type": "vhost", "target": vh, "host": vh,
                               "scope_status": _scope_label(vh), "created_at": v.get("first_seen"),
                               "path": _rel(base, path), "name": f"vhost {vh}",
                               "summary": str((v.get("fingerprint") or {}).get("title") or "")[:120]},
                 _clean(json.dumps(v, default=str))[:5000])
            for e in v.get("evidence_refs") or []:
                _edge(con, vid, "evidence", e, source)
            n += 1
        return n
    if path.parent.name == "services" and name == "inventory.json":
        for s in (data.get("services") or {}).values():
            enum_txt = []
            for tool, en in (s.get("enumerations") or {}).items():
                enum_txt.append(tool + " " + json.dumps(en.get("last_summary") or {}, default=str))
                for r in en.get("runs") or []:
                    _edge(con, s["service_id"], "run", r, source)
            text = _clean(" ".join(str(x or "") for x in (s.get("host"), s.get("port"), s.get("proto"), s.get("name"),
                                                         s.get("canonical"), s.get("product"), s.get("version"),
                                                         s.get("banner"), " ".join(s.get("cpes") or []))) + " " +
                          " ".join(enum_txt))[:INDEX_TEXT_CAP]
            _put(con, source, {"id": s["service_id"], "doc_type": "service", "type": "network_service",
                               "kind": s.get("canonical") or s.get("name"), "tool": ",".join(s.get("sources") or [])[:100],
                               "target": f"{s['host']}:{s['port']}/{s['proto']}", "host": s.get("host"),
                               "scope_status": s.get("scope_status"), "created_at": s.get("first_seen"),
                               "path": _rel(base, path),
                               "name": f"{s['host']}:{s['port']}/{s['proto']} {s.get('canonical') or s.get('name') or ''} "
                                       f"{s.get('product') or ''} {s.get('version') or ''}".strip()[:200],
                               "summary": f"{len(s.get('enumerations') or {})} enumeration(s)"}, text)
            for e in s.get("evidence_refs") or []:
                _edge(con, s["service_id"], "evidence", e, source)
            for r in s.get("source_runs") or []:
                _edge(con, s["service_id"], "run", r, source)
            for f in s.get("observation_refs") or []:
                _edge(con, s["service_id"], "finding", f, source)
            n += 1
        return n
    if path.parent.name == "methodology" and name == "status.json":
        for sid, st in (data.get("skills") or data).items():
            if not isinstance(st, dict):
                continue
            mid = f"meth:{sid}"
            _put(con, source, {"id": mid, "doc_type": "methodology", "type": "methodology_progress",
                               "kind": st.get("status"), "created_at": st.get("updated_at"), "path": _rel(base, path),
                               "name": f"methodology {sid}", "summary": f"{st.get('status')}"},
                 _clean(sid.replace(".", " ") + " " + json.dumps(st, default=str))[:20000])
            for f in st.get("findings") or st.get("finding_refs") or []:
                _edge(con, mid, "finding", f, source)
            n += 1
        return n
    return 0


def _index_trace(con, slug: str, path: Path, start: int) -> int:
    """Append-only: index runs from byte offset `start`; returns new offset."""
    import evidence
    with open(path, "rb") as f:
        f.seek(start)
        data = f.read()
    end = data.rfind(b"\n") + 1  # never consume a torn final line
    for ln in data[:end].splitlines():
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        rid = e.get("run_id")
        if not rid:
            continue
        tgt = evidence.sanitize_text(str(e.get("target") or ""))[:200]
        _put(con, "trace.ndjson", {"id": rid, "doc_type": "run", "type": f"{e.get('kind')}_run", "kind": e.get("status"),
                                   "tool": e.get("tool"), "target": tgt, "host": _host_of(tgt),
                                   "created_at": e.get("ts") or e.get("ended_at"), "path": "trace.ndjson",
                                   "name": f"{e.get('tool')} {e.get('status')} — {tgt}"[:200],
                                   "summary": f"seq {e.get('seq')} {e.get('kind')} {e.get('status')}",
                                   "sha256": e.get("output_sha256")},
             f"{e.get('tool')} {e.get('status')} {tgt}")
        for ev in e.get("evidence_refs") or []:
            _edge(con, rid, "evidence", ev, "trace.ndjson")
        for fd in e.get("finding_refs") or []:
            _edge(con, rid, "finding", fd, "trace.ndjson")
        if e.get("parent_run_id"):
            _edge(con, e["parent_run_id"], "child_run", rid, "trace.ndjson")
    return start + end


# ====================================================================== sync


def _sources(slug: str) -> list[tuple[str, Path]]:
    base = _base(slug)
    out = []
    raw = base / "raw"
    if raw.exists():
        out += [("evidence", p) for p in raw.iterdir() if _EV_FILE.match(p.name) and not p.is_symlink()]
    fd = base / "findings"
    if fd.exists():
        out += [("json", p) for p in fd.glob("fnd-*.json")]
        out += [("json", p) for p in (fd / "capsules").glob("cap-*.json")] if (fd / "capsules").exists() else []
    for rel in ("state/hypotheses.json", "web/inventory.json", "services/inventory.json",
                "methodology/status.json"):
        p = base / rel
        if p.exists():
            out.append(("json", p))
    if (base / "trace.ndjson").exists():
        out.append(("trace", base / "trace.ndjson"))
    return out


def _sig(kind: str, p: Path) -> tuple[float, int]:
    st = p.stat()
    m, s = st.st_mtime, st.st_size
    if kind == "evidence":  # include the blob so a modified blob is detected
        try:
            rec = json.loads(p.read_text())
            bp = rec.get("blob_path")
            if bp and Path(bp).exists():
                bs = Path(bp).stat()
                m, s = max(m, bs.st_mtime), s + bs.st_size
        except (ValueError, OSError):
            pass
    return m, s


def _content_sha(kind: str, p: Path) -> str:
    h = sha256_file(p)
    if kind == "evidence":
        try:
            bp = json.loads(p.read_text()).get("blob_path")
            if bp and Path(bp).exists() and _inside(p.parent, Path(bp)):
                h = hashlib.sha256((h + sha256_file(Path(bp))).encode()).hexdigest()
        except (ValueError, OSError):
            pass
    return h


def sync(engagement: Optional[str] = None, only: Optional[list] = None) -> dict:
    """Incremental reconcile of the index with the filesystem. Returns counts.
    `only` restricts the pass to specific source paths (store hooks)."""
    slug = _slug(engagement)
    base = _base(slug)
    stats = {"checked": 0, "indexed": 0, "unchanged": 0, "removed": 0, "modified_evidence": 0, "docs": 0}
    with _sync_lock(slug), connect(slug) as con:
        if not only:
            _relabel_if_scope_changed(con)
        if only:
            srcs = []
            for x in only:
                p = Path(x)
                if not p.exists() or p.is_symlink() or not _inside(base, p):
                    continue
                if p.parent.name == "raw" and _EV_FILE.match(p.name):
                    srcs.append(("evidence", p))
                elif p.name == "trace.ndjson":
                    srcs.append(("trace", p))
                elif p.suffix == ".json":
                    srcs.append(("json", p))
            rels = [_rel(base, p) for _, p in srcs]
            known = {r["path"]: r for r in con.execute(
                f"SELECT * FROM sources WHERE path IN ({','.join('?' * len(rels))})", rels).fetchall()} if rels else {}
        else:
            known = {r["path"]: r for r in con.execute("SELECT * FROM sources").fetchall()}
            srcs = _sources(slug)
        seen = set()
        con.execute("BEGIN IMMEDIATE")
        try:
            for kind, p in srcs:
                rel = _rel(base, p)
                seen.add(rel)
                stats["checked"] += 1
                try:
                    m, s = _sig(kind, p)
                except OSError:
                    continue
                k = known.get(rel)
                if k and k["mtime"] == m and k["size"] == s:
                    stats["unchanged"] += 1
                    continue
                if kind == "trace":
                    off = k["offset"] if k and k["offset"] and s >= (k["offset"] or 0) else 0
                    if off == 0 and k:
                        _del_source(con, "trace.ndjson")
                    new_off = _index_trace(con, slug, p, off)
                    con.execute("INSERT OR REPLACE INTO sources VALUES(?,?,?,?,?)", (rel, m, s, None, new_off))
                    stats["indexed"] += 1
                    continue
                sha = _content_sha(kind, p)
                if k and k["sha256"] == sha:
                    con.execute("UPDATE sources SET mtime=?, size=? WHERE path=?", (m, s, rel))
                    stats["unchanged"] += 1
                    continue
                if kind == "evidence":
                    if k and k["sha256"] and k["sha256"] != sha:
                        stats["modified_evidence"] += 1
                        con.execute("INSERT INTO integrity(path, doc_id, issue, old_sha256, new_sha256, ts) "
                                    "VALUES(?,?,?,?,?,?)", (rel, p.stem, "modified", k["sha256"], sha, _now()))
                    d = _index_evidence(con, slug, p, sha)
                    if d and k and k["sha256"] != sha:
                        con.execute("UPDATE docs SET integrity='modified' WHERE id=?", (d["id"],))
                else:
                    _del_source(con, rel)
                    _index_json_store(con, slug, rel, p)
                con.execute("INSERT OR REPLACE INTO sources VALUES(?,?,?,?,?)", (rel, m, s, sha, None))
                stats["indexed"] += 1
            if not only:
                for rel, k in known.items():
                    if rel in seen:
                        continue
                    if rel.startswith("raw/"):
                        con.execute("INSERT INTO integrity(path, doc_id, issue, old_sha256, new_sha256, ts) "
                                    "VALUES(?,?,?,?,?,?)", (rel, Path(rel).stem, "removed", k["sha256"], None, _now()))
                    _del_source(con, rel)
                    con.execute("DELETE FROM sources WHERE path=?", (rel,))
                    stats["removed"] += 1
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            raise
        stats["docs"] = con.execute("SELECT count(*) FROM docs").fetchone()[0]
        wal = Path(str(_db_path(slug)) + "-wal")
        if wal.exists() and wal.stat().st_size > 4 * 1024 * 1024:
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")  # bound the WAL (no checkpoint-on-close)
    try:
        import metrics
        metrics.record("artifact_index", slug, hits=stats["unchanged"], misses=stats["indexed"])
    except Exception:  # noqa: BLE001
        pass
    return stats


def _relabel_if_scope_changed(con) -> None:
    try:
        import engagement as engmod
        cur = (engmod.scope_ref() or {}).get("sha256") or "none"
    except Exception:  # noqa: BLE001
        return
    row = con.execute("SELECT value FROM meta WHERE key='scope_sha'").fetchone()
    if row and row["value"] == cur:
        return
    if row:  # scope changed: labels are informational, recompute from the CURRENT policy
        for r in con.execute("SELECT id, target, doc_type FROM docs WHERE target IS NOT NULL AND "
                             "doc_type IN ('evidence','finding','hypothesis','vhost','web_service')").fetchall():
            con.execute("UPDATE docs SET scope_status=? WHERE id=?", (_scope_label(r["target"]), r["id"]))
    con.execute("INSERT OR REPLACE INTO meta VALUES('scope_sha', ?)", (cur,))


def touch(path: str | Path, engagement: Optional[str] = None) -> None:
    """Store hook: index one changed/new source now. Never raises."""
    try:
        sync(engagement, only=[str(path)])
    except Exception:  # noqa: BLE001 - indexing must never break a store
        pass


def reindex(engagement: Optional[str] = None, full: bool = False) -> dict:
    """Rebuild from the filesystem. full=True drops the database first."""
    slug = _slug(engagement)
    t0 = time.monotonic()
    if full:
        with _sync_lock(slug):
            p = _db_path(slug)
            for suffix in ("", "-wal", "-shm"):
                q = Path(str(p) + suffix)
                if q.exists():
                    q.unlink()
    else:
        try:
            with connect(slug) as con:
                ok = con.execute("PRAGMA quick_check").fetchone()[0]
            if ok != "ok":
                _quarantine(slug, f"quick_check: {ok}")
        except sqlite3.DatabaseError as e:
            _quarantine(slug, str(e))
    st = sync(slug)
    return {"status": "ok", "engagement": slug, "full": full, **st, "seconds": round(time.monotonic() - t0, 3)}


# ====================================================================== queries


def _fts_query(q: str) -> str:
    terms = re.findall(r'"[^"]+"|\S+', q or "")
    out = []
    for t in terms:
        prefix = t.endswith("*") and not t.startswith('"')
        t = t.strip('"').rstrip("*")
        if not t:
            continue
        out.append('"' + t.replace('"', '""') + '"' + ("*" if prefix else ""))
    if not out:
        raise IndexError_("empty query")
    return " AND ".join(out)


def _filters(target=None, type=None, tool=None, kind=None, finding=None, service=None, endpoint=None,
             since=None, until=None, scope_status=None, doc_types=None) -> tuple[str, list]:
    w, a = [], []
    if target:
        w.append("(d.target LIKE ? OR d.host = ?)")
        a += [f"%{target}%", target.lower()]
    for col, val in (("d.type", type), ("d.tool", tool), ("d.kind", kind), ("d.scope_status", scope_status)):
        if val:
            w.append(f"{col} = ?")
            a.append(val)
    for ref in (finding, service, endpoint):
        if ref:
            w.append("(d.id = ? OR d.id IN (SELECT dst FROM rel WHERE src=?) OR d.id IN (SELECT src FROM rel WHERE dst=?))")
            a += [ref, ref, ref]
    if since:
        w.append("d.created_at >= ?")
        a.append(since)
    if until:
        w.append("d.created_at <= ?")
        a.append(until)
    if doc_types:
        w.append(f"d.doc_type IN ({','.join('?' * len(doc_types))})")
        a += list(doc_types)
    return (" AND " + " AND ".join(w)) if w else "", a


def _row(r, relevance=None) -> dict:
    out = {"artifact_id": r["id"], "id": r["id"], "doc_type": r["doc_type"], "name": r["name"], "type": r["type"],
           "kind": r["kind"], "tool": r["tool"], "target": r["target"], "scope_status": r["scope_status"],
           "created_at": r["created_at"], "summary": r["summary"], "path": r["path"], "size_bytes": r["size"]}
    if r["integrity"] and r["integrity"] != "ok":
        out["integrity"] = r["integrity"]
    if relevance is not None:
        out["relevance"] = relevance
    return out


def _snippet_for(slug: str, r, terms: list[str], context: int) -> tuple[Optional[str], Optional[str], Optional[int]]:
    """Cut a snippet from the SOURCE at query time (contentless index)."""
    rx = re.compile("|".join(re.escape(t) for t in terms if t), re.I) if terms else None
    if rx is None:
        return None, None, None
    base = _base(slug)
    pairs: list[tuple[str, str]] = []
    try:
        if r["doc_type"] == "evidence":
            p = base / r["path"]
            if _inside(base, p):
                pairs = evidence_text(json.loads(p.read_text()), base / "raw")
        elif r["doc_type"] == "run":
            pairs = [("run", r["name"] or "")]
        else:
            p = base / (r["path"] or "")
            if r["path"] and _inside(base, p) and p.exists():
                data = json.loads(p.read_text())
                node = _find_node(data, r["id"])
                pairs = [(f, _clean(t)) for f, t in _walk(node if node is not None else {"name": r["name"]})]
    except (OSError, ValueError):
        pairs = []
    pairs.append(("name", r["name"] or ""))
    for field, text in pairs:
        m = rx.search(text)
        if m:
            a, b = max(0, m.start() - context), min(len(text), m.end() + context)
            return _clean(text[a:b]).replace("\n", "⏎"), field, text.count("\n", 0, m.start()) + 1
    return None, None, None


def _find_node(data: Any, ident: str, depth: int = 0):
    if depth > 4:
        return None
    if isinstance(data, dict):
        for k in ("finding_id", "capsule_id", "endpoint_id", "service_id", "id"):
            if data.get(k) == ident:
                return data
        if ident.startswith("meth:") and ident[5:] in data:
            return data[ident[5:]]
        if ident.startswith("vh:") and ident[3:] in data:
            return data[ident[3:]]
        for v in data.values():
            hit = _find_node(v, ident, depth + 1)
            if hit is not None:
                return hit
    return None


def search(query: str, engagement: Optional[str] = None, limit: int = 20, offset: int = 0,
           snippets: bool = True, context: int = 80, raw_fts: bool = False, log: bool = True, **filters) -> dict:
    slug = _slug(engagement)
    sync(slug)
    q = query if raw_fts else _fts_query(query)
    where, args = _filters(**filters)
    limit = max(1, min(int(limit), 100))
    offset = max(0, int(offset))
    with connect(slug) as con:
        try:
            m = "(SELECT rowid AS rid, bm25(fts, 5.0, 1.0) AS score FROM fts WHERE fts MATCH ? LIMIT -1) m " \
                "JOIN docs d ON d.rowid = m.rid"
            total, best = con.execute(f"SELECT count(*), min(m.score) FROM {m} WHERE 1{where}", [q] + args).fetchone()
            rows = con.execute(f"SELECT d.*, m.score AS score FROM {m} WHERE 1{where} ORDER BY m.score, d.id "
                               f"LIMIT ? OFFSET ?", [q] + args + [limit, offset]).fetchall()
        except sqlite3.OperationalError as e:
            raise IndexError_(f"bad search query: {e}")
        if log:
            import evidence
            con.execute("INSERT INTO search_log(ts, query, query_sha, filters, results) VALUES(?,?,?,?,?)",
                        (_now(), evidence.sanitize_text(query)[:200], hashlib.sha256(query.encode()).hexdigest()[:16],
                         json.dumps({k: v for k, v in filters.items() if v}, default=str)[:500], total))
    terms = [t.strip('"').rstrip("*") for t in re.findall(r'"[^"]+"|\S+', query)] if not raw_fts else \
        re.findall(r"\w+", query)
    out_rows = []
    for r in rows:
        rel = round(r["score"] / best, 3) if best and best < 0 else 1.0
        row = _row(r, rel)
        if snippets:
            sn, field, line = _snippet_for(slug, r, terms, context)
            if sn:
                row["snippet"], row["field"], row["line"] = sn, field, line
        out_rows.append(row)
    return {"total": total, "offset": offset, "results": out_rows, "more": offset + len(out_rows) < total}


def list_docs(engagement: Optional[str] = None, limit: int = 20, offset: int = 0, order: str = "created_desc",
              **filters) -> dict:
    slug = _slug(engagement)
    sync(slug)
    where, args = _filters(**filters)
    where = where.replace(" AND ", " WHERE ", 1) if where else ""
    with connect(slug) as con:
        total = con.execute(f"SELECT count(*) FROM docs d{where}", args).fetchone()[0]
        by = con.execute(f"SELECT d.kind, count(*) c FROM docs d{where} GROUP BY d.kind", args).fetchall()
        by_type = con.execute(f"SELECT d.type, count(*) c FROM docs d{where} GROUP BY d.type", args).fetchall()
        rows = con.execute(f"SELECT * FROM docs d{where} ORDER BY d.created_at DESC, d.id LIMIT ? OFFSET ?",
                           args + [max(1, min(int(limit), 200)), max(0, int(offset))]).fetchall()
    return {"total": total, "by_kind": {r["kind"]: r["c"] for r in by},
            "by_type": {r["type"]: r["c"] for r in by_type}, "rows": [_row(r) for r in rows]}


def get_docs(ids: list[str], engagement: Optional[str] = None, do_sync: bool = True) -> dict:
    slug = _slug(engagement)
    if do_sync:
        sync(slug)
    if not ids:
        return {}
    with connect(slug) as con:
        rows = con.execute(f"SELECT * FROM docs WHERE id IN ({','.join('?' * len(ids))})", list(ids)).fetchall()
    return {r["id"]: _row(r) for r in rows}


def relations(doc_id: str, engagement: Optional[str] = None) -> dict:
    slug = _slug(engagement)
    with connect(slug) as con:
        out = [dict(r) for r in con.execute("SELECT src, rel, dst FROM rel WHERE src=? OR dst=?", (doc_id, doc_id))]
    return {"edges": out}


def related(doc_id: str, engagement: Optional[str] = None, depth: int = 2, limit: int = 40,
            doc_types: Optional[list] = None) -> dict:
    """Breadth-first walk over provenance edges (both directions)."""
    slug = _slug(engagement)
    sync(slug)
    depth = max(1, min(int(depth), 4))
    limit = max(1, min(int(limit), 200))
    seen = {doc_id: 0}
    edges = []
    frontier = [doc_id]
    with connect(slug) as con:
        start = con.execute("SELECT * FROM docs WHERE id=?", (doc_id,)).fetchone()
        for d in range(1, depth + 1):
            nxt = []
            for node in frontier:
                for r in con.execute("SELECT src, rel, dst FROM rel WHERE src=? OR dst=?", (node, node)).fetchall():
                    other = r["dst"] if r["src"] == node else r["src"]
                    e = (r["src"], r["rel"], r["dst"])
                    if e not in edges:
                        edges.append(e)
                    if other not in seen and len(seen) < limit + 1:
                        seen[other] = d
                        nxt.append(other)
            frontier = nxt
            if not frontier:
                break
        ids = [i for i in seen if i != doc_id]
        rows = {r["id"]: r for r in con.execute(
            f"SELECT * FROM docs WHERE id IN ({','.join('?' * len(ids))})", ids).fetchall()} if ids else {}
    nodes = []
    for i in ids:
        r = rows.get(i)
        if doc_types and (r is None or r["doc_type"] not in doc_types):
            continue
        n = {"id": i, "depth": seen[i]}
        if r is not None:
            n.update({"doc_type": r["doc_type"], "name": r["name"], "type": r["type"], "tool": r["tool"],
                      "status": r["kind"], "created_at": r["created_at"]})
            if r["integrity"] != "ok":
                n["integrity"] = r["integrity"]
        else:
            n["doc_type"] = "unindexed"
        nodes.append(n)
    nodes.sort(key=lambda n: (n["depth"], n.get("doc_type") or "", n.get("created_at") or ""))
    keep = {n["id"] for n in nodes} | {doc_id}
    return {"root": _row(start) if start else {"id": doc_id, "doc_type": "unindexed"},
            "nodes": nodes[:limit], "edges": [{"src": a, "rel": b, "dst": c} for a, b, c in edges
                                              if a in keep and c in keep][:limit * 2],
            "truncated": len(nodes) > limit}


def duplicates(engagement: Optional[str] = None, limit: int = 20) -> list[dict]:
    """Byte-identical artifacts (same file SHA-256) indexed under different ids."""
    slug = _slug(engagement)
    with connect(slug) as con:
        rows = con.execute("SELECT file_sha256, group_concat(id) ids, count(*) c FROM docs WHERE doc_type='evidence' "
                           "AND file_sha256 IS NOT NULL GROUP BY file_sha256 HAVING c > 1 LIMIT ?", (limit,)).fetchall()
    return [{"sha256": r["file_sha256"], "ids": r["ids"].split(",")} for r in rows]


def integrity_issues(engagement: Optional[str] = None, limit: int = 50) -> list[dict]:
    slug = _slug(engagement)
    with connect(slug) as con:
        return [dict(r) for r in con.execute("SELECT path, doc_id, issue, old_sha256, new_sha256, ts FROM integrity "
                                             "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]


def search_history(engagement: Optional[str] = None, limit: int = 20) -> list[dict]:
    slug = _slug(engagement)
    with connect(slug) as con:
        return [dict(r) for r in con.execute("SELECT ts, query, filters, results FROM search_log ORDER BY id DESC "
                                             "LIMIT ?", (max(1, min(int(limit), 200)),)).fetchall()]


def stats(engagement: Optional[str] = None) -> dict:
    slug = _slug(engagement)
    sync(slug)
    with connect(slug) as con:
        by = {r["doc_type"]: r["c"] for r in con.execute("SELECT doc_type, count(*) c FROM docs GROUP BY doc_type")}
        nrel = con.execute("SELECT count(*) FROM rel").fetchone()[0]
        nint = con.execute("SELECT count(*) FROM integrity").fetchone()[0]
    p = _db_path(slug)
    return {"docs": by, "relations": nrel, "integrity_events": nint,
            "db_bytes": sum(Path(str(p) + s).stat().st_size for s in ("", "-wal") if Path(str(p) + s).exists()),
            "path": _rel(_base(slug), p)}


def tool_counts(tools: list, engagement: Optional[str] = None, latest: int = 3) -> dict:
    """{tool: {count, latest:[ids]}} of evidence per producing tool (one sync)."""
    slug = _slug(engagement)
    sync(slug)
    out = {}
    if not tools:
        return out
    with connect(slug) as con:
        for t in tools:
            rows = con.execute("SELECT id FROM docs WHERE doc_type='evidence' AND tool=? ORDER BY created_at DESC",
                               (t,)).fetchall()
            if rows:
                out[t] = {"count": len(rows), "latest": [r["id"] for r in rows[:latest]]}
    return out
