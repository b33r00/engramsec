"""Usage metrics & token-efficiency monitoring (core architecture Step 3).

Local, engagement-specific, append-only:

    sessions/<slug>/metrics/
        events.ndjson          current append-only event log (flock-guarded)
        events-<n>.ndjson.gz   rotated segments (immutable)
        rollup.json            exact aggregates of all rotated segments
        flags.ndjson           output-quality flags (see output_flags.py)

Rules
* Metrics observe; they never change scan execution, scope decisions or
  findings. Every recorder swallows its own errors.
* Bytes are MEASURED (len of the UTF-8 JSON actually returned / read / stored).
  Tokens are only ESTIMATED with a documented heuristic and always labelled
  `estimated_*`; no exact token figure is claimed (no authoritative source).
* Events carry ids, tool names, counts and sizes only. Free text (queries,
  targets) is hashed or truncated, and passed through the secret redactor, so
  no raw output, credentials or HTTP bodies reach the metrics files.
* History is never loaded into Claude automatically: metrics_summary returns
  aggregates; metrics_export writes a local file and returns its path.
"""
from __future__ import annotations

import fcntl
import gzip
import hashlib
import json
import os
import re
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import session as sessionmod

ROTATE_BYTES = int(os.environ.get("PENTEST_MCP_METRICS_ROTATE_BYTES", str(2 * 1024 * 1024)))
BYTES_PER_TOKEN = 4.0   # heuristic for English/JSON text; an ESTIMATE, not a tokenizer
TOKEN_NOTE = ("estimated_* token figures use a ~4 bytes/token heuristic; they are estimates, "
              "not authoritative token counts")

# event names (stable vocabulary)
EVENTS = {
    "mcp_response",        # tool, bytes                       (every MCP tool return)
    "tool_execution",      # tool, status                      (every traced execution)
    "artifact_read",       # artifact_id, bytes_read, bytes_returned, full
    "artifact_search",     # query_sha, results, scanned
    "artifact_index",      # hits, misses                      (index metadata cache)
    "scan_cache",          # tool, hit(bool)                   (duplicate-scan cache)
    "methodology_load",    # kind, item, bytes
    "checkpoint",          # bytes, md_bytes, reason
    "resume",              # bytes
    "output_flag",         # type, tool
    "integrity",           # op, bytes, seconds               (reserved for Step 6)
    "skill_suggest",       # item (top skills), bytes          (Step 5)
    "skill_context",       # item (skill), kind (suggested|unnecessary|wrong_mode), bytes
}
_ALLOWED_KEYS = {"event", "ts", "engagement", "tool", "status", "bytes", "bytes_read", "bytes_returned",
                 "full", "artifact_id", "query_sha", "results", "scanned", "hits", "misses", "hit", "kind",
                 "item", "md_bytes", "reason", "type", "run_id", "op", "seconds", "cache", "source"}
_ID_RE = re.compile(r"^[A-Za-z0-9_.:@/#\-]{1,160}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dir(engagement: Optional[str]) -> Optional[Path]:
    try:
        base = sessionmod.engagement_dir(engagement)
    except Exception:  # noqa: BLE001
        return None
    if base is None:
        return None
    d = Path(base) / "metrics"
    d.mkdir(parents=True, exist_ok=True)
    return d


@contextmanager
def _locked(d: Path):
    lock = open(d / "metrics.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def _clean_value(k: str, v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, float)):
        return v
    s = str(v)
    if k in ("item", "artifact_id", "run_id", "tool", "type", "kind", "status", "reason", "op", "cache", "source"):
        s = s[:160]
        if not _ID_RE.match(s):
            s = re.sub(r"[^A-Za-z0-9_.:@/#\-]", "_", s)[:160]
    else:
        s = s[:160]
    try:
        import evidence
        s = evidence.sanitize_text(s)
    except Exception:  # noqa: BLE001
        pass
    return s


def sha(text: str) -> str:
    """Stable short hash for free-text values (search queries) — the text itself is never stored."""
    return hashlib.sha256((text or "").encode()).hexdigest()[:16]


def record(event: str, engagement: Optional[str] = None, **fields) -> None:
    """Append one metric event. Never raises; no-op without an engagement."""
    try:
        d = _dir(engagement)
        if d is None or event not in EVENTS:
            return
        rec = {"event": event, "ts": _now()}
        slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
        rec["engagement"] = slug
        for k, v in fields.items():
            if k in _ALLOWED_KEYS:
                rec[k] = _clean_value(k, v)
        line = json.dumps(rec, separators=(",", ":"), ensure_ascii=False) + "\n"
        with _locked(d):
            p = d / "events.ndjson"
            with open(p, "a") as f:
                f.write(line)
            if p.stat().st_size >= ROTATE_BYTES:
                _rotate(d)
    except Exception:  # noqa: BLE001 - metrics must never break a tool
        pass


# ====================================================================== aggregation


def _empty() -> dict:
    return {"events": 0, "first_ts": None, "last_ts": None,
            "mcp": {"responses": 0, "bytes": 0, "max_bytes": 0, "by_tool": {}},
            "executions": {"total": 0, "by_status": {}, "by_tool": {}},
            "artifacts": {"reads": 0, "bytes_read": 0, "bytes_returned": 0, "full_reads": 0,
                          "distinct_read": [], "searches": 0, "search_results": 0},
            "artifact_index": {"hits": 0, "misses": 0},
            "scan_cache": {"hits": 0, "misses": 0, "by_tool": {}},
            "methodology": {"loads": 0, "bytes": 0, "by_kind": {}},
            "checkpoint": {"writes": 0, "last_bytes": 0, "last_md_bytes": 0, "max_bytes": 0},
            "resume": {"count": 0, "last_bytes": 0, "max_bytes": 0},
            "output_flags": {"total": 0, "by_type": {}},
            "integrity": {"ops": 0, "bytes": 0, "seconds": 0.0},
            "skills": {"loads": 0, "distinct": [], "unnecessary": 0, "wrong_mode": 0, "suggests": 0, "bytes": 0}}


def _inc(d: dict, k, n=1):
    d[k] = d.get(k, 0) + n


def _fold(a: dict, e: dict) -> None:
    ev = e.get("event")
    a["events"] += 1
    ts = e.get("ts")
    if ts:
        a["first_ts"] = a["first_ts"] or ts
        a["last_ts"] = ts
    if ev == "mcp_response":
        b = int(e.get("bytes") or 0)
        m = a["mcp"]
        m["responses"] += 1
        m["bytes"] += b
        m["max_bytes"] = max(m["max_bytes"], b)
        t = m["by_tool"].setdefault(e.get("tool") or "?", {"n": 0, "bytes": 0})
        t["n"] += 1
        t["bytes"] += b
        if ts and e.get("tool"):
            a.setdefault("tool_last_ts", {})[e["tool"]] = ts
    elif ev == "tool_execution":
        if ts and e.get("tool"):
            a.setdefault("tool_last_ts", {})[e["tool"]] = ts
        x = a["executions"]
        x["total"] += 1
        _inc(x["by_status"], e.get("status") or "?")
        _inc(x["by_tool"], e.get("tool") or "?")
    elif ev == "artifact_read":
        r = a["artifacts"]
        r["reads"] += 1
        r["bytes_read"] += int(e.get("bytes_read") or 0)
        r["bytes_returned"] += int(e.get("bytes_returned") or 0)
        r["full_reads"] += 1 if e.get("full") else 0
        aid = e.get("artifact_id")
        if aid and aid not in r["distinct_read"]:
            r["distinct_read"].append(aid)
    elif ev == "artifact_search":
        a["artifacts"]["searches"] += 1
        a["artifacts"]["search_results"] += int(e.get("results") or 0)
    elif ev == "artifact_index":
        a["artifact_index"]["hits"] += int(e.get("hits") or 0)
        a["artifact_index"]["misses"] += int(e.get("misses") or 0)
    elif ev == "scan_cache":
        c = a["scan_cache"]
        key = "hits" if e.get("hit") else "misses"
        c[key] += 1
        t = c["by_tool"].setdefault(e.get("tool") or "?", {"hits": 0, "misses": 0})
        t[key] += 1
    elif ev == "methodology_load":
        m = a["methodology"]
        m["loads"] += 1
        m["bytes"] += int(e.get("bytes") or 0)
        k = m["by_kind"].setdefault(e.get("kind") or "?", {"n": 0, "bytes": 0})
        k["n"] += 1
        k["bytes"] += int(e.get("bytes") or 0)
    elif ev == "checkpoint":
        c = a["checkpoint"]
        c["writes"] += 1
        c["last_bytes"] = int(e.get("bytes") or 0)
        c["last_md_bytes"] = int(e.get("md_bytes") or 0)
        c["max_bytes"] = max(c["max_bytes"], c["last_bytes"])
    elif ev == "resume":
        r = a["resume"]
        r["count"] += 1
        r["last_bytes"] = int(e.get("bytes") or 0)
        r["max_bytes"] = max(r["max_bytes"], r["last_bytes"])
    elif ev == "output_flag":
        a["output_flags"]["total"] += 1
        _inc(a["output_flags"]["by_type"], e.get("type") or "?")
    elif ev == "skill_suggest":
        a.setdefault("skills", _empty()["skills"])["suggests"] += 1
    elif ev == "skill_context":
        k = a.setdefault("skills", _empty()["skills"])
        k["loads"] += 1
        k["bytes"] += int(e.get("bytes") or 0)
        if e.get("item") and e["item"] not in k["distinct"]:
            k["distinct"].append(e["item"])
        if e.get("kind") == "unnecessary":
            # point-in-time: the state at load time did not indicate the skill.
            # Whether it was actually unnecessary is decided in skill_load_usage()
            # from what the engagement did AFTER the load.
            k["unnecessary"] += 1
            lst = k.setdefault("unindicated_loads", [])
            if len(lst) < 500:
                lst.append([ts, e.get("item")])
        elif e.get("kind") == "wrong_mode":
            k["wrong_mode"] += 1
    elif ev == "integrity":
        i = a["integrity"]
        i["ops"] += 1
        i["bytes"] += int(e.get("bytes") or 0)
        i["seconds"] = round(i["seconds"] + float(e.get("seconds") or 0), 4)


def _read_lines(p: Path):
    opener = gzip.open if p.suffix == ".gz" else open
    try:
        with opener(p, "rt") as f:
            for ln in f:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    yield json.loads(ln)
                except ValueError:
                    continue  # a torn/partial line never breaks aggregation
    except (OSError, EOFError):
        return


def _load_rollup(d: Path) -> dict:
    p = d / "rollup.json"
    try:
        r = json.loads(p.read_text())
        if isinstance(r, dict) and "events" in r:
            base = _empty()
            base.update(r.get("aggregate") or {})
            return {"aggregate": base, "segments": r.get("segments", [])}
    except (OSError, ValueError):
        pass
    # missing/corrupt rollup: rebuild exactly from the immutable segments
    agg = _empty()
    segs = sorted(d.glob("events-*.ndjson.gz"), key=lambda q: int(q.name.split("-")[1].split(".")[0]))
    for s in segs:
        for e in _read_lines(s):
            _fold(agg, e)
    return {"aggregate": agg, "segments": [s.name for s in segs]}


def _rotate(d: Path) -> None:
    """Called with the lock held: fold the live file into the rollup and
    compress it to an immutable numbered segment."""
    live = d / "events.ndjson"
    roll = _load_rollup(d)
    agg = roll["aggregate"]
    for e in _read_lines(live):
        _fold(agg, e)
    n = 1 + max([int(q.name.split("-")[1].split(".")[0]) for q in d.glob("events-*.ndjson.gz")] or [0])
    seg = d / f"events-{n}.ndjson.gz"
    with open(live, "rb") as src, gzip.open(seg, "wb") as dst:
        dst.write(src.read())
    roll["segments"].append(seg.name)
    tmp = d / f"rollup.json.tmp{os.getpid()}"
    tmp.write_text(json.dumps({"events": agg["events"], "aggregate": agg, "segments": roll["segments"]},
                              separators=(",", ":")))
    tmp.replace(d / "rollup.json")
    live.write_text("")


def aggregate(engagement: Optional[str] = None) -> dict:
    d = _dir(engagement)
    if d is None:
        return _empty()
    with _locked(d):
        agg = _load_rollup(d)["aggregate"]
        agg = json.loads(json.dumps(agg))
        for e in _read_lines(d / "events.ndjson"):
            _fold(agg, e)
    return agg


def skill_load_usage(agg: dict) -> dict:
    """Outcome-based classification of skill_context loads that the engagement
    state did not indicate at load time. Such a load is JUSTIFIED when one of
    the skill's own tools (registry artifact_tools) ran afterwards in the same
    engagement — e.g. web-enumeration loaded on a bare IP right before
    http_probe/web_dir_scan (Step 7 real session) — and UNNECESSARY otherwise."""
    k = agg.get("skills") or {}
    loads = k.get("unindicated_loads") or []
    last = agg.get("tool_last_ts") or {}
    try:
        import skills as skillsmod
        reg = skillsmod.load_registry()
    except Exception:  # noqa: BLE001 - metrics must never fail
        reg = {}
    justified = []
    for ts, item in loads:
        tools = (reg.get(item) or {}).get("artifact_tools") or []
        used = sorted(t for t in tools if ts and (last.get(t) or "") > ts)
        if used:
            justified.append({"skill": item, "loaded_at": ts, "tools_used_after": used[:5]})
    legacy = max(0, int(k.get("unnecessary") or 0) - len(loads))  # pre-Step-8 rollups lack the detail
    return {"unindicated_at_load": int(k.get("unnecessary") or 0),
            "justified_by_later_use": len(justified),
            "unnecessary": int(k.get("unnecessary") or 0) - len(justified),
            "unclassified_legacy": legacy, "justified": justified[:10]}


# ====================================================================== storage measurement


def _du(p: Path) -> tuple[int, int]:
    total = n = 0
    if not p.exists():
        return 0, 0
    if p.is_file():
        return p.stat().st_size, 1
    for root, _dirs, files in os.walk(p):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
                n += 1
            except OSError:
                pass
    return total, n


def storage(engagement: Optional[str] = None) -> dict:
    """Actual bytes on disk per store (measured, not estimated)."""
    base = sessionmod.engagement_dir(engagement)
    if base is None:
        return {}
    base = Path(base)
    out = {}
    for name, rel in [("evidence_raw", "raw"), ("trace", "trace.ndjson"), ("state", "state"),
                      ("metrics", "metrics"), ("scope", "scope"), ("methodology", "methodology")]:
        b, n = _du(base / rel)
        out[name] = {"bytes": b, "files": n}
    total, files = _du(base)
    out["total"] = {"bytes": total, "files": files}
    return out


def est_tokens(nbytes: int) -> int:
    return int(round(nbytes / BYTES_PER_TOKEN))


# ====================================================================== reporting


def _skills_summary(a: dict) -> dict:
    k = a.get("skills") or {}
    out = {kk: (len(v) if kk == "distinct" else v) for kk, v in k.items() if kk != "unindicated_loads"}
    use = skill_load_usage(a)
    out["unindicated_at_load"] = use["unindicated_at_load"]
    out["justified_by_later_use"] = use["justified_by_later_use"]
    out["unnecessary"] = use["unnecessary"]
    if use["justified"]:
        out["justified"] = use["justified"][:3]
    return out


def metrics_summary(engagement: Optional[str] = None, top: int = 5) -> dict:
    """Compact metrics + token-efficiency analysis (aggregates only)."""
    slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
    if not slug:
        return {"status": "error", "message": "No active engagement. Call session_start() first."}
    a = aggregate(slug)
    st = storage(slug)
    raw_bytes = st.get("evidence_raw", {}).get("bytes", 0)
    stored = st.get("total", {}).get("bytes", 0)
    m = a["mcp"]
    art = a["artifacts"]
    ex = a["executions"]
    sc = a["scan_cache"]
    n_art = st.get("evidence_raw", {}).get("files", 0)
    distinct = len(art["distinct_read"])
    reuse = (art["reads"] - distinct) / art["reads"] if art["reads"] else None
    by_tool = sorted(m["by_tool"].items(), key=lambda kv: -kv[1]["bytes"])[:top]
    flags_open = 0
    try:
        import output_flags as of
        flags_open = of.counts(slug).get("open", 0)
    except Exception:  # noqa: BLE001
        pass
    return {
        "status": "ok", "engagement": slug, "period": {"first": a["first_ts"], "last": a["last_ts"]},
        "measured_bytes": {
            "stored_total": stored, "stored_evidence_raw": raw_bytes,
            "returned_via_mcp": m["bytes"], "artifact_bytes_read_from_disk": art["bytes_read"],
            "artifact_bytes_returned": art["bytes_returned"], "methodology_loaded": a["methodology"]["bytes"],
            "last_checkpoint": a["checkpoint"]["last_bytes"], "last_resume_md": a["checkpoint"]["last_md_bytes"],
            "last_resume_response": a["resume"]["last_bytes"]},
        "estimated_tokens": {"returned_via_mcp": est_tokens(m["bytes"]),
                             "methodology_loaded": est_tokens(a["methodology"]["bytes"]),
                             "resume_context": est_tokens(a["resume"]["last_bytes"] or a["checkpoint"]["last_md_bytes"]),
                             "note": TOKEN_NOTE},
        "executions": {"total": ex["total"], "by_status": ex["by_status"],
                       "failed": ex["by_status"].get("failed", 0) + ex["by_status"].get("timeout", 0),
                       "denied": ex["by_status"].get("denied", 0),
                       "skipped": ex["by_status"].get("skipped", 0) + ex["by_status"].get("missing_dependency", 0)},
        "mcp": {"responses": m["responses"], "avg_response_bytes": round(m["bytes"] / m["responses"]) if m["responses"]
                else 0, "max_response_bytes": m["max_bytes"],
                "top_tools_by_bytes": [{"tool": k, **v} for k, v in by_tool]},
        "artifacts": {"stored": n_art, "reads": art["reads"], "distinct_read": distinct,
                      "full_raw_retrievals": art["full_reads"], "searches": art["searches"],
                      "index_cache": a["artifact_index"]},
        "scan_cache": {"hits": sc["hits"], "misses": sc["misses"], "duplicate_scans_avoided": sc["hits"]},
        "methodology": a["methodology"],
        "checkpoint": a["checkpoint"], "resume": a["resume"],
        "skills": _skills_summary(a),
        "output_flags": {**a["output_flags"], "open": flags_open},
        "efficiency": {
            "stored_vs_returned_ratio": round(stored / m["bytes"], 2) if m["bytes"] else None,
            "estimated_context_savings_bytes": max(0, raw_bytes - art["bytes_returned"]),
            "estimated_context_savings_tokens": est_tokens(max(0, raw_bytes - art["bytes_returned"])),
            "savings_basis": "raw evidence bytes kept on disk minus artifact bytes actually returned "
                             "(an ESTIMATE of what full-output responses would have added to context)",
            "artifact_reuse_pct": round(100 * reuse, 1) if reuse is not None else None,
            "artifact_coverage_pct": round(100 * distinct / n_art, 1) if n_art else None,
            "duplicate_scans_avoided": sc["hits"],
            "scan_cache_hit_rate_pct": round(100 * sc["hits"] / (sc["hits"] + sc["misses"]), 1)
            if (sc["hits"] + sc["misses"]) else None,
            "avg_mcp_response_bytes": round(m["bytes"] / m["responses"]) if m["responses"] else 0,
            # P8 methodology bytes only (historical name); native skill_context
            # bytes are reported separately so a loaded skill is never shown as 0
            "skill_loading_overhead_bytes": a["methodology"]["bytes"],
            "native_skill_context_bytes": (a.get("skills") or {}).get("bytes", 0),
            "resume_context_bytes": a["resume"]["last_bytes"] or a["checkpoint"]["last_md_bytes"]},
        "detail": "metrics_export(...) writes the full event log locally; nothing is loaded automatically",
    }


def metrics_export(engagement: Optional[str] = None, event: Optional[str] = None, since: Optional[str] = None,
                   fmt: str = "ndjson", limit: int = 0) -> dict:
    """Write selected metric events (incl. rotated segments) to a local export
    file and return its path + counts — the events are NOT returned inline."""
    slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
    if not slug:
        return {"status": "error", "message": "No active engagement. Call session_start() first."}
    if fmt not in ("ndjson", "json", "csv"):
        return {"status": "error", "message": "fmt must be ndjson|json|csv"}
    if event and event not in EVENTS:
        return {"status": "error", "message": f"unknown event; one of {sorted(EVENTS)}"}
    d = _dir(slug)
    with _locked(d):
        segs = sorted(d.glob("events-*.ndjson.gz"), key=lambda q: int(q.name.split("-")[1].split(".")[0]))
        rows = []
        for p in segs + [d / "events.ndjson"]:
            for e in _read_lines(p):
                if event and e.get("event") != event:
                    continue
                if since and (e.get("ts") or "") < since:
                    continue
                rows.append(e)
    if limit:
        rows = rows[-int(limit):]
    exp = d / "exports"
    exp.mkdir(exist_ok=True)
    name = f"metrics-{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}.{fmt}"
    path = exp / name
    if fmt == "ndjson":
        path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))
    elif fmt == "json":
        path.write_text(json.dumps({"engagement": slug, "events": rows, "summary": metrics_summary(slug)}, indent=1))
    else:
        import csv
        keys = sorted({k for r in rows for k in r})
        with open(path, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            w.writerows(rows)
    try:  # Step 6: exports are chained
        import evidence_integrity as ei
        ei.record_file("export", path, slug, artifact_id="metrics-export", meta={"what": "metrics", "fmt": fmt})
    except Exception:  # noqa: BLE001
        pass
    by_event: dict = {}
    for r in rows:
        _inc(by_event, r.get("event"))
    return {"status": "ok", "engagement": slug, "path": str(path), "events": len(rows), "by_event": by_event,
            "bytes": path.stat().st_size, "segments_included": len(segs)}
