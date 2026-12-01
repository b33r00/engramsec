"""Shared scan reuse cache for P6 web tools and P7 service enumerators (Step 4).

"Search existing artifacts before repeating scans" with a deterministic
fingerprint, so a result is reused only for a genuinely equivalent run:

    tool + implementation version + binary identity (path, size, mtime of the
    underlying executables) + normalized target + proto/port + relevant args +
    wordlist SHA-256 + scope-policy SHA-256 + mode + rate settings + a keyed
    hash of any supplied credentials (never stored).

Store: sessions/<slug>/state/scan_cache.json (flock, atomic) — engagement
specific, never shared. It is a cache: losing it only means re-scanning; the
original evidence, trace run and inventory records remain the provenance.

Rules
* Callers run the scope gate FIRST; lookup re-checks that the stored scope
  hash equals the current one (fingerprint includes it as well).
* Only successful, complete runs are stored (status ran, reachable, no error,
  not denied/failed/timeout/partial).
* A hit requires the original evidence to still exist and verify.
* Entries expire (max_age, default 24 h, env PENTEST_MCP_SCAN_CACHE_MAX_AGE).
* force=True bypasses lookup (callers simply do not call lookup).
* Hits/misses are recorded in Step 3 metrics; a hit is traced as an op that
  points at the original run (the original artifact is untouched).
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shutil
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import session as sessionmod

IMPL_VERSION = "pentest-mcp/scan-cache/1"
DEFAULT_MAX_AGE = int(os.environ.get("PENTEST_MCP_SCAN_CACHE_MAX_AGE", str(24 * 3600)))
_VOLATILE_ARGS = {"force", "max_age", "observe", "attach_to", "parent_run_id", "timeout", "max_results"}
_wl_cache: dict = {}
_bin_cache: dict = {}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _slug(engagement: Optional[str]) -> Optional[str]:
    return sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()


def _path(slug: str) -> Path:
    d = sessionmod.SESSIONS_DIR / slug / "state"
    d.mkdir(parents=True, exist_ok=True)
    return d / "scan_cache.json"


@contextmanager
def _locked(slug: str, write: bool = True):
    p = _path(slug)
    lock = open(p.with_suffix(".lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        try:
            data = json.loads(p.read_text()) if p.exists() else {}
            if not isinstance(data, dict) or data.get("engagement") not in (None, slug):
                data = {}
        except (ValueError, OSError):
            data = {}  # corrupt cache == empty cache (it is only a cache)
        data.setdefault("engagement", slug)
        data.setdefault("entries", {})
        yield data
        if write:
            tmp = p.with_name(p.name + f".tmp{os.getpid()}")
            tmp.write_text(json.dumps(data, separators=(",", ":"), default=str))
            tmp.replace(p)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


# ====================================================================== fingerprint


def binary_identity(name: str) -> Optional[str]:
    """Cheap, deterministic proxy for a tool version: resolved path + size +
    mtime of the executable (changes when the binary is upgraded)."""
    if name in _bin_cache:
        return _bin_cache[name]
    p = shutil.which(name)
    ident = None
    if p:
        st = os.stat(os.path.realpath(p))
        ident = hashlib.sha256(f"{os.path.realpath(p)}|{st.st_size}|{int(st.st_mtime)}".encode()).hexdigest()[:16]
    _bin_cache[name] = ident
    return ident


def file_sha256(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = (os.path.realpath(path), st.st_size, st.st_mtime)
    if key not in _wl_cache:
        import artifact_index
        _wl_cache[key] = artifact_index.sha256_file(Path(path))
    return _wl_cache[key]


def scope_sha() -> Optional[str]:
    try:
        import engagement as engmod
        return engmod.scope_ref().get("sha256")
    except Exception:  # noqa: BLE001
        return None


def fingerprint(tool: str, target: str, args: dict, *, proto: Optional[str] = None, port: Optional[int] = None,
                binaries: tuple = (), wordlist: Optional[str] = None, secrets: tuple = (),
                engagement: Optional[str] = None) -> tuple[str, dict]:
    """Returns (fingerprint, components). Components never contain secrets."""
    from config import get_config
    cfg = get_config()
    slug = _slug(engagement) or ""
    rel_args = {k: v for k, v in sorted((args or {}).items()) if k not in _VOLATILE_ARGS}
    comp = {
        "tool": tool, "impl": IMPL_VERSION,
        "binaries": {b: binary_identity(b) for b in sorted(set(binaries))},
        "target": str(target).strip().lower(), "proto": proto, "port": port,
        "args": rel_args,
        "wordlist_sha256": file_sha256(wordlist) if wordlist else None,
        "scope_sha256": scope_sha(), "mode": cfg.mode,
        "rate": {k: getattr(cfg, k, None) for k in ("rate_limit", "max_concurrency", "requests_per_second")
                 if hasattr(cfg, k)},
        "credentials": "supplied" if any(secrets) else None,
    }
    blob = json.dumps(comp, sort_keys=True, default=str)
    if any(secrets):  # keyed by engagement: equal creds in other engagements never collide; never stored
        blob += "|" + hashlib.sha256((slug + "\x00" + "\x00".join(str(s) for s in secrets if s)).encode()).hexdigest()
    return hashlib.sha256(blob.encode()).hexdigest()[:32], comp


# ====================================================================== store / lookup


def _metric(slug, tool, hit, cache):
    try:
        import metrics
        metrics.record("scan_cache", slug, tool=tool, hit=bool(hit), cache=cache)
    except Exception:  # noqa: BLE001
        pass


def _evidence_ok(slug: str, refs: list) -> Optional[str]:
    import evidence_integrity as ei
    for r in refs or []:
        if not str(r).startswith("ev-"):
            continue
        v = ei.check_evidence(r, slug)
        if v["status"] not in ("verified", "unrecorded"):
            return f"{r}: {v['status']}"
    return None


def lookup(fp: str, tool: str, engagement: Optional[str] = None, max_age: Optional[int] = None,
           cache: str = "scan") -> Optional[dict]:
    """Return a valid cached entry or None (and record the hit/miss)."""
    slug = _slug(engagement)
    if not slug:
        return None
    with _locked(slug, write=False) as data:
        e = data["entries"].get(fp)
    reason = None
    if e is None:
        reason = "absent"
    else:
        age = time.time() - float(e.get("stored_epoch") or 0)
        if age > (DEFAULT_MAX_AGE if max_age is None else int(max_age)):
            reason = "expired"
        elif e.get("scope_sha256") != scope_sha():
            reason = "scope_changed"
        else:
            bad = _evidence_ok(slug, e.get("evidence_refs") or [])
            if bad:
                reason = f"evidence_invalid ({bad})"
    if reason:
        if e is not None and reason != "absent":
            invalidate(fp, slug)
        _metric(slug, tool, False, cache)
        return None
    _metric(slug, tool, True, cache)
    return dict(e)


def store(fp: str, comp: dict, tool: str, target: str, run_id: Optional[str], evidence_refs: list, summary: dict,
          engagement: Optional[str] = None) -> bool:
    slug = _slug(engagement)
    if not slug or not run_id:
        return False
    entry = {"fingerprint": fp, "tool": tool, "target": target, "run_id": run_id,
             "evidence_refs": [r for r in evidence_refs if r], "summary": summary,
             "components": comp, "scope_sha256": comp.get("scope_sha256"), "cached_at": _now(),
             "stored_epoch": time.time()}
    with _locked(slug) as data:
        data["entries"][fp] = entry
    return True


def invalidate(fp: Optional[str] = None, engagement: Optional[str] = None, tool: Optional[str] = None) -> int:
    slug = _slug(engagement)
    if not slug:
        return 0
    with _locked(slug) as data:
        keys = [k for k, v in data["entries"].items() if (fp is None or k == fp) and (tool is None or v["tool"] == tool)]
        for k in keys:
            del data["entries"][k]
    return len(keys)


def entries(engagement: Optional[str] = None, tool: Optional[str] = None) -> list[dict]:
    slug = _slug(engagement)
    if not slug:
        return []
    with _locked(slug, write=False) as data:
        return [{k: v.get(k) for k in ("fingerprint", "tool", "target", "run_id", "cached_at", "evidence_refs")}
                for v in data["entries"].values() if tool is None or v["tool"] == tool]


def is_complete(out: dict) -> bool:
    """Only successful, complete executions may be cached."""
    if not isinstance(out, dict) or out.get("status") != "ran" or out.get("cached"):
        return False
    if out.get("reachable") is False or out.get("error") or out.get("partial") or out.get("timed_out"):
        return False
    inner = out.get("result") if isinstance(out.get("result"), dict) else {}
    if inner.get("denied") or inner.get("timed_out"):
        return False
    rc = inner.get("returncode")
    return rc in (None, 0) and inner.get("ok", True) is not False


def hit_response(e: dict, tool: str, target: str, parent_run_id: Optional[str] = None) -> dict:
    """Build the tool response for a cache hit and trace it as an op pointing
    at the original run (nothing is executed, the original is untouched)."""
    import trace as tracemod
    out = dict(e.get("summary") or {})
    out.update({"status": "ran", "cached": True, "cached_from_run": e.get("run_id"), "cached_at": e.get("cached_at"),
                "evidence_refs": e.get("evidence_refs"), "fingerprint": e.get("fingerprint"),
                "note": "Equivalent earlier run reused (same fingerprint: tool/version/target/args/scope/mode); "
                        "no new requests. Pass force=True to re-scan."})
    ev = tracemod.record_op(tool, "ran", {"cached": True, "from_run": e.get("run_id"), "target": target,
                                          "fingerprint": e.get("fingerprint")})
    if ev:
        out["run_id"] = ev["run_id"]
    return out
