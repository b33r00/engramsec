"""EngramSec V2 — Burp Suite Professional REST API bridge.

Phases (work order):
  1. health + issue definitions (read-only)                         implemented
  2. issue import from a scan task, with request/response evidence  implemented
  3. scan launch                                                     implemented, gated
     (gate.active_scan: approve=True; every URL scope+CNAME gated; Burp-side
     scope include rules limited to exactly the authorized URL prefixes;
     refused for targets whose scope forbids state change or Burp)
  Montoya extension: source in integrations/burp-montoya (compiles against the Montoya API;
  NOT loaded into a running Burp yet); import_drop() consumes its drop files.

Boundaries: the REST endpoint must be loopback (the API key is a secret in the
URL path and is registered for redaction); imported issues are CANDIDATES;
issues on out-of-scope hosts are reported and never imported or authorized;
raw HTTP is sanitized (credential headers, sensitive body keys) before storage.
"""
from __future__ import annotations

import base64
import ipaddress
import os
import stat
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

import httpx

API = "v0.1"
MAX_ISSUES = 200
_TRANSPORT = None  # tests inject httpx.MockTransport


class BurpError(RuntimeError):
    pass


def _base() -> tuple[str, Optional[str]]:
    url = (os.environ.get("PENTEST_MCP_BURP_URL") or "http://127.0.0.1:1337").rstrip("/")
    p = urlsplit(url)
    host = p.hostname or ""
    try:
        loop = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loop = False
    if p.scheme not in ("http", "https") or not loop:
        raise BurpError("PENTEST_MCP_BURP_URL must be a loopback http(s) URL (the Burp REST API is local only)")
    key = (os.environ.get("PENTEST_MCP_BURP_API_KEY") or "").strip() or None
    if key:
        import redaction
        redaction.register_secret(key)
    return url, key


def _url(path: str) -> str:
    base, key = _base()
    return f"{base}/{key + '/' if key else ''}{API}/{path.lstrip('/')}"


def _client() -> httpx.Client:
    return httpx.Client(transport=_TRANSPORT, timeout=20.0, follow_redirects=False, trust_env=False)


def _get(path: str):
    with _client() as c:
        return c.get(_url(path))


def _safe_err(e: Exception) -> str:
    import redaction
    return redaction.redact_registered(f"{type(e).__name__}: {e}")


# ====================================================================== phase 1


def health() -> dict:
    try:
        r = _get("")
    except BurpError as e:
        return {"status": "error", "message": str(e)}
    except httpx.HTTPError as e:
        return {"status": "unreachable", "message": _safe_err(e),
                "hint": "Start Burp Suite Professional with the REST API enabled (Settings > Suite > REST API)."}
    return {"status": "ok" if r.status_code < 400 else "error", "http_status": r.status_code,
            "api": API, "auth": "api_key" if _base()[1] else "none",
            "server": r.headers.get("server"), "executed_scan": False}


def issue_definitions(query: Optional[str] = None, limit: int = 50) -> dict:
    try:
        r = _get("knowledge_base/issue_definitions")
        r.raise_for_status()
        defs = r.json()
    except BurpError as e:
        return {"status": "error", "message": str(e)}
    except (httpx.HTTPError, ValueError) as e:
        return {"status": "error", "message": _safe_err(e)}
    rows = [{"type_index": d.get("issue_type_id") or d.get("type_index"), "name": d.get("name"),
             "severity": d.get("typical_severity")} for d in defs if isinstance(d, dict)]
    if query:
        rows = [x for x in rows if query.lower() in str(x["name"]).lower()]
    return {"status": "ok", "count": len(rows), "definitions": rows[:max(1, min(int(limit), 500))]}


# ====================================================================== phase 2


def _decode_segments(rr: dict, key: str) -> str:
    segs = (rr or {}).get(key) or []
    out = []
    for s in segs:
        data = s.get("data") or ""
        if s.get("type") == "DataSegment":
            try:
                out.append(base64.b64decode(data).decode("utf-8", errors="replace"))
            except ValueError:
                out.append("")
        elif s.get("type") == "HighlightSegment":
            out.append(base64.b64decode(data).decode("utf-8", errors="replace") if data else "")
    return "".join(out)


def sanitize_raw_http(text: str) -> str:
    """Credential headers masked, sensitive body fields redacted, URL query sanitized."""
    from tools import webcore
    if not text:
        return text
    head, sep, body = text.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    out = []
    ctype = ""
    for i, ln in enumerate(lines):
        if i == 0:
            parts = ln.split(" ")
            if len(parts) >= 2 and parts[1].startswith(("/", "http")):
                parts[1] = webcore.sanitize_url(parts[1]) if "://" in parts[1] else \
                    webcore.sanitize_url("http://x" + parts[1])[len("http://x"):]
            out.append(" ".join(parts))
            continue
        name, colon, val = ln.partition(":")
        if not colon:
            out.append(webcore.redact_text(ln))
            continue
        if name.strip().lower() == "content-type":
            ctype = val.strip()
        out.append(f"{name}: " + next(iter(webcore.sanitize_headers({name.strip(): val.strip()}).values())))
    return "\n".join(out) + (sep + webcore.sanitize_body(body, ctype) if sep else "")


def scan_status(task_id: str) -> dict:
    try:
        r = _get(f"scan/{int(task_id)}")
        r.raise_for_status()
        data = r.json()
    except BurpError as e:
        return {"status": "error", "message": str(e)}
    except (httpx.HTTPError, ValueError, TypeError) as e:
        return {"status": "error", "message": _safe_err(e)}
    return {"status": "ok", "task_id": str(task_id), "scan_status": data.get("scan_status"),
            "metrics": data.get("scan_metrics"), "issues": len(data.get("issue_events") or [])}


def import_issues(task_id: str, max_issues: int = 100) -> dict:
    """Import issues of one scan task as CANDIDATE observations with sanitized
    request/response evidence. Out-of-scope issues are listed, never imported."""
    import evidence
    import trace as tracemod
    from config import get_config
    from tools import webcore
    cfg = get_config()
    try:
        r = _get(f"scan/{int(task_id)}")
        r.raise_for_status()
        data = r.json()
    except BurpError as e:
        return {"status": "error", "message": str(e)}
    except (httpx.HTTPError, ValueError, TypeError) as e:
        return {"status": "error", "message": _safe_err(e)}
    events = data.get("issue_events") or []
    imported, skipped, fids = [], [], []
    for ev in events[: max(1, min(int(max_issues), MAX_ISSUES))]:
        iss = ev.get("issue") or {}
        url = (iss.get("origin") or "").rstrip("/") + (iss.get("path") or "/")
        d = cfg.scope_check(url)
        if not d.allowed:
            skipped.append({"url": webcore.sanitize_url(url), "name": iss.get("name"), "scope": d.status})
            continue
        exchanges = []
        for e in (iss.get("evidence") or [])[:3]:
            rr = e.get("request_response") or {}
            if rr:
                exchanges.append({"request": sanitize_raw_http(_decode_segments(rr, "request")),
                                  "response": sanitize_raw_http(_decode_segments(rr, "response"))[:20000]})
        rec = evidence.store_evidence("http_exchange", "burp_bridge", webcore.sanitize_url(url), {
            "source": "burp_rest", "task_id": str(task_id), "issue": {k: iss.get(k) for k in (
                "name", "type_index", "serial_number", "severity", "confidence", "origin", "path")},
            "exchanges": exchanges, "description": webcore.redact_text(str(iss.get("description") or ""))[:4000]})
        evid = rec.get("evidence_id")
        sev = str(iss.get("severity") or "unknown").lower()
        fid = webcore.observe(f"[burp candidate] {iss.get('name')}", webcore.sanitize_url(url), "burp_bridge",
                              [evid] if evid else [], f"burp:{iss.get('type_index')}:{webcore.sanitize_url(url)}",
                              lead_priority={"high": "high", "medium": "medium"}.get(sev, "low"), severity=sev,
                              notes=f"Burp confidence {iss.get('confidence')}; imported, unverified")
        if fid and fid not in fids:
            fids.append(fid)
        imported.append({"url": webcore.sanitize_url(url), "name": iss.get("name"), "severity": sev,
                         "confidence": iss.get("confidence"), "evidence_id": evid, "finding_id": fid,
                         "burp": {"task_id": str(task_id), "serial_number": iss.get("serial_number"),
                                  "type_index": iss.get("type_index")}})
    out = {"status": "ran", "task_id": str(task_id), "imported": len(imported), "issues": imported[:50],
           "skipped_out_of_scope": skipped[:50], "skipped_count": len(skipped),
           "note": "Imported issues are CANDIDATES (never verified); out-of-scope issues are not imported and "
                   "never authorize their hosts.", "result": {"returncode": 0}}
    return tracemod.finalize_tool("burp_bridge", f"burp task {task_id}", {"action": "import_issues",
                                                                          "task_id": str(task_id)}, out,
                                  extra_finding_refs=fids)


# ====================================================================== Montoya drop import

DROP_FORMAT = "engramsec-burp-drop/1"
MAX_DROP_BYTES = 16 * 1024 * 1024
MAX_DROP_FILES = 20


def _drop_dir() -> tuple[Optional[Path], Optional[str]]:
    raw = os.environ.get("PENTEST_MCP_BURP_DROP", "")
    if not raw:
        return None, "PENTEST_MCP_BURP_DROP is not set (absolute directory shared with the Burp extension)"
    d = Path(raw)
    if not d.is_absolute():
        return None, "PENTEST_MCP_BURP_DROP must be absolute"
    try:
        st = d.lstat()
    except OSError:
        return None, "drop directory does not exist"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return None, "drop directory must be a real directory (not a symlink)"
    if st.st_uid != os.getuid() or st.st_mode & 0o022:
        return None, "drop directory must be owned by this user and not group/world-writable"
    return d, None


def import_drop(max_files: int = MAX_DROP_FILES) -> dict:
    """Import files written by the EngramSec Montoya extension: manifest-verified (fail closed),
    re-sanitized, scope-checked per item, stored as http_exchange evidence + CANDIDATE observations.
    Processed files move to processed/<sha256>.json (never deleted; replays are not re-imported)."""
    import hashlib
    import json as _json
    import evidence
    import trace as tracemod
    from config import get_config
    from tools import webcore
    d, err = _drop_dir()
    if err:
        return {"status": "error", "message": err}
    cfg = get_config()
    done = d / "processed"
    done.mkdir(mode=0o700, exist_ok=True)
    files = sorted(f for f in d.iterdir() if f.name.endswith(".json") and not f.name.startswith("."))
    imported, skipped, rejected, fids, dup = [], [], [], [], 0
    for f in files[: max(1, min(int(max_files), MAX_DROP_FILES))]:
        try:
            st = f.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_DROP_BYTES:
                rejected.append({"file": f.name, "reason": "not a regular file or too large"})
                continue
            data = f.read_bytes()
            man = f.with_name(f.name + ".sha256")
            want = man.read_text().strip() if man.is_file() and not man.is_symlink() else ""
        except OSError as e:
            rejected.append({"file": f.name, "reason": type(e).__name__})
            continue
        sha = hashlib.sha256(data).hexdigest()
        if not want or want != sha:
            rejected.append({"file": f.name, "reason": "manifest missing or SHA-256 mismatch (fail closed)"})
            continue
        if (done / f"{sha}.json").exists():
            dup += 1
            f.unlink()  # identical content already archived under processed/
            man.unlink(missing_ok=True)
            continue
        try:
            doc = _json.loads(data)
            if doc.get("format") != DROP_FORMAT or not isinstance(doc.get("items"), list):
                raise ValueError("format")
        except ValueError:
            rejected.append({"file": f.name, "reason": f"not {DROP_FORMAT}"})
            continue
        for it in doc["items"][:50]:
            url = str(it.get("url") or "")
            dec = cfg.scope_check(url)
            if not dec.allowed:
                skipped.append({"url": webcore.sanitize_url(url), "scope": dec.status})
                continue
            try:
                req = base64.b64decode(it.get("request_b64") or "").decode("latin-1")
                resp = base64.b64decode(it["response_b64"]).decode("latin-1") if it.get("response_b64") else ""
            except (ValueError, TypeError):
                skipped.append({"url": webcore.sanitize_url(url), "scope": "malformed item"})
                continue
            surl = webcore.sanitize_url(url)
            rec = evidence.store_evidence("http_exchange", "burp_bridge", surl, {
                "source": "burp_montoya_drop", "drop_sha256": sha, "method": str(it.get("method") or "")[:16],
                "exchanges": [{"request": sanitize_raw_http(req)[:60000], "response": sanitize_raw_http(resp)[:20000]}],
                "truncated": bool(it.get("request_truncated") or it.get("response_truncated"))})
            evid = rec.get("evidence_id")
            fid = webcore.observe(f"[burp selection] {str(it.get('method') or 'GET')[:16]} {surl}", surl,
                                  "burp_bridge", [evid] if evid else [], f"burp-drop:{surl}",
                                  lead_priority="low", notes="Operator-selected in Burp; imported, unverified")
            if fid and fid not in fids:
                fids.append(fid)
            imported.append({"url": surl, "evidence_id": evid, "finding_id": fid})
        os.replace(f, done / f"{sha}.json")
        man.replace(done / f"{sha}.json.sha256")
    out = {"status": "ran", "imported": len(imported), "items": imported[:50], "skipped_out_of_scope": skipped[:50],
           "rejected_files": rejected, "duplicates_ignored": dup, "pending_files": max(0, len(files) - MAX_DROP_FILES),
           "note": "Burp selections are CANDIDATE evidence; Burp's scope never authorizes a host.",
           "result": {"returncode": 0}}
    return tracemod.finalize_tool("burp_bridge", "burp drop", {"action": "import_drop"}, out, extra_finding_refs=fids)


# ====================================================================== phase 3 (gated)


async def scan_launch(urls: list, approve: bool = False, scan_configuration: Optional[str] = None) -> dict:
    import trace as tracemod
    from config import get_config
    from tools import webcore
    cfg = get_config()
    gate = "gate.active_scan_bugbounty" if cfg.mode == "bugbounty" else "gate.active_scan"
    if cfg.mode == "bugbounty" and not scan_configuration:
        return {"status": "error", "gate": gate, "executed": False,
                "message": "bug-bounty Burp scans need scan_configuration=<named Burp configuration> whose "
                           "throttling/concurrency the operator has set to the program's limits; EngramSec cannot "
                           "rate-limit traffic Burp sends itself"}
    if not approve:
        return {"status": "approval_required", "gate": gate, "executed": False,
                "requirement": "Burp active scans crawl and send audit payloads; approve=True only after the "
                               "operator confirms the program/lab permits it."}
    allowed, denied = [], []
    for u in list(dict.fromkeys(urls or []))[:20]:
        n = webcore.normalize_url(str(u)) or str(u)
        reason = await webcore.full_gate(n, tool="burp")
        d = cfg.scope_check(n)
        restr = d.restrictions or {}
        if not reason and restr.get("allow_state_change") is False:
            reason = "scope forbids state-changing requests on this target (Burp audits send them)"
        if not reason and any(t in (restr.get("forbid_tools") or []) for t in ("burp", "burp_bridge")):
            reason = "scope forbids Burp on this target"
        (denied.append({"url": u, "reason": reason}) if reason else allowed.append(n))
    args = {"action": "scan_launch", "urls": allowed, "scan_configuration": scan_configuration}
    if not allowed:
        reason = "no URL is authorized by the central scope policy (fail closed)"
        return tracemod.finalize_tool("burp_bridge", "burp scan", args, {
            "status": "denied", "reason": reason, "denied": denied, "result": {"denied": True, "denied_reason": reason}})
    body = {"urls": allowed,
            "scope": {"include": [{"rule": u, "type": "SimpleScopeDef"} for u in allowed]}}
    if scan_configuration:
        body["scan_configurations"] = [{"name": str(scan_configuration), "type": "NamedConfiguration"}]
    try:
        with _client() as c:
            r = c.post(_url("scan"), json=body)
        r.raise_for_status()
    except BurpError as e:
        return {"status": "error", "message": str(e)}
    except httpx.HTTPError as e:
        return {"status": "error", "message": _safe_err(e)}
    task = (r.headers.get("location") or "").rstrip("/").split("/")[-1] or None
    out = {"status": "ran", "task_id": task, "urls": allowed, "denied": denied,
           "burp_scope_include": allowed, "scan_configuration": scan_configuration,
           "rate_control": "Burp-side (named scan configuration); EngramSec does not proxy Burp's own traffic",
           "note": "Scan runs inside Burp; poll with action='scan_status', then "
                   "action='import_issues'. Results are candidates.",
           "result": {"returncode": 0}}
    return tracemod.finalize_tool("burp_bridge", "burp scan", args, out)
