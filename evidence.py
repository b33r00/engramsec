"""Evidence & findings management — engagement-specific, local, append-only.

Design constraints (P4):
  * Three INDEPENDENT fields per finding:
      - lead_priority       investigation priority/status (high/medium/low/dead_end)
      - severity            vulnerability severity (info/low/medium/high/critical)
      - verification_status candidate/verified/false_positive/unverified
  * Raw evidence is IMMUTABLE: requests, responses, command outputs and
    screenshots are written once (content-addressed) and never overwritten.
    Reclassifying or updating a finding only edits the finding record and its
    classification history — never the raw evidence it references.
  * Stable finding IDs (derived from a dedup key) give automatic deduplication;
    findings reference evidence by id and keep an append-only classification
    history.
  * Proof capsules hold a reproducible, SANITIZED command + execution metadata,
    for sharing/replay. The real (unsanitized) command lives only in local raw
    evidence and is what replay/verify actually re-runs.
  * Verification is enumeration-safe: it re-runs the recorded enumeration
    command through the policy-enforced runner and checks for a benign marker.
    It never runs an exploit; intrusive commands are refused.

On-disk layout (per engagement), where high/medium/low/dead_ends reflect
INVESTIGATION PRIORITY, not vulnerability severity:

    sessions/<slug>/
        findings/            canonical finding records (JSON)
        findings/capsules/   proof capsules
        raw/                 immutable evidence blobs (content-addressed)
        high/ medium/ low/   lead-priority bucket pointers
        dead_ends/
"""
from __future__ import annotations

import hashlib
import time
import json
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import session as sessionmod
from config import get_config

LEAD_PRIORITIES = {"high", "medium", "low", "dead_end"}
SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}
VERIFICATION = {"candidate", "verified", "false_positive", "unverified"}

# lead_priority -> bucket directory name (note dead_end -> dead_ends)
_BUCKET = {"high": "high", "medium": "medium", "low": "low", "dead_end": "dead_ends"}
_ALL_BUCKETS = set(_BUCKET.values())


class EvidenceError(RuntimeError):
    pass


# Record-level metadata keys written by store_evidence. A payload must never use
# them: the record merge would overwrite the metadata, and the content-address
# verifier (which excludes these keys) would then report genuine evidence as
# "modified". Colliding payload keys are renamed to "payload_<key>".
RESERVED_RECORD_KEYS = ("evidence_id", "kind", "tool", "target", "created_at", "sha256", "immutable")


def _safe_payload(payload: dict) -> dict:
    if not any(k in payload for k in RESERVED_RECORD_KEYS):
        return payload
    return {(f"payload_{k}" if k in RESERVED_RECORD_KEYS else k): v for k, v in payload.items()}


# ---- paths ----


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _base(engagement: Optional[str]) -> Path:
    d = sessionmod.engagement_dir(engagement)
    if d is None:
        raise EvidenceError("No active engagement. Call session_start() first "
                            "(or pass engagement=).")
    return d


def _dirs(engagement: Optional[str]) -> dict:
    base = _base(engagement)
    paths = {
        "base": base,
        "findings": base / "findings",
        "capsules": base / "findings" / "capsules",
        "raw": base / "raw",
        **{name: base / name for name in _ALL_BUCKETS},
    }
    for p in paths.values():
        p.mkdir(parents=True, exist_ok=True)
    return paths


# ---- sanitization (for capsules; raw evidence is kept verbatim, local only) ----

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}")
_BEARER_RE = re.compile(r"(?i)(bearer\s+)\S+")
_SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
                      "proxy-authorization", "x-csrf-token", "x-xsrf-token", "x-amz-security-token"}


# Credentials explicitly supplied to a tool are registered in the ephemeral
# (memory-only) registry in redaction.py — ONE implementation shared by
# evidence, trace, journal, checkpoints, activity log and MCP responses.
import redaction as _redaction  # noqa: E402


def register_secret(value, username=None) -> None:
    _redaction.register_secret(value, username)


def redact_secrets(text: str) -> str:
    return _redaction.redact_registered(text)


def _sanitize_text(text: str) -> str:
    if not text:
        return text
    text = _redaction.redact_text(text)
    return _JWT_RE.sub("<redacted:jwt>", text)


def _sanitize_cmd(cmd: list) -> list:
    out = _redaction.redact_argv(cmd) or []
    return [_JWT_RE.sub("<redacted:jwt>", p) for p in out]


def _sanitize_headers(headers: dict) -> dict:
    return {k: ("<redacted>" if k.lower() in _SENSITIVE_HEADERS else _sanitize_text(str(v)))
            for k, v in (headers or {}).items()}


# public aliases so other modules (trace.py) share one redaction implementation
def sanitize_text(text: str) -> str:
    return _sanitize_text(text)


def sanitize_cmd(cmd: list) -> list:
    return _sanitize_cmd(cmd)


# ---- immutable evidence store ----


def _index_hook(path: Path) -> None:
    """Step 4: index the new/changed store file now (derived index; never raises)."""
    try:
        import artifact_index
        slug = path.resolve().parent.parent.name if path.parent.name in ("raw", "capsules") else \
            path.resolve().parent.parent.name
        if path.parent.name == "capsules":
            slug = path.resolve().parents[2].name
        artifact_index.touch(path, slug)
    except Exception:  # noqa: BLE001
        pass


def _preserve_tampered(path: Path) -> None:
    """A content-addressed file whose content no longer matches its address
    was modified after storage. Never reuse it silently: move it (unchanged)
    to raw/tampered/ with a timestamp and record an incident line; the caller
    then writes the genuine record under the original id."""
    qdir = path.parent / "tampered"
    qdir.mkdir(exist_ok=True)
    dst = qdir / f"{path.stem}.{int(time.time() * 1000)}{path.suffix}"
    try:
        import evidence_integrity as ei
        sha, size = ei.sha256_file(path)
        ei.record("tamper_quarantined", _slug_of(path), path.stem, ei._rel(_slug_of(path), path), sha, size,
                  {"preserved_as": f"raw/tampered/{dst.name}", "issue": "content no longer matches its address"})
    except Exception:  # noqa: BLE001
        pass
    path.replace(dst)
    with open(qdir / "incidents.ndjson", "a") as f:
        f.write(json.dumps({"ts": _now(), "evidence_id": path.stem, "issue": "content no longer matches its "
                            "content address; original preserved", "preserved_as": dst.name}) + "\n")


def _write_once(path: Path, data: dict) -> None:
    if path.exists():
        return  # content-addressed: identical payload already stored, keep original
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str))
    tmp.replace(path)
    _integrity_hook("evidence_created", path, {"kind": data.get("kind"), "tool": data.get("tool")})
    _index_hook(path)


def _integrity_hook(event: str, path: Path, meta: Optional[dict] = None) -> None:
    """Step 6: chain a hash event for a newly written store file (never raises)."""
    try:
        import evidence_integrity
        evidence_integrity.record_file(event, path, _slug_of(path), meta=meta)
    except Exception:  # noqa: BLE001
        pass


def _slug_of(path: Path) -> str:
    rel = Path(os.path.abspath(path)).relative_to(os.path.abspath(sessionmod.SESSIONS_DIR))
    return rel.parts[0]


def store_evidence(kind: str, tool: str, target: str, payload: dict,
                   engagement: Optional[str] = None) -> dict:
    """Store an immutable, content-addressed evidence record. Identical payloads
    map to the same evidence_id and are never rewritten. `payload` carries the
    meaningful content (command/stdout/stderr, or request/response)."""
    paths = _dirs(engagement)
    payload = _safe_payload(payload)
    # v1.0.1: no operator-supplied secret is ever persisted, not even in raw
    # evidence. Registered values are removed everywhere; command lines get the
    # argv-aware credential redaction. Target output is otherwise kept verbatim
    # (a secret DISCOVERED on the target is the evidence of a finding). The
    # content address is computed over the redacted payload, so integrity holds.
    payload = _redaction.deep_redact_registered(payload)
    if isinstance(payload.get("command"), list):
        payload["command"] = _redaction.redact_argv(payload["command"])
    canonical = json.dumps({k: payload[k] for k in sorted(payload)}, sort_keys=True, default=str)
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    eid = "ev-" + digest[:16]
    path = paths["raw"] / f"{eid}.json"
    if path.exists():
        try:
            stored = json.loads(path.read_text())
            sp = {k: v for k, v in stored.items()
                  if k not in RESERVED_RECORD_KEYS}
            ok = hashlib.sha256(json.dumps({k: sp[k] for k in sorted(sp)}, sort_keys=True,
                                           default=str).encode()).hexdigest() == digest
        except (ValueError, OSError):
            ok = False
        if ok:
            return stored
        _preserve_tampered(path)  # keep the modified file for investigation; write the genuine record
    record = {
        "evidence_id": eid,
        "kind": kind,
        "tool": tool,
        "target": target,
        "created_at": _now(),
        "sha256": digest,
        "immutable": True,
        **payload,
    }
    _write_once(path, record)
    return record


def store_evidence_file(src_path: str, kind: str, tool: str, target: str,
                        meta: Optional[dict] = None, engagement: Optional[str] = None) -> dict:
    """Store an immutable binary evidence blob (e.g. a screenshot). The bytes are
    content-addressed and copied into raw/ once; a sidecar JSON holds metadata."""
    paths = _dirs(engagement)
    data = Path(src_path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    eid = "ev-" + digest[:16]
    ext = Path(src_path).suffix or ".bin"
    if ext == ".json":  # never collide with the metadata sidecar ev-<id>.json
        ext = ".raw.json"
    blob = paths["raw"] / f"{eid}{ext}"
    side = paths["raw"] / f"{eid}.json"
    if not blob.exists():
        blob.write_bytes(data)
        _integrity_hook("blob_created", blob, {"kind": kind, "tool": tool})
    record = {
        "evidence_id": eid, "kind": kind, "tool": tool, "target": target,
        "created_at": _now(), "sha256": digest, "immutable": True,
        "blob_path": str(blob), "meta": _redaction.deep_redact(meta or {}),
    }
    _write_once(side, record)
    return record


def evidence_from_tool_result(tool: str, target: str, tool_result: dict,
                              engagement: Optional[str] = None) -> Optional[dict]:
    """Capture evidence from a run_command-style result (as returned by the
    recon/web/dns tools). Returns the evidence record, or None if there is
    nothing runnable to capture (e.g. a denied/unavailable call)."""
    inner = tool_result.get("result", tool_result) if isinstance(tool_result, dict) else {}
    if isinstance(inner, dict) and "cmd" in inner:
        payload = {
            "command": inner.get("cmd"),
            "returncode": inner.get("returncode"),
            "stdout": inner.get("stdout", ""),
            "stderr": inner.get("stderr", ""),
            "duration_s": inner.get("duration_s"),
        }
        if inner.get("flags"):
            payload["flags"] = inner["flags"]
        return store_evidence("command", tool, target, payload, engagement)
    # non-command tools (e.g. DNS) — capture the structured output as evidence
    if isinstance(tool_result, dict):
        return store_evidence("tool_output", tool, target, {"output": tool_result}, engagement)
    return None


_NON_CAPTURABLE = {"denied", "unavailable", "no_wordlist", "error"}


def record_execution_evidence(tool: str, target: str, tool_result: dict,
                              engagement: Optional[str] = None) -> Optional[dict]:
    """Store immutable evidence for a successful execution regardless of
    observe/attach, so the trace can reference real evidence and progress can be
    reconstructed. No-op for non-run results or when no engagement is active."""
    if isinstance(tool_result, dict) and tool_result.get("status") in _NON_CAPTURABLE:
        return None
    try:
        return evidence_from_tool_result(tool, target, tool_result, engagement)
    except EvidenceError:
        return None


def capture_tool_output(tool: str, target: str, tool_result: dict,
                        attach_to: Optional[str] = None, observe_flag: bool = False,
                        engagement: Optional[str] = None) -> Optional[dict]:
    """Shared hook used by the core tools: when `attach_to` or `observe_flag` is
    set and the tool actually ran, capture the output as immutable evidence and
    either attach it to an existing finding or create a candidate observation.
    Returns the finding record, or None when nothing was captured."""
    if not (attach_to or observe_flag):
        return None
    if isinstance(tool_result, dict) and tool_result.get("status") in _NON_CAPTURABLE:
        return None
    try:
        if attach_to:
            return attach(attach_to, tool, target, tool_result, engagement=engagement)
        return observe(tool, target, tool_result, engagement=engagement)
    except EvidenceError:
        return None


# ---- findings ----


def _finding_path(paths: dict, finding_id: str) -> Path:
    return paths["findings"] / f"{finding_id}.json"


def _stable_id(dedup_key: str) -> str:
    return "fnd-" + hashlib.sha1(dedup_key.encode()).hexdigest()[:12]


# ---- stable finding identity (Step 8) ----
#
# A finding about a web resource is identified by (origin, path, finding type),
# not by its title: the Step 7 session produced fnd-4a34cef77039 (scanner,
# key "web_dir_scan|<origin>|/backup.zip|sensitive") and fnd-bbb420cd0c34
# (manual, key "<tool>|<full url>|<title>") for the same resource. When the
# type is unknown (an untyped manual add), the TOOL stands in for it, so an
# untyped finding only merges with one recorded by the same tool — a different
# issue on the same path ("default creds on /admin" via http_repeat) does not
# collapse into the scanner's sensitive-path observation.

_RESOURCE_KEY_RE = re.compile(r"^([^|]+)\|(https?://[^|/]+)\|(/[^|]*)\|([^|]+)$", re.I)


def _norm_origin_path(url: str) -> Optional[tuple[str, str]]:
    from urllib.parse import urlsplit
    try:
        u = urlsplit(str(url).strip())
        if u.scheme.lower() not in ("http", "https") or not u.hostname:
            return None
        port = u.port
    except ValueError:
        return None
    scheme = u.scheme.lower()
    host = u.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    default = {"http": 80, "https": 443}[scheme]
    origin = f"{scheme}://{host}" + (f":{port}" if port and port != default else "")
    path = (u.path or "/")
    path = path.rstrip("/") or "/"
    return origin, path


def resource_identity(tool: Optional[str], target: str, finding_type: Optional[str] = None,
                      dedup_key: Optional[str] = None) -> Optional[dict]:
    """{origin, path, type, tool} for a finding about a specific web path
    (not the site root), else None. An explicit dedup_key of the form
    tool|origin|/path|type (web_dir_scan observations) wins over `target`."""
    if dedup_key:
        m = _RESOURCE_KEY_RE.match(dedup_key)
        if not m:
            return None
        op = _norm_origin_path(m.group(2) + m.group(3))
        tool, ftype = m.group(1), m.group(4)
    else:
        op = _norm_origin_path(target)
        ftype = finding_type
    if not op or op[1] == "/":
        return None
    return {"origin": op[0], "path": op[1], "type": (ftype or "").strip().lower() or None,
            "tool": (tool or "-").strip().lower()}


def _record_resource(rec: dict) -> Optional[dict]:
    r = rec.get("resource")
    if isinstance(r, dict) and r.get("origin") and r.get("path"):
        return r
    # legacy records (pre-Step-8): derive from the stored key / target
    k = rec.get("dedup_key") or ""
    if _RESOURCE_KEY_RE.match(k):
        return resource_identity(None, "", dedup_key=k)
    return resource_identity(rec.get("tool"), rec.get("target") or "", None)


def _same_resource(a: dict, b: dict) -> bool:
    if a["origin"] != b["origin"] or a["path"] != b["path"]:
        return False
    if a["type"] and b["type"]:
        return a["type"] == b["type"]
    return a["tool"] == b["tool"]          # type unknown on one side: tool stands in


def _find_same_resource(paths: dict, res: dict) -> Optional[Path]:
    best = None
    for fp in sorted(paths["findings"].glob("fnd-*.json")):
        try:
            rec = json.loads(fp.read_text())
        except (OSError, ValueError):
            continue
        other = _record_resource(rec)
        if other and _same_resource(res, other):
            exact = bool(res["type"]) and res["type"] == other.get("type")
            key = (0 if exact else 1, rec.get("seq") or 0)
            if best is None or key < best[0]:
                best = (key, fp)
    return best[1] if best else None


_FINDING_TEXT = ("title", "notes", "description", "verify_marker", "dedup_key")


def _save_finding(paths: dict, rec: dict) -> None:
    for k in _FINDING_TEXT:  # v1.0.1: operator text never persists a credential
        if isinstance(rec.get(k), str):
            rec[k] = _redaction.redact_text(rec[k])
    (_finding_path(paths, rec["finding_id"])).write_text(json.dumps(rec, indent=2, default=str))
    _sync_buckets(paths, rec)
    _integrity_hook("finding_saved", _finding_path(paths, rec["finding_id"]),
                    {"finding_id": rec["finding_id"], "verification_status": rec.get("verification_status"),
                     "evidence_ids": rec.get("evidence_ids") or []})
    _index_hook(_finding_path(paths, rec["finding_id"]))


def _bucket_pointer(rec: dict) -> dict:
    return {
        "finding_id": rec["finding_id"],
        "title": rec["title"],
        "target": rec["target"],
        "severity": rec["severity"],
        "verification_status": rec["verification_status"],
        "lead_priority": rec["lead_priority"],
        "ref": f"findings/{rec['finding_id']}.json",
    }


def _sync_buckets(paths: dict, rec: dict) -> None:
    """Keep exactly one bucket pointer, in the folder matching lead_priority."""
    keep = _BUCKET[rec["lead_priority"]]
    for bucket in _ALL_BUCKETS:
        ptr = paths[bucket] / f"{rec['finding_id']}.json"
        if bucket == keep:
            ptr.write_text(json.dumps(_bucket_pointer(rec), indent=2, default=str))
        elif ptr.exists():
            ptr.unlink()


def _trace_op(tool: str, args: dict, finding_id: str, engagement: Optional[str]) -> None:
    """Emit an investigation-op trace event for an EXPLICIT finding operation.
    Lazy import avoids a load-time cycle (trace imports evidence)."""
    try:
        import trace as tracemod
        tracemod.record_op(tool, "ran", args, finding_refs=[finding_id], engagement=engagement)
    except Exception:  # noqa: BLE001 - tracing must never break a finding write
        pass


def add_finding(title: str, target: str, tool: Optional[str] = None,
                severity: str = "unknown", lead_priority: str = "medium",
                verification_status: str = "candidate", dedup_key: Optional[str] = None,
                evidence_ids: Optional[list] = None, notes: str = "",
                verify_marker: Optional[str] = None, engagement: Optional[str] = None,
                trace_op: bool = True, finding_type: Optional[str] = None) -> dict:
    """Create a finding (or merge into an existing one with the same dedup key
    or the same resource identity: origin + path + finding type, see
    resource_identity). The three classification fields are independent.
    Returns the finding record (with merged=True when it merged).
    trace_op=False suppresses the op-trace (used when a finding is created as a
    side effect of an execution, which the execution trace already records)."""
    if lead_priority not in LEAD_PRIORITIES:
        raise EvidenceError(f"lead_priority must be one of {sorted(LEAD_PRIORITIES)}")
    if severity not in SEVERITIES:
        raise EvidenceError(f"severity must be one of {sorted(SEVERITIES)}")
    if verification_status not in VERIFICATION:
        raise EvidenceError(f"verification_status must be one of {sorted(VERIFICATION)}")

    paths = _dirs(engagement)
    # v1.0.1: redact BEFORE identity is derived, so the dedup key / finding id
    # never encode a credential and merges stay consistent
    title = _redaction.redact_text(title)
    notes = _redaction.redact_text(notes) if isinstance(notes, str) else notes
    dedup_key = _redaction.redact_text(dedup_key) if dedup_key else dedup_key
    res = resource_identity(tool, target, finding_type, dedup_key)
    if not dedup_key:
        dedup_key = (f"{res['tool'] if not res['type'] else '*'}|{res['origin']}|{res['path']}|"
                     f"{res['type'] or 'untyped'}") if res else f"{tool or '-'}|{target}|{title}".lower()
    fid = _stable_id(dedup_key)
    path = _finding_path(paths, fid)
    via_resource = False
    if not path.exists() and res:
        same = _find_same_resource(paths, res)
        if same is not None:
            path, fid, via_resource = same, same.stem, True
    evidence_ids = list(dict.fromkeys(evidence_ids or []))

    if path.exists():  # dedup -> merge, never duplicate (history is appended, never rewritten)
        rec = json.loads(path.read_text())
        changed = False
        before = len(rec["evidence_ids"])
        rec["evidence_ids"] = list(dict.fromkeys(rec["evidence_ids"] + evidence_ids))
        if len(rec["evidence_ids"]) != before:
            changed = True
            rec["classification_history"].append(
                {"ts": _now(), "field": "evidence", "action": "appended",
                 "added": len(rec["evidence_ids"]) - before})
        # a different report of the SAME resource keeps its own title/notes as
        # an alias (nothing in the original record is overwritten)
        if via_resource and (title != rec["title"] or (notes and notes not in (rec.get("notes") or ""))):
            aliases = rec.setdefault("merged_reports", [])
            entry = {"title": title, "target": target, "tool": tool}
            if entry not in [{k: a.get(k) for k in ("title", "target", "tool")} for a in aliases]:
                aliases.append({**entry, "ts": _now(), "notes": (notes or "")[:2000]})
                rec["classification_history"].append(
                    {"ts": _now(), "field": "merged_report", "title": title[:200]})
                changed = True
        if res and not rec.get("resource"):
            rec["resource"] = _record_resource(rec)
        if verify_marker and not rec.get("verify_marker"):
            rec["verify_marker"] = verify_marker
            changed = True
        if changed:
            rec["updated_at"] = _now()
        _save_finding(paths, rec)
        if trace_op:
            _trace_op("finding_add", {"title": title, "target": target, "merged": True}, fid, engagement)
        return {**rec, "merged": True}

    existing = sum(1 for _ in paths["findings"].glob("fnd-*.json"))
    rec = {
        "finding_id": fid,
        "seq": existing + 1,
        "title": title,
        "target": target,
        "tool": tool,
        "dedup_key": dedup_key,
        **({"resource": res} if res else {}),
        "lead_priority": lead_priority,       # investigation priority/status
        "severity": severity,                 # vulnerability severity
        "verification_status": verification_status,
        "evidence_ids": evidence_ids,
        "verify_marker": verify_marker,
        "notes": notes,
        "capsule_ids": [],
        "created_at": _now(),
        "updated_at": _now(),
        "classification_history": [
            {"ts": _now(), "field": "created",
             "lead_priority": lead_priority, "severity": severity,
             "verification_status": verification_status}
        ],
    }
    _save_finding(paths, rec)
    if trace_op:
        _trace_op("finding_add", {"title": title, "target": target,
                                  "severity": severity, "lead_priority": lead_priority}, fid, engagement)
    return rec


def link_run(finding_id: str, run_id: str, engagement: Optional[str] = None) -> None:
    """Record a reverse reference from a finding to a trace run that produced or
    touched it. Lightweight (no classification-history entry)."""
    paths = _dirs(engagement)
    rec = get_finding(finding_id, engagement)
    if rec is None:
        return
    runs = rec.setdefault("run_ids", [])
    if run_id not in runs:
        runs.append(run_id)
        rec["updated_at"] = _now()
        _save_finding(paths, rec)


def link_endpoint(finding_id: str, endpoint_id: str, engagement: Optional[str] = None) -> None:
    """Record a reverse reference from a finding to a P6 web-inventory endpoint
    (Endpoint -> Observation -> Finding correlation). Lightweight, idempotent."""
    paths = _dirs(engagement)
    rec = get_finding(finding_id, engagement)
    if rec is None:
        return
    eps = rec.setdefault("endpoint_ids", [])
    if endpoint_id not in eps:
        eps.append(endpoint_id)
        rec["updated_at"] = _now()
        _save_finding(paths, rec)


def link_methodology(finding_id: str, skill_id: str, engagement: Optional[str] = None) -> None:
    """Reverse reference from a finding to the P8 methodology skill under which
    it was investigated. Lightweight, idempotent."""
    paths = _dirs(engagement)
    rec = get_finding(finding_id, engagement)
    if rec is None:
        return
    refs = rec.setdefault("methodology_refs", [])
    if skill_id not in refs:
        refs.append(skill_id)
        rec["updated_at"] = _now()
        _save_finding(paths, rec)


def sanitize_headers(headers: dict) -> dict:
    return _sanitize_headers(headers)


def load_evidence(evidence_id: str, engagement: Optional[str] = None) -> Optional[dict]:
    """Read one immutable evidence record by id (read-only). Strict id format:
    no path components can ever reach the filesystem."""
    if not isinstance(evidence_id, str) or not re.fullmatch(r"ev-[0-9a-f]{16}", evidence_id):
        return None
    p = _dirs(engagement)["raw"] / f"{evidence_id}.json"
    return json.loads(p.read_text()) if p.exists() else None


def get_finding(finding_id: str, engagement: Optional[str] = None) -> Optional[dict]:
    if not isinstance(finding_id, str) or not re.fullmatch(r"fnd-[0-9a-f]{6,32}", finding_id):
        return None  # strict id: never a path component
    path = _finding_path(_dirs(engagement), finding_id)
    return json.loads(path.read_text()) if path.exists() else None


def list_findings(engagement: Optional[str] = None, lead_priority: Optional[str] = None,
                  verification_status: Optional[str] = None,
                  severity: Optional[str] = None) -> list[dict]:
    paths = _dirs(engagement)
    out = []
    for fp in sorted(paths["findings"].glob("fnd-*.json")):
        rec = json.loads(fp.read_text())
        if lead_priority and rec["lead_priority"] != lead_priority:
            continue
        if verification_status and rec["verification_status"] != verification_status:
            continue
        if severity and rec["severity"] != severity:
            continue
        out.append(rec)
    return out


def update_finding(finding_id: str, lead_priority: Optional[str] = None,
                   severity: Optional[str] = None, verification_status: Optional[str] = None,
                   notes: Optional[str] = None, add_evidence_ids: Optional[list] = None,
                   note: Optional[str] = None, engagement: Optional[str] = None,
                   trace_op: bool = True) -> dict:
    """Reclassify / update a finding. Only the finding record and its append-only
    classification history change — raw evidence is never touched. Each changed
    classification field is recorded in the history. trace_op=False suppresses
    the op-trace (execution-driven attach already recorded by the run)."""
    paths = _dirs(engagement)
    rec = get_finding(finding_id, engagement)
    if rec is None:
        raise EvidenceError(f"no such finding: {finding_id}")

    for field, value, valid in [
        ("lead_priority", lead_priority, LEAD_PRIORITIES),
        ("severity", severity, SEVERITIES),
        ("verification_status", verification_status, VERIFICATION),
    ]:
        if value is None:
            continue
        if value not in valid:
            raise EvidenceError(f"{field} must be one of {sorted(valid)}")
        if rec[field] != value:
            rec["classification_history"].append(
                {"ts": _now(), "field": field, "from": rec[field], "to": value, "note": note})
            rec[field] = value

    if add_evidence_ids:
        before = len(rec["evidence_ids"])
        rec["evidence_ids"] = list(dict.fromkeys(rec["evidence_ids"] + list(add_evidence_ids)))
        if len(rec["evidence_ids"]) != before:
            rec["classification_history"].append(
                {"ts": _now(), "field": "evidence", "action": "appended"})
    if notes is not None:
        rec["notes"] = notes
    rec["updated_at"] = _now()
    _save_finding(paths, rec)
    if trace_op:
        _trace_op("finding_update", {"lead_priority": lead_priority, "severity": severity,
                                     "verification_status": verification_status}, finding_id, engagement)
    return rec


# ---- observe / attach (called by core tools) ----


def observe(tool: str, target: str, tool_result: dict, title: Optional[str] = None,
            lead_priority: str = "medium", severity: str = "unknown",
            engagement: Optional[str] = None) -> Optional[dict]:
    """Turn a tool's output into a CANDIDATE observation: store the evidence and
    create (or merge into) a candidate finding referencing it."""
    ev = evidence_from_tool_result(tool, target, tool_result, engagement)
    if ev is None:
        return None
    title = title or f"{tool} observation on {target}"
    return add_finding(title, target, tool=tool, severity=severity,
                       lead_priority=lead_priority, verification_status="candidate",
                       evidence_ids=[ev["evidence_id"]], engagement=engagement, trace_op=False)


def attach(finding_id: str, tool: str, target: str, tool_result: dict,
           engagement: Optional[str] = None) -> dict:
    """Attach a tool's output as new evidence to an existing finding (raw stored
    immutably; the finding gains an evidence reference)."""
    ev = evidence_from_tool_result(tool, target, tool_result, engagement)
    if ev is None:
        raise EvidenceError("tool result had no capturable command output")
    return update_finding(finding_id, add_evidence_ids=[ev["evidence_id"]],
                          engagement=engagement, trace_op=False)


# ---- proof capsules ----


def make_capsule(finding_id: str, verify_marker: Optional[str] = None,
                 engagement: Optional[str] = None) -> dict:
    """Build a proof capsule for a finding: a sanitized, reproducible command
    plus execution metadata and sanitized evidence, for sharing/replay. The
    unsanitized command stays in local raw evidence (used by replay/verify)."""
    paths = _dirs(engagement)
    rec = get_finding(finding_id, engagement)
    if rec is None:
        raise EvidenceError(f"no such finding: {finding_id}")

    import evidence_integrity as ei
    slug = _slug_of(paths["raw"] / "x")
    hashes, bad = [], []
    for eid in rec.get("evidence_ids") or []:
        chk = ei.check_evidence(eid, slug)
        if chk["status"] == "unrecorded":  # pre-Step-6 evidence: baseline it (content address verified)
            ei.adopt(slug)
            chk = ei.check_evidence(eid, slug)
        if chk["status"] != "verified":
            bad.append(f"{eid}: {chk['status']}")
            continue
        hashes.append(ei.evidence_file_hashes(eid, slug))
    if bad:
        raise EvidenceError("refusing to build a capsule from evidence that failed integrity checks "
                            f"(compromised): {'; '.join(bad)}. The originals are preserved; run evidence_verify.")
    cmd_evidence = _latest_command_evidence(paths, rec)
    cfg = get_config()
    sanitized_evidence = []
    raw_command = None
    for ev in _load_evidences(paths, rec):
        se = {"evidence_id": ev["evidence_id"], "kind": ev["kind"], "tool": ev.get("tool"),
              "target": ev.get("target"), "sha256": ev.get("sha256")}
        if ev["kind"] == "command":
            se["command"] = _sanitize_cmd(ev.get("command") or [])
            se["stdout"] = _sanitize_text(ev.get("stdout", ""))[:4000]
            se["returncode"] = ev.get("returncode")
            if raw_command is None and ev is cmd_evidence:
                raw_command = ev.get("command")
        elif ev["kind"] == "http":
            se["request"] = {"method": ev.get("request", {}).get("method"),
                             "url": _sanitize_text(ev.get("request", {}).get("url", "")),
                             "headers": _sanitize_headers(ev.get("request", {}).get("headers", {}))}
            se["response"] = {"status": ev.get("response", {}).get("status"),
                              "headers": _sanitize_headers(ev.get("response", {}).get("headers", {}))}
        sanitized_evidence.append(se)

    capsule_id = "cap-" + hashlib.sha1(
        (finding_id + _now()).encode()).hexdigest()[:12]
    capsule = {
        "capsule_version": 2,
        "capsule_id": capsule_id,
        "engagement": slug,
        "finding_id": finding_id,
        "created_at": _now(),
        "title": rec["title"],
        "target": rec["target"],
        "classification": {
            "lead_priority": rec["lead_priority"],
            "severity": rec["severity"],
            "verification_status": rec["verification_status"],
        },
        "reproducible_command": _sanitize_cmd(cmd_evidence.get("command")) if cmd_evidence else None,
        "verify_marker": verify_marker or rec.get("verify_marker"),
        "execution_metadata": {
            "tool": rec.get("tool"),
            "mode": cfg.mode,
            "scope": cfg.scope,
            "cwd": str(Path.cwd()),
        },
        "evidence": sanitized_evidence,
        "evidence_ids": [h["evidence_id"] for h in hashes],
        "evidence_hashes": hashes,
        "execution_refs": {"run_refs": list(rec.get("run_refs") or [])[-20:], "tool": rec.get("tool")},
    }
    capsule["integrity_sha256"] = ei.capsule_integrity(capsule)
    cpath = paths["capsules"] / f"{capsule_id}.json"
    cpath.write_text(json.dumps(capsule, indent=2, default=str))
    _integrity_hook("capsule_created", cpath, {"finding_id": finding_id,
                                               "capsule_integrity": capsule["integrity_sha256"],
                                               "evidence_ids": capsule["evidence_ids"]})
    capsule = {**capsule, "integrity_status": "valid"}
    if capsule_id not in rec["capsule_ids"]:
        rec["capsule_ids"].append(capsule_id)
        rec["updated_at"] = _now()
        _save_finding(paths, rec)
    return capsule


def get_capsule(capsule_id: str, engagement: Optional[str] = None) -> Optional[dict]:
    if not isinstance(capsule_id, str) or not re.fullmatch(r"cap-[0-9a-f]{6,32}", capsule_id):
        return None
    path = _dirs(engagement)["capsules"] / f"{capsule_id}.json"
    if not path.exists() or path.is_symlink():
        return None
    cap = json.loads(path.read_text())
    try:  # Step 6: never present a capsule as valid without checking it
        import evidence_integrity as ei
        v = ei.verify_capsule(cap, _slug_of(path))
        cap["integrity_status"] = v["status"]
        if v["problems"]:
            cap["integrity_problems"] = v["problems"][:5]
    except Exception:  # noqa: BLE001
        cap["integrity_status"] = "unverified"
    return cap


# ---- enumeration-safe verification ----


def _load_evidences(paths: dict, rec: dict) -> list[dict]:
    out = []
    for eid in rec["evidence_ids"]:
        p = paths["raw"] / f"{eid}.json"
        if p.exists():
            out.append(json.loads(p.read_text()))
    return out


def _latest_command_evidence(paths: dict, rec: dict) -> Optional[dict]:
    cmds = [e for e in _load_evidences(paths, rec) if e.get("kind") == "command" and e.get("command")]
    return cmds[-1] if cmds else None


async def verify_finding(finding_id: str, marker: Optional[str] = None,
                         engagement: Optional[str] = None) -> dict:
    """Enumeration-safe verification: re-run the finding's recorded enumeration
    command through the policy-enforced runner and check for a benign marker.
    Never runs an exploit — an intrusive command is refused. Records the re-run
    as new immutable evidence and updates verification_status accordingly."""
    from tools.runner import run_command  # local import avoids import cycle

    paths = _dirs(engagement)
    rec = get_finding(finding_id, engagement)
    if rec is None:
        raise EvidenceError(f"no such finding: {finding_id}")
    cmd_ev = _latest_command_evidence(paths, rec)
    if cmd_ev is None:
        return {"status": "no_command_evidence", "finding_id": finding_id,
                "message": "nothing to re-run; attach command evidence first."}
    cmd = cmd_ev["command"]

    if get_config().is_intrusive_cmd(cmd):
        return {"status": "refused", "finding_id": finding_id,
                "message": "verification is enumeration-only; the recorded command "
                           "is intrusive and will not be re-run."}

    result = await run_command(cmd, target=rec["target"])
    import trace as tracemod  # lazy: trace imports evidence, avoid load-time cycle
    if result.get("denied"):
        tracemod.record_tool_run("verify_finding", rec["target"], {"finding_id": finding_id},
                                 {"status": "denied", "reason": result["denied_reason"],
                                  "result": result}, finding_refs=[finding_id], engagement=engagement)
        return {"status": "denied", "finding_id": finding_id, "reason": result["denied_reason"]}

    ev = store_evidence("command", rec.get("tool") or "verify", rec["target"], {
        "command": result.get("cmd"), "returncode": result.get("returncode"),
        "stdout": result.get("stdout", ""), "stderr": result.get("stderr", ""),
        "duration_s": result.get("duration_s"), "verification_rerun": True,
    }, engagement)

    marker = marker or rec.get("verify_marker")
    blob = (result.get("stdout", "") or "") + "\n" + (result.get("stderr", "") or "")
    if marker:
        verified = marker in blob
        new_status = "verified" if verified else "unverified"
        note = f"marker {'reproduced' if verified else 'not reproduced'}: {marker!r}"
    else:
        verified = False
        new_status = "unverified"
        note = "no deterministic marker set; re-run recorded, manual confirmation needed"

    update_finding(finding_id, verification_status=new_status,
                   add_evidence_ids=[ev["evidence_id"]], note=note, engagement=engagement, trace_op=False)
    run = tracemod.record_tool_run("verify_finding", rec["target"], {"finding_id": finding_id, "marker": marker},
                                   {"status": "ran", "result": result},
                                   evidence_refs=[ev["evidence_id"]], finding_refs=[finding_id],
                                   engagement=engagement)
    if run:
        link_run(finding_id, run["run_id"], engagement)
    return {
        "status": "ran",
        "finding_id": finding_id,
        "verified": verified,
        "verification_status": new_status,
        "marker": marker,
        "note": note,
        "evidence_id": ev["evidence_id"],
    }
