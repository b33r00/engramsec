"""Trusted-template policy for the nuclei adapter (V2.1).

One validator for every selection method. Explicit template paths and tag
selections both resolve to a concrete list of template FILES. EngramSec resolves
tags itself, and nuclei only ever receives `-t <absolute file>` for templates that
passed `check_template`; nuclei never resolves tags or directories on its own.
So a tag can never indirectly enable a template that an explicit path would reject.

Policy (fail closed):
- `template_dir` must sit inside an operator-configured trusted root
  (PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS, ':'-separated absolute paths). No root = unavailable.
- Templates are regular files (no symlinks anywhere on the path below the root),
  `.yaml`/`.yml`, at most MAX_TEMPLATE_BYTES, and resolve inside template_dir.
- Content is parsed as YAML (never regex-only). Required: `id`, `info.name`,
  `info.severity`. The only protocol allowed is `http` (legacy `requests`). dns, ssl,
  network, code, headless, javascript, file, workflow, flow and self-contained
  templates are refused: their traffic does not pass through the scope proxy, or they
  run code.
- HTTP requests use safe methods only (GET/HEAD/OPTIONS), address the target only via
  {{BaseURL}}/{{RootURL}} (raw: Host {{Hostname}}), no payloads/attack/fuzzing/race,
  no `unsafe: true`, and no interactsh/OAST placeholders.
- Forbidden tags are refused (explicit request -> error; tag-selected file -> excluded
  and reported).
Every request still goes through the central ScopeProxy (adapters.run).
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Optional

import yaml

FORBIDDEN_TAGS = {"intrusive", "dos", "fuzz", "fuzzing", "dast", "bruteforce", "brute-force",
                  "default-login", "code", "headless", "rce", "sqli", "xss", "lfi", "ssrf", "oast",
                  "takeover", "file", "javascript"}
FORBIDDEN_TOP_KEYS = {"code", "headless", "javascript", "file", "network", "tcp", "dns", "ssl",
                      "websocket", "whois", "workflows", "flow", "self-contained", "multiprotocol"}
ALLOWED_PROTOCOL_KEYS = {"http", "requests"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
FORBIDDEN_REQ_KEYS = {"payloads", "attack", "fuzzing", "race", "race_count", "threads", "unsafe",
                      "pipeline", "pipeline-concurrent-connections", "body", "self-contained"}
TEMPLATE_ID = re.compile(r"^[A-Za-z0-9._/-]+\.ya?ml$")
TAG = re.compile(r"^[a-z0-9-]+$")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
OAST = re.compile(r"\{\{\s*interactsh", re.I)
TARGET_PLACEHOLDER = re.compile(r"^\{\{(BaseURL|RootURL)\}\}")
MAX_TEMPLATE_BYTES = 256 * 1024
MAX_SELECTED = 500
MAX_WALK = 20000


def trusted_roots() -> list[Path]:
    raw = os.environ.get("PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS", "")
    out = []
    for p in raw.split(":"):
        p = p.strip()
        if p and os.path.isabs(p) and os.path.isdir(p):
            out.append(Path(p).resolve())
    return out


def _within(p: Path, root: Path) -> bool:
    return p == root or root in p.parents


def check_dir(tdir) -> tuple[Optional[Path], Optional[str]]:
    roots = trusted_roots()
    if not roots:
        return None, ("no trusted nuclei template root configured (PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS); "
                      "EngramSec runs only operator-pinned templates and never downloads any")
    if not tdir or not os.path.isabs(str(tdir)):
        return None, "template_dir must be an existing absolute directory of pinned templates (no auto-download)"
    if not Path(tdir).is_dir():
        return None, f"template_dir {tdir} does not exist (missing template directory)"
    root = Path(tdir).resolve()
    if not any(_within(root, r) for r in roots):
        return None, f"template_dir {tdir} is outside the trusted template roots"
    return root, None


def _no_symlink_below(root: Path, rel: Path) -> bool:
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return False
    return True


def check_template(root: Path, rel: str) -> tuple[Optional[dict], Optional[str]]:
    """Validate one template file. Returns (meta, None) or (None, reason)."""
    rel = str(rel)
    if not TEMPLATE_ID.match(rel) or ".." in rel.split("/") or rel.startswith("/"):
        return None, "bad template path (relative .yaml/.yml path inside template_dir required)"
    relp = Path(rel)
    if not _no_symlink_below(root, relp):
        return None, "symlinked template or directory refused"
    p = (root / relp).resolve()
    if not _within(p, root) or p == root:
        return None, "template resolves outside template_dir"
    if not p.is_file():
        return None, "template not found inside template_dir"
    if p.stat().st_size > MAX_TEMPLATE_BYTES:
        return None, "template too large"
    data = p.read_bytes()
    try:
        doc = yaml.safe_load(data.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError):
        return None, "malformed template (not valid UTF-8 YAML)"
    if not isinstance(doc, dict):
        return None, "malformed template (top level is not a mapping)"
    tid, info = doc.get("id"), doc.get("info")
    if not isinstance(tid, str) or not ID_RE.match(tid) or not isinstance(info, dict) or \
            not info.get("name") or not info.get("severity"):
        return None, "malformed template (id, info.name and info.severity are required)"
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    if not isinstance(tags, list):
        return None, "malformed template (info.tags)"
    tags = [str(t).lower() for t in tags]
    bad_tags = sorted(set(tags) & FORBIDDEN_TAGS)
    if bad_tags:
        return None, f"template carries forbidden tag(s) {bad_tags}"
    keys = set(doc)
    bad_keys = sorted(keys & FORBIDDEN_TOP_KEYS)
    if bad_keys:
        return None, f"protocol/feature {bad_keys} is never run (not scope-proxied or executes code)"
    protos = keys & ALLOWED_PROTOCOL_KEYS
    if len(protos) != 1:
        return None, "exactly one http request block is required (only the http protocol is allowed)"
    reqs = doc[protos.pop()]
    if not isinstance(reqs, list) or not reqs:
        return None, "malformed template (empty http block)"
    if OAST.search(data.decode("utf-8")):
        return None, "OAST/interactsh placeholders are refused (out-of-band traffic bypasses scope)"
    for req in reqs:
        reason = _check_request(req)
        if reason:
            return None, reason
    return {"path": rel, "id": tid, "tags": tags, "severity": str(info.get("severity")),
            "sha256": hashlib.sha256(data).hexdigest(), "abs": str(p)}, None


def _check_request(req) -> Optional[str]:
    if not isinstance(req, dict):
        return "malformed http request"
    bad = sorted(set(req) & FORBIDDEN_REQ_KEYS)
    if bad:
        return f"request feature {bad} is refused (payloads/fuzzing/race/unsafe/body)"
    method = str(req.get("method") or "GET").upper()
    if method not in SAFE_METHODS:
        return f"method {method} is not a safe method"
    paths, raws = req.get("path"), req.get("raw")
    if not paths and not raws:
        return "http request has neither path nor raw"
    for pth in paths or []:
        if not TARGET_PLACEHOLDER.match(str(pth)):
            return "request path must start with {{BaseURL}} or {{RootURL}} (no hard-coded hosts)"
    for raw in raws or []:
        lines = [x for x in str(raw).strip().splitlines()]
        first = (lines[0].split() if lines else [""])[0].upper()
        if first not in SAFE_METHODS:
            return f"raw request method {first or '?'} is not a safe method"
        hosts = [x for x in lines[1:] if x.lower().startswith("host:")]
        if len(hosts) != 1 or hosts[0].split(":", 1)[1].strip() != "{{Hostname}}":
            return "raw request must use 'Host: {{Hostname}}'"
    return None


def select(options: dict) -> dict:
    """Resolve options to the effective validated template list.
    Returns {"ok": bool, "error"?, "selected": [meta], "rejected": [...], "method": ...}."""
    root, err = check_dir(options.get("template_dir"))
    if err:
        return {"ok": False, "error": err}
    tpls, tags = list(options.get("templates") or []), [str(t) for t in options.get("tags") or []]
    if not tpls and not tags:
        return {"ok": False, "error": "explicit templates (relative paths) or tags are required — no default "
                                      "template set"}
    bad = [t for t in tags if not TAG.match(t) or t in FORBIDDEN_TAGS]
    if bad:
        return {"ok": False, "error": f"tag(s) {bad} are not allowed (the whole request is refused)"}
    selected, rejected = {}, []
    for t in tpls:
        meta, why = check_template(root, t)
        if why:
            return {"ok": False, "error": f"template {t!r} refused: {why}"}
        selected[meta["path"]] = meta
    if tags:
        want, matched_tags, walked = set(tags), set(), 0
        for dirpath, dirnames, files in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not (Path(dirpath) / d).is_symlink())
            for f in sorted(files):
                if not f.endswith((".yaml", ".yml")):
                    continue
                walked += 1
                if walked > MAX_WALK:
                    return {"ok": False, "error": f"template_dir holds more than {MAX_WALK} templates; "
                                                  "point template_dir at a narrower pinned directory"}
                rel = str((Path(dirpath) / f).relative_to(root))
                ftags = _declared_tags(root / rel)
                if not (ftags & want):
                    continue
                meta, why = check_template(root, rel)
                if why:
                    rejected.append({"template": rel, "reason": why})
                    continue
                matched_tags |= ftags & want
                selected.setdefault(meta["path"], meta)
        unknown = sorted(want - matched_tags)
        if unknown and not selected:
            return {"ok": False, "error": f"tag(s) {unknown} matched no approved template", "rejected": rejected[:50]}
    if not selected:
        return {"ok": False, "error": "no approved template selected", "rejected": rejected[:50]}
    if len(selected) > MAX_SELECTED:
        return {"ok": False, "error": f"selection resolves to {len(selected)} templates (max {MAX_SELECTED})"}
    out = sorted(selected.values(), key=lambda m: m["path"])
    return {"ok": True, "root": str(root), "selected": out, "rejected": rejected,
            "method": "explicit+tags" if tpls and tags else ("tags" if tags else "explicit"),
            "unknown_tags": sorted(set(tags) - {t for m in out for t in m["tags"]}) if tags else []}


def _declared_tags(p: Path) -> set:
    if p.is_symlink():
        return set()
    try:
        if p.stat().st_size > MAX_TEMPLATE_BYTES:
            return set()
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        tags = (doc.get("info") or {}).get("tags") or []
    except Exception:  # noqa: BLE001 — malformed files simply never match a tag
        return set()
    if isinstance(tags, str):
        tags = tags.split(",")
    return {str(t).strip().lower() for t in tags if str(t).strip()} if isinstance(tags, list) else set()


def audit_record(sel: dict) -> dict:
    """Execution metadata: the exact effective template set (cache key + trace)."""
    h = hashlib.sha256("\n".join(f"{m['path']}:{m['sha256']}" for m in sel["selected"]).encode()).hexdigest()
    return {"template_dir": sel["root"], "selection": sel["method"], "templates_sha256": h,
            "template_count": len(sel["selected"]),
            "templates": [{"path": m["path"], "id": m["id"], "sha256": m["sha256"][:16]} for m in sel["selected"][:100]],
            "rejected": sel["rejected"][:50], "rejected_count": len(sel["rejected"]),
            "unknown_tags": sel.get("unknown_tags") or []}
