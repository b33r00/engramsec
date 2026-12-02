"""EngramSec V2 — read-only bug-bounty platform integration (HackerOne, Bugcrowd).

* scope_import: reads a program's published scope (platform API with the
  operator's own credentials, or an operator-downloaded JSON file) and writes a
  CANDIDATE scope file in the scope.py format for review. It never activates
  it: the operator runs scope_validate(path) and session_start(scope_file=path).
  The current engagement's scope is never modified. Asset types EngramSec cannot
  express (apps, source code, hardware, ...) are listed, not guessed.
* report_draft: a local Markdown draft from a VERIFIED finding, shaped for the
  platform's report form. Nothing is ever submitted (no write API is called).

Only GET requests are made; credentials come from the environment and are
registered for redaction.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Optional

import httpx
import yaml

H1_API = "https://api.hackerone.com/v1"
BC_BASE = "https://bugcrowd.com"
_TRANSPORT = None  # tests inject httpx.MockTransport
MAX_PAGES = 20
MAX_RETRIES = 3
MAX_RETRY_AFTER = 60
_SLEEP = time.sleep  # tests replace it


class PlatformError(RuntimeError):
    pass


def _client(auth=None) -> httpx.Client:
    return httpx.Client(transport=_TRANSPORT, timeout=30.0, follow_redirects=False, auth=auth,
                        headers={"Accept": "application/json", "User-Agent": "engramsec-scope-import"},
                        trust_env=False)


# ====================================================================== mapping


def _norm_identifier(ident: str) -> tuple[Optional[str], Optional[str]]:
    """Platform asset identifier -> scope.py entry, or (None, reason)."""
    import scope as scopemod
    s = (ident or "").strip()
    if not s:
        return None, "empty identifier"
    if re.match(r"^https?://\*\.", s):  # https://*.example.com -> *.example.com
        s = s.split("://", 1)[1].split("/", 1)[0]
    if s.startswith("*.") or re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", s, re.I):
        entry = s.lower().rstrip(".")
    elif "://" in s:
        entry = s
    elif re.match(r"^[\d.:a-f]+(/\d+)?$", s, re.I):
        entry = s
    elif "*" in s:
        return None, "wildcard form not expressible exactly (only leading '*.' is supported)"
    else:
        return None, "not a host, URL, IP or CIDR"
    errs = scopemod.validate_inline([entry], strict=True)
    if errs:
        return None, "; ".join(errs)[:200]
    return entry, None


EXPRESSIBLE = {"URL", "WILDCARD", "DOMAIN", "CIDR", "IP_ADDRESS", "API", "WEBSITE", "IP"}


def _build(program: str, platform: str, assets: list[dict]) -> dict:
    in_scope, out_scope, not_imported, notes = [], [], [], []
    for a in assets:
        atype = str(a.get("type") or "").upper()
        ident = a.get("identifier")
        if atype and atype not in EXPRESSIBLE:
            not_imported.append({"identifier": ident, "type": atype, "reason": "asset type not network-scoped"})
            continue
        entry, why = _norm_identifier(ident)
        if not entry:
            not_imported.append({"identifier": ident, "type": atype, "reason": why})
            continue
        (in_scope if a.get("in_scope") else out_scope).append(entry)
        if a.get("instruction"):
            notes.append({"asset": entry, "instruction": str(a["instruction"])[:500]})
        if entry.startswith("*.") and a.get("in_scope"):
            notes.append({"asset": entry, "instruction": "wildcard does not include the apex domain"})
    doc = {"program": f"{program} ({platform})",
           "defaults": {"rate_limit": 5, "max_concurrency": 5,
                        "restrictions": {"methods": ["GET", "HEAD", "OPTIONS"]}},
           "in_scope": list(dict.fromkeys(in_scope)), "out_of_scope": list(dict.fromkeys(out_scope))}
    return {"doc": doc, "not_imported": not_imported, "notes": notes}


def _h1_assets(items: list) -> list[dict]:
    out = []
    for it in items:
        a = it.get("attributes") or it
        out.append({"identifier": a.get("asset_identifier"), "type": a.get("asset_type"),
                    "in_scope": bool(a.get("eligible_for_submission", True)),
                    "instruction": a.get("instruction"), "max_severity": a.get("max_severity")})
    return out


def _bc_assets(data) -> list[dict]:
    groups = data.get("groups") or data.get("target_groups") or (data if isinstance(data, list) else [])
    out = []
    for g in groups:
        ins = bool(g.get("in_scope", True))
        for t in g.get("targets") or []:
            ident = t.get("uri") or t.get("name")
            cat = str(t.get("category") or "").lower()
            atype = "URL" if cat in ("website", "api", "") or "://" in str(ident or "") else (
                "IP_ADDRESS" if cat in ("network", "ip") else cat.upper())
            out.append({"identifier": ident, "type": atype, "in_scope": ins})
    return out


# ====================================================================== import


def _get(c: httpx.Client, url: str, meta: dict) -> httpx.Response:
    """GET with bounded handling of 429/503 + Retry-After (never more than MAX_RETRIES
    waits of at most MAX_RETRY_AFTER s each); every request is recorded in meta."""
    for attempt in range(MAX_RETRIES + 1):
        r = c.get(url)
        meta.setdefault("requests", []).append({"url": url, "status": r.status_code})
        if r.status_code not in (429, 503):
            return r
        ra = r.headers.get("Retry-After", "")
        wait = int(ra) if ra.isdigit() else 5 * (attempt + 1)
        if attempt == MAX_RETRIES or wait > MAX_RETRY_AFTER:
            raise PlatformError(f"platform rate limit (HTTP {r.status_code}, Retry-After {ra or 'n/a'}); "
                                "try again later — nothing was written")
        meta["rate_limited"] = meta.get("rate_limited", 0) + 1
        _SLEEP(wait)
    raise PlatformError("unreachable")


def _fetch_h1(handle: str, meta: dict) -> list:
    user, token = os.environ.get("PENTEST_MCP_H1_USERNAME"), os.environ.get("PENTEST_MCP_H1_TOKEN")
    if not (user and token):
        raise PlatformError("HackerOne API credentials missing (PENTEST_MCP_H1_USERNAME / PENTEST_MCP_H1_TOKEN); "
                            "or pass from_file= with a downloaded scope JSON")
    import redaction
    redaction.register_secret(token)
    url = f"{H1_API}/hackers/programs/{handle}/structured_scopes?page%5Bsize%5D=100"
    items = []
    with _client(auth=(user, token)) as c:
        for _ in range(MAX_PAGES):
            r = _get(c, url, meta)
            if r.status_code in (401, 403):
                raise PlatformError(f"HackerOne refused the request ({r.status_code}); check the API token")
            r.raise_for_status()
            body = r.json()
            items += body.get("data") or []
            nxt = (body.get("links") or {}).get("next")
            if not nxt or not str(nxt).startswith(H1_API + "/"):
                break
            url = nxt
        else:
            meta["truncated"] = f"stopped after {MAX_PAGES} pages; scope may be incomplete"
    return items


def _fetch_bc(program: str, meta: dict) -> dict:
    with _client() as c:
        r = _get(c, f"{BC_BASE}/{program}/target_groups", meta)
        r.raise_for_status()
        return r.json()


def scope_import(platform: str, program: str, out_path: Optional[str] = None,
                 from_file: Optional[str] = None) -> dict:
    from config import get_config
    platform = (platform or "").lower()
    if platform not in ("hackerone", "bugcrowd"):
        return {"status": "error", "message": "platform must be hackerone or bugcrowd"}
    if not re.match(r"^[A-Za-z0-9_.-]{1,80}$", program or ""):
        return {"status": "error", "message": "invalid program handle"}
    if out_path and not str(out_path).endswith((".yaml", ".yml")):
        return {"status": "error", "message": "out_path must end in .yaml or .yml"}
    import scope as scopemod
    before = scopemod.scope_summary().get("sha256") if hasattr(scopemod, "scope_summary") else None
    meta: dict = {}
    retrieved = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    try:
        if from_file:
            raw = json.loads(Path(from_file).read_text())
            source = f"file:{Path(from_file).name}"
        else:
            raw = _fetch_h1(program, meta) if platform == "hackerone" else _fetch_bc(program, meta)
            source = "api" if platform == "hackerone" else "web-json"
    except PlatformError as e:
        return {"status": "error", "message": str(e)}
    except (httpx.HTTPError, ValueError, OSError) as e:
        import redaction
        return {"status": "error", "message": redaction.redact_registered(f"{type(e).__name__}: {e}")}
    if platform == "hackerone":
        items = raw.get("data") if isinstance(raw, dict) and "data" in raw else (
            ((raw.get("relationships") or {}).get("structured_scopes") or {}).get("data") if isinstance(raw, dict)
            else raw)
        assets = _h1_assets(items or [])
    else:
        assets = _bc_assets(raw)
    built = _build(program, platform, assets)
    doc = built["doc"]
    if not doc["in_scope"]:
        return {"status": "error", "message": "no expressible in-scope asset found; nothing written",
                "not_imported": built["not_imported"]}
    snapshot = json.dumps(raw, sort_keys=True, ensure_ascii=False, indent=1)
    snap_sha = hashlib.sha256(snapshot.encode()).hexdigest()
    src_url = (meta.get("requests") or [{}])[0].get("url") or source
    text = ("# IMPORTED CANDIDATE SCOPE — REVIEW BEFORE USE. Not active until the operator runs\n"
            "#   scope_validate(path) and session_start(..., scope_file=path).\n"
            f"# platform={platform} program={program} source={source} "
            f"imported={retrieved}\n"
            f"# source_url={src_url}\n# snapshot_sha256={snap_sha}"
            + (f"  (TRUNCATED: {meta['truncated']})" if meta.get("truncated") else "") + "\n"
            "# Program rules (rate limits, forbidden tests) must be checked manually and added here.\n"
            + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True))
    dest = Path(out_path) if out_path else Path(get_config().output_dir) / "platform-scope" / \
        f"{platform}-{program}-{int(time.time())}.yaml"
    snap_path = dest.with_name(dest.name + ".snapshot.json")
    if dest.exists() or snap_path.exists():
        return {"status": "error", "message": f"{dest} exists; refusing to overwrite"}
    dest.parent.mkdir(parents=True, exist_ok=True)
    snap_path.write_text(snapshot)   # raw platform response, as retrieved (no credentials in it)
    dest.write_text(text)
    val = scopemod.validate_inline(doc["in_scope"] + doc["out_of_scope"], strict=True)
    after = scopemod.scope_summary().get("sha256") if hasattr(scopemod, "scope_summary") else None
    return {"status": "ok", "path": str(dest), "sha256": hashlib.sha256(text.encode()).hexdigest(),
            "in_scope": len(doc["in_scope"]), "out_of_scope": len(doc["out_of_scope"]),
            "not_imported": built["not_imported"][:50], "notes": built["notes"][:50],
            "validation_errors": val, "active": False, "engagement_scope_unchanged": before == after,
            "source": {"kind": source, "url": src_url, "retrieved_at": retrieved,
                       "requests": len(meta.get("requests") or []), "rate_limited_retries": meta.get("rate_limited", 0),
                       "truncated": meta.get("truncated")},
            "snapshot": {"path": str(snap_path), "sha256": snap_sha},
            "next": f"scope_validate('{dest}') then session_start(engagement, target, scope_file='{dest}')"}


# ====================================================================== report drafts

_FORMS = {
    "hackerone": ["Title", "Asset", "Weakness", "Severity (operator assessment)", "Summary",
                  "Steps to reproduce", "Impact", "Supporting material / evidence", "Remediation"],
    "bugcrowd": ["Title", "Target", "VRT category (operator choice)", "Description", "Proof of concept / steps",
                 "Impact", "Evidence", "Remediation"],
    "generic": ["Title", "Asset", "Severity (operator assessment)", "Summary", "Steps to reproduce", "Impact",
                "Evidence", "Remediation"],
}


def report_draft(finding_id: str, platform: str = "generic") -> dict:
    import evidence
    import session as sessionmod
    from tools import webcore
    platform = (platform or "generic").lower()
    if platform not in _FORMS:
        return {"status": "error", "message": f"platform must be one of {sorted(_FORMS)}"}
    f = evidence.get_finding(finding_id)
    if f is None:
        return {"status": "error", "message": f"no such finding: {finding_id}"}
    if f.get("verification_status") != "verified":
        return {"status": "refused", "message": "drafts are only produced from VERIFIED findings "
                                                f"(this one is {f.get('verification_status')}); use finding-gate"}
    ev_lines = []
    for eid in (f.get("evidence_ids") or [])[:20]:
        rec = evidence.load_evidence(eid) if hasattr(evidence, "load_evidence") else None
        sha = (rec or {}).get("sha256") or (rec or {}).get("content_sha256") or ""
        ev_lines.append(f"- `{eid}`" + (f" (sha256 {sha[:16]}…)" if sha else ""))
    sec = {
        "Title": f.get("title"), "Asset": webcore.sanitize_url(str(f.get("target") or "")),
        "Target": webcore.sanitize_url(str(f.get("target") or "")),
        "Weakness": "_operator: choose the weakness/CWE_", "VRT category (operator choice)": "_operator_",
        "Severity (operator assessment)": f.get("severity") or "_operator_",
        "Summary": webcore.redact_text(str(f.get("description") or f.get("notes") or ""))[:3000] or "_operator_",
        "Description": webcore.redact_text(str(f.get("description") or f.get("notes") or ""))[:3000] or "_operator_",
        "Steps to reproduce": webcore.redact_text(str(f.get("reproduction") or f.get("steps") or ""))[:3000]
                              or "_operator: list the exact requests (see evidence)_",
        "Proof of concept / steps": webcore.redact_text(str(f.get("reproduction") or ""))[:3000] or "_operator_",
        "Impact": webcore.redact_text(str(f.get("impact") or ""))[:2000] or "_operator: concrete impact_",
        "Supporting material / evidence": "\n".join(ev_lines) or "_none linked_",
        "Evidence": "\n".join(ev_lines) or "_none linked_",
        "Remediation": "_operator_",
    }
    md = [f"<!-- EngramSec draft for {platform}; NOT submitted. Review every field before manual submission. -->"]
    for k in _FORMS[platform]:
        md.append(f"## {k}\n{sec.get(k) or '_operator_'}\n")
    text = "\n".join(md)
    base = sessionmod.engagement_dir(None)
    if base is None:
        return {"status": "error", "message": "No active engagement. Call session_start() first."}
    d = base / "reports" / "drafts"
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{finding_id}-{platform}.md"
    p.write_text(text)
    return {"status": "ok", "path": str(p), "platform": platform, "finding_id": finding_id,
            "submitted": False, "bytes": len(text.encode()), "preview": text[:1500]}
