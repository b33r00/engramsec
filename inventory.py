"""Web attack-surface inventory (P6) — the engagement-local endpoint graph.

Correlation chain kept here (every link preserves its origin):

    Subdomain -> HTTP service -> Sitemap/discovery run -> Endpoint -> Parameter
              -> Observation (P4 candidate finding) -> Finding

Design
------
* One JSON document per engagement: sessions/<slug>/web/inventory.json,
  guarded by an flock so concurrent CLI/MCP processes serialize their writes
  (same discipline as trace.py). Writes are atomic (tmp + rename).
* Stable, content-derived ids give deduplication for free: a service is keyed
  by its origin, an endpoint by (method, origin, path-template). Re-discovering
  an endpoint merges sources/statuses/evidence instead of duplicating it.
* The inventory only stores normalized metadata and REFERENCES (evidence ids,
  run ids, finding ids). Raw outputs live in P4's immutable evidence store.
* Out-of-scope URLs discovered along the way are kept under external_refs with
  their scope_status — never requested, never authorized.
* Queries are filtered + paginated so callers read only what they need
  (token efficiency); nothing returns the whole document by default.
* No active engagement -> every function is a silent no-op (tools stay usable
  standalone, consistent with evidence.py / trace.py).
"""
from __future__ import annotations

import fcntl
import hashlib
import json
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator, Optional

import session as sessionmod

SCHEMA = "pentest-mcp/web-inventory/v1"
_MAX_EXAMPLES = 5
_MAX_PARAM_EXAMPLES = 5


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sid(prefix: str, key: str) -> str:
    return f"{prefix}-" + hashlib.sha1(key.encode()).hexdigest()[:12]


def service_id(origin: str) -> str:
    return _sid("svc", origin.lower())


def endpoint_id(method: str, origin: str, path_template: str) -> str:
    return _sid("ep", f"{method.upper()} {origin.lower()}{path_template}")


def _empty() -> dict:
    return {"schema": SCHEMA, "services": {}, "endpoints": {}, "external_refs": {},
            "vhosts": {}, "runs": {}, "updated_at": None}


def _paths(engagement: Optional[str]):
    base = sessionmod.engagement_dir(engagement)
    if base is None:
        return None
    d = base / "web"
    d.mkdir(parents=True, exist_ok=True)
    return {"doc": d / "inventory.json", "lock": d / "inventory.lock", "dir": d}


def inventory_path(engagement: Optional[str] = None) -> Optional[str]:
    p = _paths(engagement)
    return str(p["doc"]) if p else None


def _load(paths) -> dict:
    if not paths["doc"].exists():
        return _empty()
    try:
        data = json.loads(paths["doc"].read_text())
    except ValueError:
        return _empty()
    base = _empty()
    base.update(data)
    return base


@contextmanager
def _locked(engagement: Optional[str], write: bool = True) -> Iterator[Optional[dict]]:
    paths = _paths(engagement)
    if paths is None:
        yield None
        return
    lock = open(paths["lock"], "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        data = _load(paths)
        yield data
        if write:
            data["updated_at"] = _now()
            tmp = paths["doc"].with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, indent=1, default=str))
            tmp.replace(paths["doc"])
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def _add_unique(lst: list, values, cap: Optional[int] = None) -> bool:
    changed = False
    for v in values if isinstance(values, (list, tuple, set)) else [values]:
        if v is None or v == "" or v in lst:
            continue
        if cap is not None and len(lst) >= cap:
            break
        lst.append(v)
        changed = True
    return changed


# ---- writes ----


def _upsert_service(data: dict, origin: str, host: str, scheme: str, port: Optional[int],
                    scope_status: str, source: str, evidence_refs: list, now: str,
                    vhost_of: Optional[str] = None) -> str:
    sid = service_id(origin)
    svc = data["services"].get(sid)
    if svc is None:
        svc = {"service_id": sid, "origin": origin, "scheme": scheme, "host": host,
               "port": port, "subdomain": host, "scope_status": scope_status,
               "sources": [], "evidence_refs": [], "run_refs": [],
               "first_seen": now, "last_seen": now}
        if vhost_of:
            svc["vhost_of"] = vhost_of
        data["services"][sid] = svc
    svc["last_seen"] = now
    _add_unique(svc["sources"], source)
    _add_unique(svc["evidence_refs"], evidence_refs)
    return sid


def upsert_discoveries(discoveries: list[dict], tool: str, evidence_refs: Optional[list] = None,
                       engagement: Optional[str] = None) -> Optional[dict]:
    """Merge normalized discovery records (webcore.discovery schema) into the
    inventory. In-scope (or CTF 'unscoped') records become services/endpoints;
    out-of-scope ones are kept as external references only. Returns counts and
    the endpoint ids touched, or None without an engagement."""
    evidence_refs = list(evidence_refs or [])
    now = _now()
    new_eps, updated_eps, ext_new = [], [], 0
    touched = []
    with _locked(engagement) as data:
        if data is None:
            return None
        for d in discoveries:
            if d.get("scope_status") == "out_of_scope":
                url = d.get("normalized_url") or d.get("url")
                ext = data["external_refs"].get(url)
                if ext is None:
                    ext = {"url": url, "host": d.get("host"), "scope_status": "out_of_scope",
                           "found_on": [], "sources": [], "first_seen": now}
                    data["external_refs"][url] = ext
                    ext_new += 1
                _add_unique(ext["found_on"], d.get("found_on"), cap=10)
                _add_unique(ext["sources"], d.get("source"))
                continue

            ev = list(evidence_refs)
            if d.get("evidence_ref"):
                ev.append(d["evidence_ref"])
            sid = _upsert_service(data, d["origin"], d["host"], d.get("scheme", "http"),
                                  d.get("port"), d.get("scope_status", "unscoped"),
                                  d.get("source", tool), ev, now)
            method = (d.get("method") or "GET").upper()
            eid = endpoint_id(method, d["origin"], d["path_template"])
            ep = data["endpoints"].get(eid)
            if ep is None:
                ep = {"endpoint_id": eid, "service_id": sid, "origin": d["origin"],
                      "host": d["host"], "method": method, "path": d.get("path"),
                      "path_template": d["path_template"],
                      "url_template": d["origin"] + d["path_template"],
                      "kind": d.get("kind", "endpoint"),
                      "query_params": {}, "path_params": [], "form_params": {},
                      "content_types": [], "statuses": [], "status_last": None,
                      "length_last": None, "sources": [], "discovered_via": [],
                      "evidence_refs": [], "observation_refs": [], "finding_refs": [],
                      "run_refs": [], "examples": [], "scope_status": d.get("scope_status"),
                      "first_seen": now, "last_seen": now, "seen_count": 0}
                data["endpoints"][eid] = ep
                new_eps.append(eid)
            else:
                updated_eps.append(eid)
            ep["last_seen"] = now
            ep["seen_count"] += 1
            if ep.get("kind") == "endpoint" and d.get("kind") not in (None, "endpoint"):
                ep["kind"] = d["kind"]
            for name, val in (d.get("query_params") or {}).items():
                slot = ep["query_params"].setdefault(name, {"examples": []})
                _add_unique(slot["examples"], val, cap=_MAX_PARAM_EXAMPLES)
            for name, val in (d.get("form_params") or {}).items():
                slot = ep["form_params"].setdefault(name, {"examples": []})
                _add_unique(slot["examples"], val, cap=_MAX_PARAM_EXAMPLES)
            _add_unique(ep["path_params"], d.get("path_params") or [])
            _add_unique(ep["content_types"], d.get("content_type"))
            if d.get("status") is not None:
                _add_unique(ep["statuses"], d["status"])
                ep["status_last"] = d["status"]
            if d.get("content_length") is not None:
                ep["length_last"] = d["content_length"]
            if d.get("redirect_location"):
                ep["redirect_location"] = d["redirect_location"]
                ep["redirect_scope_status"] = d.get("redirect_scope_status")
            _add_unique(ep["sources"], d.get("source", tool))
            via = {"tool": tool, "source": d.get("source", tool),
                   "evidence_ref": d.get("evidence_ref") or (evidence_refs[0] if evidence_refs else None)}
            if via not in ep["discovered_via"] and len(ep["discovered_via"]) < 20:
                ep["discovered_via"].append(via)
            _add_unique(ep["evidence_refs"], ev)
            _add_unique(ep["examples"], d.get("normalized_url") or d.get("url"), cap=_MAX_EXAMPLES)
            touched.append(eid)
    return {"new_endpoints": len(new_eps), "updated_endpoints": len(set(updated_eps)),
            "new_external_refs": ext_new, "endpoint_ids": list(dict.fromkeys(touched)),
            "new_endpoint_ids": new_eps}


def upsert_vhost(name: str, base_origin: str, scheme: str, port: Optional[int], fingerprint: dict,
                 scope_status: str, evidence_ref: Optional[str], engagement: Optional[str] = None) -> Optional[str]:
    """Record a discovered virtual host. It becomes its own HTTP service node
    (origin = scheme://name:port) tagged vhost_of=<base_origin>. Scope status
    is recorded as-is — discovery never authorizes anything."""
    now = _now()
    with _locked(engagement) as data:
        if data is None:
            return None
        v = data["vhosts"].get(name)
        if v is None:
            v = {"name": name, "base_origin": base_origin, "scope_status": scope_status,
                 "fingerprints": [], "evidence_refs": [], "first_seen": now}
            data["vhosts"][name] = v
        v["last_seen"] = now
        if fingerprint not in v["fingerprints"] and len(v["fingerprints"]) < 5:
            v["fingerprints"].append(fingerprint)
        _add_unique(v["evidence_refs"], evidence_ref)
        if scope_status == "out_of_scope":
            return None
        default = (scheme == "http" and port in (80, None)) or (scheme == "https" and port in (443, None))
        origin = f"{scheme}://{name}" + ("" if default else f":{port}")
        return _upsert_service(data, origin, name, scheme, port, scope_status, "vhost_enum",
                               [evidence_ref] if evidence_ref else [], now, vhost_of=base_origin)


def link(endpoint_ids: list[str], finding_id: Optional[str] = None, observation_id: Optional[str] = None,
         run_id: Optional[str] = None, engagement: Optional[str] = None) -> int:
    """Attach finding / observation / run references to endpoints (and the run to
    their services). Returns the number of endpoints updated."""
    n = 0
    with _locked(engagement) as data:
        if data is None:
            return 0
        for eid in endpoint_ids:
            ep = data["endpoints"].get(eid)
            if ep is None:
                continue
            ch = False
            if finding_id:
                ch |= _add_unique(ep["finding_refs"], finding_id)
            if observation_id:
                ch |= _add_unique(ep["observation_refs"], observation_id)
            if run_id:
                ch |= _add_unique(ep["run_refs"], run_id, cap=50)
                svc = data["services"].get(ep["service_id"])
                if svc is not None:
                    _add_unique(svc["run_refs"], run_id, cap=50)
            n += int(ch)
    return n


def link_services(origins: list[str], run_id: str, engagement: Optional[str] = None) -> None:
    with _locked(engagement) as data:
        if data is None:
            return
        for o in origins:
            svc = data["services"].get(service_id(o))
            if svc is not None:
                _add_unique(svc["run_refs"], run_id, cap=50)


# ---- run cache ("search existing artifacts before repeating scans") ----


_WEB_BINS = {"web_dir_scan": ("ffuf", "gobuster", "feroxbuster", "dirsearch"),
             "sitemap_build": ("katana", "gau"), "web_crawl": ("katana", "gau"), "crawl": ("katana", "gau"),
             "screenshot": ("firefox", "chromium", "gowitness")}
_PENDING: dict = {}


def cache_key(tool: str, target: str, args: dict) -> str:
    """Step 4: delegate to the shared scan-cache fingerprint (tool + binary
    identity + target + args + wordlist hash + scope hash + mode + rate)."""
    import scan_cache
    a = args or {}
    bins = (a["tool"],) if a.get("tool") else _WEB_BINS.get(tool, ())
    fp, comp = scan_cache.fingerprint(tool, target, a, binaries=bins, wordlist=a.get("wordlist"))
    _PENDING[fp] = comp
    return fp


def cache_get(key: str, engagement: Optional[str] = None, tool: str = "web") -> Optional[dict]:
    import scan_cache
    return scan_cache.lookup(key, tool, engagement, cache="web")


def cache_put(key: str, entry: dict, engagement: Optional[str] = None) -> None:
    import scan_cache
    scan_cache.store(key, _PENDING.get(key, {}), entry.get("tool"), entry.get("target"), entry.get("run_id"),
                     entry.get("evidence_refs") or [], entry.get("summary") or {}, engagement)


# ---- read-only queries (filtered + paginated) ----


def _summary(ep: dict) -> dict:
    return {"endpoint_id": ep["endpoint_id"], "method": ep["method"],
            "url_template": ep["url_template"], "kind": ep.get("kind"),
            "status_last": ep.get("status_last"), "length_last": ep.get("length_last"),
            "params": sorted(set(ep["query_params"]) | set(ep["form_params"]) | set(ep["path_params"])),
            "content_types": ep["content_types"][:3], "sources": ep["sources"],
            "findings": len(ep["finding_refs"]), "observations": len(ep["observation_refs"])}


def query(host: Optional[str] = None, path_contains: Optional[str] = None, param: Optional[str] = None,
          status: Optional[int] = None, source: Optional[str] = None, method: Optional[str] = None,
          content_type: Optional[str] = None, kind: Optional[str] = None,
          has_findings: Optional[bool] = None, limit: int = 50, offset: int = 0,
          full: bool = False, engagement: Optional[str] = None) -> dict:
    with _locked(engagement, write=False) as data:
        if data is None:
            return {"status": "no_engagement", "count": 0, "endpoints": []}
        rows = []
        for ep in data["endpoints"].values():
            if host and host.lower() not in ep["host"].lower():
                continue
            if path_contains and path_contains.lower() not in ep["path_template"].lower():
                continue
            if param and param not in ep["query_params"] and param not in ep["form_params"] \
                    and param not in ep["path_params"]:
                continue
            if status is not None and int(status) not in ep["statuses"]:
                continue
            if source and not any(source.lower() in s.lower() for s in ep["sources"]):
                continue
            if method and ep["method"] != method.upper():
                continue
            if content_type and not any(content_type.lower() in c.lower() for c in ep["content_types"]):
                continue
            if kind and ep.get("kind") != kind:
                continue
            if has_findings is not None and bool(ep["finding_refs"] or ep["observation_refs"]) != has_findings:
                continue
            rows.append(ep)
        rows.sort(key=lambda e: e["url_template"])
        total = len(rows)
        page = rows[offset: offset + max(1, int(limit))]
        return {"status": "ok", "total": total, "offset": offset, "count": len(page),
                "endpoints": page if full else [_summary(e) for e in page],
                "more": offset + len(page) < total}


def get_endpoint(eid: str, engagement: Optional[str] = None) -> Optional[dict]:
    with _locked(engagement, write=False) as data:
        if data is None:
            return None
        return data["endpoints"].get(eid)


def parameters(host: Optional[str] = None, limit: int = 100, engagement: Optional[str] = None) -> dict:
    """Parameter inventory: every parameter name with where it occurs."""
    with _locked(engagement, write=False) as data:
        if data is None:
            return {"status": "no_engagement", "parameters": []}
        params: dict[str, dict] = {}
        for ep in data["endpoints"].values():
            if host and host.lower() not in ep["host"].lower():
                continue
            for loc, names in (("query", ep["query_params"]), ("form", ep["form_params"]),
                               ("path", {n: {} for n in ep["path_params"]})):
                for name, meta in names.items():
                    p = params.setdefault(name, {"name": name, "locations": [], "endpoints": [],
                                                 "examples": []})
                    _add_unique(p["locations"], loc)
                    _add_unique(p["endpoints"], ep["endpoint_id"], cap=20)
                    _add_unique(p["examples"], (meta or {}).get("examples", []), cap=_MAX_PARAM_EXAMPLES)
        rows = sorted(params.values(), key=lambda p: (-len(p["endpoints"]), p["name"]))
        return {"status": "ok", "total": len(rows), "parameters": rows[:limit]}


def stats(engagement: Optional[str] = None) -> dict:
    with _locked(engagement, write=False) as data:
        if data is None:
            return {"status": "no_engagement"}
        by_source, by_status = {}, {}
        for ep in data["endpoints"].values():
            for s in ep["sources"]:
                by_source[s] = by_source.get(s, 0) + 1
            st = str(ep.get("status_last"))
            by_status[st] = by_status.get(st, 0) + 1
        return {"status": "ok", "schema": SCHEMA,
                "services": len(data["services"]), "endpoints": len(data["endpoints"]),
                "vhosts": len(data["vhosts"]), "external_refs": len(data["external_refs"]),
                "cached_runs": len(__import__("scan_cache").entries(engagement)),
                "endpoints_by_source": by_source, "endpoints_by_status": by_status,
                "services_list": [{"service_id": s["service_id"], "origin": s["origin"],
                                   "scope_status": s["scope_status"], "vhost_of": s.get("vhost_of")}
                                  for s in list(data["services"].values())[:50]],
                "updated_at": data.get("updated_at")}


def externals(limit: int = 50, engagement: Optional[str] = None) -> dict:
    with _locked(engagement, write=False) as data:
        if data is None:
            return {"status": "no_engagement", "external_refs": []}
        rows = list(data["external_refs"].values())
        return {"status": "ok", "total": len(rows), "external_refs": rows[:limit],
                "note": "Out-of-scope references are recorded only — never requested or authorized."}


def vhosts(engagement: Optional[str] = None) -> list[dict]:
    with _locked(engagement, write=False) as data:
        return list(data["vhosts"].values()) if data else []


def correlate(eid: str, engagement: Optional[str] = None) -> dict:
    """Walk the chain for one endpoint: subdomain -> service -> discovery runs ->
    endpoint -> parameters -> observations -> findings. Read-only."""
    import evidence  # lazy: keep inventory importable without the evidence store
    with _locked(engagement, write=False) as data:
        if data is None:
            return {"status": "no_engagement"}
        ep = data["endpoints"].get(eid)
        if ep is None:
            return {"status": "error", "message": f"no such endpoint: {eid}"}
        svc = data["services"].get(ep["service_id"], {})
        vh = data["vhosts"].get(svc.get("host", ""), None)
    findings = []
    for fid in list(dict.fromkeys(ep["observation_refs"] + ep["finding_refs"])):
        f = evidence.get_finding(fid, engagement)
        if f:
            findings.append({"finding_id": fid, "title": f["title"],
                             "verification_status": f["verification_status"],
                             "lead_priority": f["lead_priority"], "severity": f["severity"]})
    return {
        "status": "ok",
        "chain": {
            "subdomain": {"host": svc.get("subdomain"), "scope_status": svc.get("scope_status"),
                          "via_vhost": bool(vh), "vhost_of": svc.get("vhost_of")},
            "service": {"service_id": svc.get("service_id"), "origin": svc.get("origin"),
                        "sources": svc.get("sources"), "run_refs": svc.get("run_refs", [])[-10:]},
            "discovery": ep["discovered_via"],
            "endpoint": _summary(ep),
            "parameters": {"query": list(ep["query_params"]), "form": list(ep["form_params"]),
                           "path": ep["path_params"]},
            "observations_and_findings": findings,
        },
        "evidence_refs": ep["evidence_refs"][-10:],
        "run_refs": ep["run_refs"][-10:],
    }
