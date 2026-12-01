"""Optional, read-only service -> CVE enrichment (P7).

* Input: product / version / CPE of a service from the service inventory (or
  given explicitly). Only those strings are ever sent to the public database —
  never a host, IP, engagement name or anything else identifying.
* Source: NVD CVE API 2.0 (services.nvd.nist.gov). CPE + version ->
  `virtualMatchString` (NVD evaluates its configuration version ranges;
  confidence "medium"); no CPE -> exact keyword search "<product> <version>"
  (confidence "low").
* External retrieval is OPT-IN (online=True). Results are cached locally
  (output_dir/cve-cache, TTL 7 days); offline calls answer from the cache only.
* A version match is NEVER reported as "vulnerable": every reference carries
  confidence + match basis, observations are candidates with severity
  "unknown", and nothing is ever executed against the target.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import evidence
import service_inventory as si
import trace as tracemod
from config import get_config

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TTL_S = 7 * 24 * 3600
FETCHER = None  # test hook: callable(params: dict) -> NVD JSON dict
CONFIDENCE = {"cpe_version_range": "medium", "keyword": "low"}


def _cache_dir() -> Path:
    d = Path(get_config().output_dir).resolve() / "cve-cache"
    d.mkdir(parents=True, exist_ok=True)
    return d


def cpe23(cpe: str, version: Optional[str] = None) -> Optional[str]:
    """cpe:/a:openbsd:openssh:8.2p1 -> cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*"""
    if not cpe:
        return None
    if cpe.startswith("cpe:2.3:"):
        parts = cpe.split(":")
    elif cpe.startswith("cpe:/"):
        parts = ["cpe", "2.3"] + cpe[5:].split(":")
    else:
        return None
    parts += ["*"] * (13 - len(parts))
    if version and parts[5] in ("", "*", "-"):
        parts[5] = version
    if parts[5] in ("", "*", "-"):
        return None  # without a version a match says nothing about this service
    return ":".join(p or "*" for p in parts[:13])


def _key(params: dict) -> str:
    return hashlib.sha256(json.dumps(params, sort_keys=True).encode()).hexdigest()[:24]


def _cache_get(params: dict) -> Optional[dict]:
    p = _cache_dir() / f"{_key(params)}.json"
    if not p.exists():
        return None
    data = json.loads(p.read_text())
    if time.time() - data.get("fetched_ts", 0) > TTL_S:
        return None
    return data


def _cache_put(params: dict, payload: dict) -> dict:
    data = {"params": params, "fetched_ts": time.time(),
            "fetched_at": datetime.now(timezone.utc).isoformat(), "payload": payload}
    (_cache_dir() / f"{_key(params)}.json").write_text(json.dumps(data))
    return data


def _fetch(params: dict, timeout: float) -> dict:
    if FETCHER is not None:
        return FETCHER(params)
    import httpx
    r = httpx.get(NVD_URL, params=params, timeout=timeout,
                  headers={"User-Agent": "ctf-recon/0.7 (cve enrichment)"})
    r.raise_for_status()
    return r.json()


def parse_nvd(data: dict, basis: str) -> list[dict]:
    out = []
    for v in (data or {}).get("vulnerabilities", []):
        c = v.get("cve", {})
        metrics = c.get("metrics", {})
        score = sev = vec = None
        for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(k):
                d = metrics[k][0].get("cvssData", {})
                score, vec = d.get("baseScore"), d.get("vectorString")
                sev = d.get("baseSeverity") or metrics[k][0].get("baseSeverity")
                break
        desc = next((d.get("value") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        out.append({"cve": c.get("id"), "published": c.get("published"), "cvss": score, "cvss_severity": sev,
                    "vector": vec, "summary": (desc or "")[:280],
                    "cwe": sorted({d.get("value") for w in c.get("weaknesses", []) for d in w.get("description", [])
                                   if d.get("value", "").startswith("CWE")})[:3],
                    "references": [r.get("url") for r in c.get("references", [])][:4],
                    "advisory": f"https://nvd.nist.gov/vuln/detail/{c.get('id')}",
                    "match_basis": basis, "confidence": CONFIDENCE[basis],
                    "status": "unverified (version match only)"})
    out.sort(key=lambda r: -(r["cvss"] or 0))
    return out


async def cve_enrich(service_id: Optional[str] = None, host: Optional[str] = None, port: Optional[int] = None,
                     proto: str = "tcp", product: Optional[str] = None, version: Optional[str] = None,
                     cpe: Optional[str] = None, online: bool = False, refresh: bool = False,
                     max_results: int = 20, timeout: float = 30.0, observe: bool = True) -> dict:
    """Map a service's product/version (or CPE) to CVE candidates. Offline by
    default (local cache only); online=True queries NVD (only product/version/
    CPE are sent). Results are stored with confidence and match basis and are
    never treated as confirmed vulnerabilities."""
    tool = "cve_enrich"
    rec = si.get(service_id) if service_id else (si.find(host, port, proto) if host and port else None)
    product = product or (rec or {}).get("product")
    version = version or (rec or {}).get("version")
    cpes = [cpe] if cpe else list((rec or {}).get("cpes") or [])
    target = f"{rec['host']}:{rec['port']}" if rec else f"{product or '?'} {version or '?'}"
    args = {"service_id": (rec or {}).get("service_id"), "product": product, "version": version,
            "cpe": cpes[:1], "online": online}
    app_cpes = [c for c in cpes if c.startswith(("cpe:/a", "cpe:2.3:a"))] or cpes
    c23 = cpe23(app_cpes[0], version) if app_cpes else None
    if c23:
        # always one full page: NVD's order is not by severity, we sort locally then slice
        params, basis = {"virtualMatchString": c23, "resultsPerPage": 200}, "cpe_version_range"
    elif product and version:
        clean_ver = version.split()[0]
        params, basis = {"keywordSearch": f"{product} {clean_ver}", "keywordExactMatch": "",
                         "resultsPerPage": 200}, "keyword"
    else:
        out = {"status": "insufficient_data", "target": target,
               "message": "No version (or versioned CPE) known for this service — version matching is "
                          "impossible. Enumerate the service first (banner/version) or pass product+version.",
               "result": {"engine": "native", "returncode": 0}}
        return tracemod.finalize_tool(tool, target, args, out)

    cached = None if refresh else _cache_get(params)
    source = "cache"
    if cached is None:
        if not online:
            out = {"status": "not_cached", "target": target, "query": params, "match_basis": basis,
                   "message": "No cached result. External lookup is opt-in: call again with online=True "
                              "(only product/version/CPE are sent to NVD).",
                   "result": {"engine": "native", "returncode": 0}}
            return tracemod.finalize_tool(tool, target, args, out)
        try:
            payload = await asyncio.to_thread(_fetch, params, timeout)
        except Exception as e:  # noqa: BLE001 - network/API errors are reported, not raised
            out = {"status": "ran", "target": target, "error": f"{type(e).__name__}: {str(e)[:200]}",
                   "result": {"engine": "native", "returncode": 1, "stderr": str(e)[:200]}}
            return tracemod.finalize_tool(tool, target, args, out)
        cached = _cache_put(params, payload)
        source = "nvd"
    refs = parse_nvd(cached["payload"], basis)[:max_results]
    ev = None
    try:
        ev = evidence.store_evidence("cve_enrichment", tool, target, {
            "query": params, "match_basis": basis, "source": "nvd", "retrieved_at": cached["fetched_at"],
            "total_results": (cached["payload"] or {}).get("totalResults"), "refs": refs})["evidence_id"]
    except evidence.EvidenceError:
        pass
    fid = None
    if refs and observe and rec:
        top = refs[0]
        try:
            f = evidence.add_finding(
                f"Version-matched CVE candidates for {product} {version} on {target}: {len(refs)} "
                f"(highest CVSS {top['cvss']}) — UNVERIFIED",
                target, tool=tool, severity="unknown",
                lead_priority="medium" if (top["cvss"] or 0) >= 7 else "low", verification_status="candidate",
                dedup_key=f"cve|{rec['service_id']}|{basis}|{product}|{version}",
                evidence_ids=[ev] if ev else [],
                notes=f"Match basis: {basis} (confidence {CONFIDENCE[basis]}). Version matching alone does "
                      "not prove exploitability (backports, configuration, patches). Verify manually; no "
                      "exploit was executed.", trace_op=False)
            fid = f["finding_id"]
        except evidence.EvidenceError:
            pass
    if rec:
        si.set_cves(rec["service_id"], refs, ev, fid)
    out = {"status": "ran", "target": target, "source": source, "match_basis": basis,
           "confidence": CONFIDENCE[basis], "query": params, "retrieved_at": cached["fetched_at"],
           "total_results": (cached["payload"] or {}).get("totalResults"), "count": len(refs),
           "cves": [{k: r[k] for k in ("cve", "cvss", "cvss_severity", "published", "advisory", "confidence")}
                    for r in refs],
           "observation_ids": [fid] if fid else [],
           "note": "Candidates from version matching only — not confirmed vulnerabilities.",
           "result": {"engine": "native", "returncode": 0}}
    parent = ((rec or {}).get("source_runs") or [None])[-1]
    return tracemod.finalize_tool(tool, target, args, out, parent_run_id=parent,
                                  extra_evidence_refs=[ev] if ev else [], extra_finding_refs=[fid] if fid else [])
