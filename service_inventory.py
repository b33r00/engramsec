"""Engagement service inventory (P7) — normalized network services.

Correlation kept per service (every link keeps its origin):

    Nmap scan run (P5 run_id + evidence) -> service (host/proto/port)
      -> enumeration runs (smb_enum, ftp_enum, ...; parent_run_id = nmap run)
      -> observations / findings (P4, candidate) -> CVE references (unverified)

* One JSON document per engagement (sessions/<slug>/services/inventory.json),
  flock-guarded, atomic writes — same discipline as inventory.py / trace.py.
* Stable ids: srv-<sha1(endpoint|proto|port)>; re-discovery merges (sources, runs,
  product/version history) instead of duplicating.
* Canonical identity (v1.0.1): the endpoint is the RESOLVED ADDRESS when it is
  known without a new lookup — an IP literal, a hostname recorded for the
  engagement at session_start (scope_resolution), or a name nmap reported for
  the scanned address (XML hostname type="user"). Hostnames are kept as
  `aliases`, so `venus.example:5000` and `203.0.113.7:5000` are ONE service.
  Unknown names stay keyed by the name (no DNS lookup is made here). Records
  written before v1.0.1 are never rewritten automatically;
  `duplicates()` reports alias groups that the new rules would merge.
* Ingestion from Nmap XML (product/version/CPE) or normal text output (also
  rustscan / masscan lines). Recommendations are DERIVED from what is open —
  never executed; Claude decides what to run next.
* No active engagement -> no-op (tools stay usable standalone).
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator, Optional

import session as sessionmod
from config import get_config

SCHEMA = "pentest-mcp/service-inventory/v1"

# canonical service -> (enumeration tool, default ports, nmap service names)
SERVICE_MAP = {
    "smb": ("smb_enum", {139, 445}, {"microsoft-ds", "netbios-ssn", "smb", "cifs", "samba"}),
    "ftp": ("ftp_enum", {21, 990}, {"ftp", "ftps", "ftp-data"}),
    "snmp": ("snmp_enum", {161}, {"snmp"}),
    "ssh": ("ssh_enum", {22, 2222}, {"ssh"}),
    "smtp": ("smtp_enum", {25, 465, 587, 2525}, {"smtp", "smtps", "submission", "esmtp"}),
    "ldap": ("ldap_enum", {389, 636, 3268, 3269}, {"ldap", "ldaps", "ldapssl", "globalcatldap",
                                                    "globalcatldapssl"}),
    "rdp": ("rdp_enum", {3389}, {"ms-wbt-server", "rdp", "ms-term-serv"}),
}
ENUM_TOOLS = {v[0] for v in SERVICE_MAP.values()}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def service_id(host: str, proto: str, port: int) -> str:
    return "srv-" + hashlib.sha1(f"{host.lower()}|{proto.lower()}|{int(port)}".encode()).hexdigest()[:12]


def _single_ip(ips: list) -> Optional[str]:
    """The one address a name stands for (one IPv4, else one IPv6), or None if ambiguous."""
    import scope as scopemod
    v4 = sorted({str(scopemod.as_ip(i)) for i in ips if scopemod.as_ip(i) and scopemod.as_ip(i).version == 4})
    if len(v4) == 1:
        return v4[0]
    v6 = sorted({str(scopemod.as_ip(i)) for i in ips if scopemod.as_ip(i) and scopemod.as_ip(i).version == 6})
    return v6[0] if not v4 and len(v6) == 1 else None


def canonical_host(host: str, data: Optional[dict] = None, engagement: Optional[str] = None) -> tuple[str, list]:
    """(endpoint key, [aliases]) for `host` — no network lookup is ever made."""
    import scope as scopemod
    h = (host or "").strip().lower().rstrip(".")
    try:
        h = scopemod.norm_host(h)
    except scopemod.ScopeError:
        return h, []
    if scopemod.as_ip(h) is not None:
        return h, []
    known = ((data or {}).get("host_aliases") or {}).get(h)
    if known:
        return known, [h]
    slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
    ip = _single_ip(scopemod.recorded_resolution(slug).get(h) or [])
    if ip:
        return ip, [h]
    return h, []


def resolve_id(host: str, proto: str, port: int, engagement: Optional[str] = None) -> str:
    with _locked(engagement, write=False) as data:
        key, _ = canonical_host(host, data, engagement)
    return service_id(key, proto, port)


def canonical(name: Optional[str], port: int, proto: str = "tcp") -> Optional[str]:
    """Map an nmap service name (or, when nmap didn't identify it, the
    well-known port) onto a canonical service key."""
    n = (name or "").lower().rstrip("?")
    for canon, (_t, _ports, names) in SERVICE_MAP.items():
        if n in names:
            return canon
    if n in ("", "unknown", "tcpwrapped"):
        for canon, (_t, ports, _names) in SERVICE_MAP.items():
            want_proto = "udp" if canon == "snmp" else "tcp"
            if int(port) in ports and proto == want_proto:
                return canon
    return n or None


def _paths(engagement: Optional[str]):
    base = sessionmod.engagement_dir(engagement)
    if base is None:
        return None
    d = base / "services"
    d.mkdir(parents=True, exist_ok=True)
    return {"doc": d / "inventory.json", "lock": d / "inventory.lock"}


def inventory_path(engagement: Optional[str] = None) -> Optional[str]:
    p = _paths(engagement)
    return str(p["doc"]) if p else None


@contextmanager
def _locked(engagement: Optional[str], write: bool = True) -> Iterator[Optional[dict]]:
    paths = _paths(engagement)
    if paths is None:
        yield None
        return
    lock = open(paths["lock"], "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        data = {"schema": SCHEMA, "services": {}, "updated_at": None}
        if paths["doc"].exists():
            try:
                data.update(json.loads(paths["doc"].read_text()))
            except ValueError:
                pass
        yield data
        if write:
            data["updated_at"] = _now()
            tmp = paths["doc"].with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, indent=1, default=str))
            tmp.replace(paths["doc"])
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def _add(lst: list, vals, cap: Optional[int] = None) -> None:
    for v in vals if isinstance(vals, (list, tuple, set)) else [vals]:
        if v in (None, "") or v in lst:
            continue
        if cap and len(lst) >= cap:
            del lst[0]
        lst.append(v)


# ---- writes ----


def upsert(host: str, port: int, proto: str = "tcp", state: str = "open", name: Optional[str] = None,
           product: Optional[str] = None, version: Optional[str] = None, extrainfo: Optional[str] = None,
           cpes: Optional[list] = None, source_tool: Optional[str] = None, run_id: Optional[str] = None,
           evidence_id: Optional[str] = None, banner: Optional[str] = None,
           engagement: Optional[str] = None, aliases: Optional[list] = None) -> Optional[dict]:
    """Insert or merge one service under its canonical endpoint identity.
    Product/version from a later, more specific source (e.g. an enumerator's
    banner) refine the record; history is kept; hostnames become aliases."""
    now = _now()
    with _locked(engagement) as data:
        if data is None:
            return None
        amap = data.setdefault("host_aliases", {})
        h0 = host.strip().lower()
        import scope as scopemod
        if scopemod.as_ip(h0) is not None:
            for a in aliases or []:  # evidence-based (nmap user hostname) association
                a = str(a).strip().lower().rstrip(".")
                if a and scopemod.as_ip(a) is None:
                    amap.setdefault(a, str(scopemod.as_ip(h0)))
        host, alias_list = canonical_host(h0, data, engagement)
        alias_list = list(dict.fromkeys(alias_list + [str(a).strip().lower().rstrip(".") for a in aliases or []
                                                      if scopemod.as_ip(str(a)) is None]))
        sid = service_id(host, proto, port)
        rec = data["services"].get(sid)
        if rec is None:
            rec = {"service_id": sid, "host": host, "port": int(port), "proto": proto.lower(),
                   "state": state, "name": name, "canonical": canonical(name, port, proto),
                   "product": None, "version": None, "extrainfo": None, "cpes": [], "banner": None,
                   "scope_status": get_config().scope_status(host),
                   "sources": [], "source_runs": [], "evidence_refs": [], "version_history": [],
                   "enumerations": {}, "observation_refs": [], "cve_refs": [],
                   "first_seen": now, "last_seen": now}
            data["services"][sid] = rec
        rec["last_seen"] = now
        _add(rec.setdefault("aliases", []), alias_list, cap=20)
        if state:
            rec["state"] = state
        if name and (not rec.get("name") or rec["name"] in ("unknown", "tcpwrapped")):
            rec["name"] = name
            rec["canonical"] = canonical(name, port, proto)
        if product or version:
            pv = {"product": product, "version": version, "source": source_tool, "ts": now}
            if (product, version) != (rec.get("product"), rec.get("version")):
                _add(rec["version_history"], pv, cap=20)
            rec["product"] = product or rec.get("product")
            rec["version"] = version or rec.get("version")
        if extrainfo:
            rec["extrainfo"] = extrainfo
        if banner:
            rec["banner"] = banner[:300]
        _add(rec["cpes"], cpes or [])
        _add(rec["sources"], source_tool)
        _add(rec["source_runs"], run_id, cap=50)
        _add(rec["evidence_refs"], evidence_id, cap=200)
        return dict(rec)


def record_enumeration(host: str, port: int, proto: str, tool: str, run_id: Optional[str],
                       summary: dict, evidence_refs: list, observation_ids: list,
                       engagement: Optional[str] = None) -> None:
    with _locked(engagement) as data:
        if data is None:
            return
        key, _ = canonical_host(host, data, engagement)
        rec = data["services"].get(service_id(key, proto, port))
        if rec is None:
            return
        e = rec["enumerations"].setdefault(tool, {"runs": [], "last_summary": None})
        _add(e["runs"], run_id, cap=20)
        e["last_summary"] = summary
        e["last_at"] = _now()
        _add(rec["evidence_refs"], [x for x in evidence_refs if x], cap=200)
        _add(rec["observation_refs"], [x for x in observation_ids if x], cap=200)


def set_cves(sid: str, refs: list, evidence_id: Optional[str], observation_id: Optional[str],
             engagement: Optional[str] = None) -> None:
    with _locked(engagement) as data:
        if data is None or sid not in data["services"]:
            return
        rec = data["services"][sid]
        rec["cve_refs"] = refs
        _add(rec["evidence_refs"], evidence_id, cap=200)
        _add(rec["observation_refs"], observation_id, cap=200)


# ---- nmap ingestion ----


def parse_nmap_xml(xml_text: str) -> list[dict]:
    out = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for h in root.findall("host"):
        addr = None
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
        hn = h.find("hostnames/hostname")
        host = addr or (hn.get("name") if hn is not None else None)
        user_names = [x.get("name") for x in h.findall("hostnames/hostname")
                      if x.get("type") == "user" and x.get("name")]
        if not host:
            continue
        for p in h.findall("ports/port"):
            st = p.find("state")
            svc = p.find("service")
            out.append({
                "host": host, "port": int(p.get("portid")), "proto": p.get("protocol"),
                "state": st.get("state") if st is not None else None,
                "name": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
                "cpes": [c.text for c in (svc.findall("cpe") if svc is not None else []) if c.text],
                "aliases": user_names if addr else [],
            })
    return out


_NMAP_LINE = re.compile(r"^(\d{1,5})/(tcp|udp)\s+(open|open\|filtered|filtered|closed)\s+(\S+)(?:\s+(.*))?$")
_REPORT = re.compile(r"^Nmap scan report for (?:(\S+) \(([^)]+)\)|(\S+))")
_MASSCAN = re.compile(r"Discovered open port (\d+)/(tcp|udp) on (\S+)")
_RUSTSCAN = re.compile(r"^Open (\S+):(\d+)$")


def parse_nmap_text(text: str, default_host: Optional[str] = None) -> list[dict]:
    out, host = [], default_host
    for ln in (text or "").splitlines():
        ln = ln.rstrip()
        m = _REPORT.match(ln)
        if m:
            host = m.group(2) or m.group(3)
            continue
        m = _NMAP_LINE.match(ln.strip())
        if m and host:
            rest = (m.group(5) or "").strip()
            product, version = None, None
            if rest:
                parts = rest.split(" ", 1)
                product = parts[0]
                version = parts[1] if len(parts) > 1 else None
            out.append({"host": host, "port": int(m.group(1)), "proto": m.group(2), "state": m.group(3),
                        "name": m.group(4), "product": product, "version": version, "extrainfo": None,
                        "cpes": []})
            continue
        m = _MASSCAN.search(ln)
        if m:
            out.append({"host": m.group(3), "port": int(m.group(1)), "proto": m.group(2), "state": "open",
                        "name": None, "product": None, "version": None, "extrainfo": None, "cpes": []})
            continue
        m = _RUSTSCAN.match(ln.strip())
        if m:
            out.append({"host": m.group(1), "port": int(m.group(2)), "proto": "tcp", "state": "open",
                        "name": None, "product": None, "version": None, "extrainfo": None, "cpes": []})
    return out


def ingest(entries: list[dict], source_tool: str, run_id: Optional[str], evidence_id: Optional[str],
           engagement: Optional[str] = None) -> dict:
    n_open, ids = 0, []
    for e in entries:
        if e.get("state") not in ("open", "open|filtered"):
            continue
        rec = upsert(e["host"], e["port"], e["proto"], e["state"], e.get("name"), e.get("product"),
                     e.get("version"), e.get("extrainfo"), e.get("cpes"), source_tool, run_id, evidence_id,
                     engagement=engagement, aliases=e.get("aliases"))
        if rec:
            n_open += 1
            ids.append(rec["service_id"])
    return {"ingested": n_open, "service_ids": ids}


def ingest_from_trace(engagement: Optional[str] = None) -> dict:
    """Backfill from every successful scan in the P5 trace (reads the immutable
    evidence it references) — correlation survives restarts."""
    import evidence
    import trace as tracemod
    total, runs = 0, 0
    for e in tracemod.list_events(engagement=engagement):
        if e.get("status") != "ran" or e.get("tool") not in ("scan_quick", "scan_tcp", "scan_udp", "nmap"):
            continue
        for eid in e.get("evidence_refs", []):
            ev = evidence.load_evidence(eid, engagement)
            if not ev:
                continue
            if ev.get("blob_path") and str(ev["blob_path"]).endswith(".xml"):
                from pathlib import Path
                entries = parse_nmap_xml(Path(ev["blob_path"]).read_text(errors="replace"))
            else:
                entries = parse_nmap_text(str(ev.get("stdout", "")), e.get("target"))
            if entries:
                total += ingest(entries, e["tool"], e["run_id"], eid, engagement)["ingested"]
                runs += 1
    return {"status": "ok", "scan_runs": runs, "services_ingested": total}


# ---- queries ----


def get(sid: str, engagement: Optional[str] = None) -> Optional[dict]:
    with _locked(engagement, write=False) as data:
        return (data or {}).get("services", {}).get(sid)


def find(host: str, port: int, proto: str = "tcp", engagement: Optional[str] = None) -> Optional[dict]:
    """By canonical identity (hostname aliases resolve to their endpoint);
    falls back to a legacy (pre-v1.0.1) record keyed by the literal name."""
    with _locked(engagement, write=False) as data:
        if data is None:
            return None
        key, _ = canonical_host(host, data, engagement)
        svc = data.get("services", {})
        return svc.get(service_id(key, proto, port)) or svc.get(service_id(host.strip().lower(), proto, port))


def attach_evidence(host: str, port: int, proto: str, evidence_ids: list,
                    engagement: Optional[str] = None) -> Optional[str]:
    """Attach evidence references to the canonical service record (if one
    exists). Returns the service_id or None. Never creates a service."""
    with _locked(engagement) as data:
        if data is None:
            return None
        key, _ = canonical_host(host, data, engagement)
        svc = data.get("services", {})
        sid = service_id(key, proto, port)
        rec = svc.get(sid) or svc.get(service_id(host.strip().lower(), proto, port))
        if rec is None:
            return None
        _add(rec["evidence_refs"], [e for e in evidence_ids if e], cap=200)
        return rec["service_id"]


def duplicates(engagement: Optional[str] = None) -> dict:
    """Read-only: groups of existing records that are the same endpoint under
    the canonical rules (e.g. a pre-v1.0.1 hostname record next to its IP
    record). Nothing is rewritten — historical records stay as they were."""
    with _locked(engagement, write=False) as data:
        if data is None:
            return {"status": "no_engagement", "groups": []}
        groups: dict = {}
        for r in data["services"].values():
            key, _ = canonical_host(r["host"], data, engagement)
            groups.setdefault((key, r["proto"], r["port"]), []).append(r["service_id"])
    out = [{"endpoint": k[0], "proto": k[1], "port": k[2], "service_ids": v,
            "canonical_service_id": service_id(k[0], k[1], k[2])} for k, v in groups.items() if len(v) > 1]
    return {"status": "ok", "groups": out,
            "note": "Report only: historical records are never merged automatically."}


def _row(r: dict) -> dict:
    return {"service_id": r["service_id"], "host": r["host"], "aliases": r.get("aliases", []),
            "port": r["port"], "proto": r["proto"],
            "state": r["state"], "service": r.get("canonical") or r.get("name"),
            "product": r.get("product"), "version": r.get("version"), "scope_status": r.get("scope_status"),
            "enumerated_by": sorted(r.get("enumerations", {})), "observations": len(r.get("observation_refs", [])),
            "cves": len(r.get("cve_refs", []))}


def query(host: Optional[str] = None, service: Optional[str] = None, port: Optional[int] = None,
          proto: Optional[str] = None, unenumerated: Optional[bool] = None, limit: int = 50, offset: int = 0,
          full: bool = False, engagement: Optional[str] = None) -> dict:
    with _locked(engagement, write=False) as data:
        if data is None:
            return {"status": "no_engagement", "total": 0, "services": []}
        rows = list(data["services"].values())
    if host:
        rows = [r for r in rows if host.lower() in r["host"] or any(host.lower() in a for a in r.get("aliases", []))]
    if service:
        rows = [r for r in rows if service.lower() in ((r.get("canonical") or "") + " " + (r.get("name") or ""))]
    if port is not None:
        rows = [r for r in rows if r["port"] == int(port)]
    if proto:
        rows = [r for r in rows if r["proto"] == proto]
    if unenumerated is not None:
        rows = [r for r in rows if (not r.get("enumerations")) == unenumerated]
    rows.sort(key=lambda r: (r["host"], r["proto"], r["port"]))
    page = rows[offset: offset + max(1, int(limit))]
    return {"status": "ok", "total": len(rows), "offset": offset, "count": len(page),
            "more": offset + len(page) < len(rows), "services": page if full else [_row(r) for r in page]}


def recommend(engagement: Optional[str] = None) -> dict:
    """Derive next enumeration steps from what scans actually found. Nothing is
    executed; each item carries the reason and the call to make."""
    with _locked(engagement, write=False) as data:
        rows = list((data or {}).get("services", {}).values())
    recs = []
    for r in sorted(rows, key=lambda r: (r["host"], r["port"])):
        if r.get("state") not in ("open", "open|filtered"):
            continue
        canon = r.get("canonical")
        if canon not in SERVICE_MAP:
            continue
        tool = SERVICE_MAP[canon][0]
        done = tool in r.get("enumerations", {})
        if r.get("scope_status") == "out_of_scope":
            continue
        args = f"host='{r['host']}', port={r['port']}"
        if canon == "snmp":
            args += ", community=<explicitly authorized community>"
        recs.append({
            "service_id": r["service_id"], "tool": tool, "already_enumerated": done,
            "reason": f"{r['proto'].upper()} {r['port']} {r['state']} ({r.get('name') or '?'}"
                      f"{' ' + r['product'] if r.get('product') else ''}"
                      f"{' ' + r['version'] if r.get('version') else ''})"
                      f" seen in run {(r.get('source_runs') or ['?'])[-1]}",
            "suggested_call": f"{tool}({args})",
            "note": "SNMP needs an explicitly supplied community string (no guessing)." if canon == "snmp" else None,
        })
    pending = [x for x in recs if not x["already_enumerated"]]
    return {"status": "ok", "pending": pending, "done": [x for x in recs if x["already_enumerated"]],
            "note": "Recommendations only — nothing is executed automatically. Pick based on findings."}


def stats(engagement: Optional[str] = None) -> dict:
    with _locked(engagement, write=False) as data:
        if data is None:
            return {"status": "no_engagement"}
        rows = list(data["services"].values())
    by = {}
    for r in rows:
        k = r.get("canonical") or r.get("name") or "?"
        by[k] = by.get(k, 0) + 1
    return {"status": "ok", "services": len(rows), "hosts": len({r["host"] for r in rows}),
            "by_service": by, "enumerated": sum(1 for r in rows if r.get("enumerations")),
            "with_cves": sum(1 for r in rows if r.get("cve_refs")), "path": inventory_path(engagement)}
