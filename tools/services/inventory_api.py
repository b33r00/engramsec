"""service_inventory — the MCP/CLI-facing API over service_inventory.py.

Actions:
  list       normalized services (filters + pagination, compact rows)
  show       one service with its correlation chain: originating Nmap scan
             run(s) -> enumeration runs -> observations/findings -> CVE refs
  recommend  next enumeration steps derived from actual scan results
             (TCP 445 -> smb_enum, TCP 21 -> ftp_enum, UDP 161 -> snmp_enum ...)
             — suggestions only, nothing is executed
  stats      counts
  ingest     backfill the inventory from every scan recorded in the P5 trace
  duplicates read-only report of records that are one endpoint under the
             canonical identity (hostname alias vs IP; pre-v1.0.1 records are
             never merged automatically)
"""
from __future__ import annotations

from typing import Optional

import evidence
import service_inventory as si
import trace as tracemod


def service_inventory(action: str = "list", host: Optional[str] = None, service: Optional[str] = None,
                      port: Optional[int] = None, proto: Optional[str] = None,
                      unenumerated: Optional[bool] = None, service_id: Optional[str] = None,
                      limit: int = 50, offset: int = 0, full: bool = False) -> dict:
    if action == "list":
        out = si.query(host=host, service=service, port=port, proto=proto, unenumerated=unenumerated,
                       limit=limit, offset=offset, full=full)
    elif action == "show":
        rec = si.get(service_id) if service_id else (si.find(host, port, proto or "tcp") if host and port else None)
        if rec is None:
            return {"status": "error", "message": "no such service (pass service_id, or host+port[+proto])"}
        scans = []
        for rid in rec.get("source_runs", [])[-5:]:
            e = tracemod.get_event(rid)
            if e:
                scans.append({"run_id": rid, "tool": e.get("tool"), "ts": e.get("ts"), "status": e.get("status"),
                              "evidence_refs": e.get("evidence_refs", [])[:3]})
        enums = {}
        for tool, info in rec.get("enumerations", {}).items():
            runs = []
            for rid in info.get("runs", [])[-3:]:
                e = tracemod.get_event(rid)
                if e:
                    runs.append({"run_id": rid, "parent_run_id": e.get("parent_run_id"), "ts": e.get("ts"),
                                 "status": e.get("status")})
            enums[tool] = {"runs": runs, "last_summary": info.get("last_summary"), "last_at": info.get("last_at")}
        obs = []
        for fid in rec.get("observation_refs", [])[-30:]:
            f = evidence.get_finding(fid)
            if f:
                obs.append({"finding_id": fid, "title": f["title"], "lead_priority": f["lead_priority"],
                            "verification_status": f["verification_status"]})
        out = {"status": "ok", "service": {k: rec[k] for k in (
            "service_id", "host", "port", "proto", "state", "name", "canonical", "product", "version",
            "extrainfo", "cpes", "banner", "scope_status", "sources", "first_seen", "last_seen")},
               "aliases": rec.get("aliases", []),
               "version_history": rec.get("version_history", [])[-5:],
               "chain": {"originating_scans": scans, "enumerations": enums, "observations": obs,
                         "cve_refs": [{k: c.get(k) for k in ("cve", "cvss", "confidence", "match_basis", "status")}
                                      for c in rec.get("cve_refs", [])[:20]]},
               "evidence_refs": rec.get("evidence_refs", [])[-10:]}
    elif action == "recommend":
        out = si.recommend()
    elif action == "stats":
        out = si.stats()
    elif action == "ingest":
        out = si.ingest_from_trace()
    elif action == "duplicates":
        out = si.duplicates()
    else:
        return {"status": "error", "message": "action must be list|show|recommend|stats|ingest|duplicates"}
    tracemod.record_op("service_inventory", "ran", {"action": action, "service_id": service_id, "host": host})
    return out
