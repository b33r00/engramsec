"""DNS / subdomain enumeration — passive discovery, record lookup, bulk
resolution, and explicit zone-transfer testing.

Design (shared with the rest of the toolkit):
  * one implementation per tool here; standalone scripts, the ctf-recon CLI and
    the MCP server are all thin wrappers over these functions.
  * scope is enforced at each function's entry (fail-closed in bugbounty mode
    with no scope). Nameserver IPs are infrastructure, not the target, so the
    subprocess calls use enforce_scope=False — the domain-level gate above is
    the real check.
  * discovered out-of-scope hosts are KEPT in the results (tagged
    scope_status="out_of_scope") but are never actively resolved/enumerated.
  * a discovered CNAME destination is never auto-authorized: it gets its own
    scope_status, and an in-scope host that CNAMEs out of scope is surfaced as a
    scope violation.

Normalized per-host record (the unit of output):
  original_target, hostname, source, dns_records, resolved_ips,
  scope_status, timestamp, status
"""
from __future__ import annotations

import asyncio
import json
import socket
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import httpx

import trace as tracemod
from config import get_config
from dependency_manager import DependencyManager, ToolResolution
from tools.runner import log_dependency_event, run_command

import session as sessionmod


def _final(tool: str, target: str, args: dict, out: dict, attach_to, observe, parent_run_id) -> dict:
    """Shared tail for the DNS tools: capture evidence/findings (P4) and record
    the execution trace (P5) once, including scope-denied results."""
    return tracemod.finalize_tool(tool, target, args, out, attach_to=attach_to,
                                  observe=observe, parent_run_id=parent_run_id)

depman = DependencyManager()

DEFAULT_RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR"]


# ---- small helpers ----


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _norm(host: str) -> str:
    return host.strip().strip(".").lower()


def _is_ip(value: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, value)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, value)
        return True
    except OSError:
        return False


def _rate_flag(tool: str) -> list[str]:
    """Central rate limit -> per-tool flag. Only applied when a rate limit is
    configured (bugbounty politeness); CTF leaves it unset."""
    cfg = get_config()
    if not cfg.rate_limit:
        return []
    n = str(int(cfg.rate_limit))
    if tool in ("subfinder", "dnsx", "amass"):
        return ["-rl", n]
    return []


def _denied(domain: str, reason: str) -> dict:
    return {"status": "denied", "domain": domain, "reason": reason, "timestamp": _now()}


def _scope_gate(domain: str, allow_wildcard_base: bool = False) -> Optional[dict]:
    """Fail-closed scope check through the central policy (config.scope_check).
    allow_wildcard_base: passive subdomain discovery for `example.com` is
    permitted when `*.example.com` is in scope (the apex itself is NOT thereby
    authorized for active operations)."""
    cfg = get_config()
    d = cfg.scope_check(domain)
    if d.allowed:
        return None
    if allow_wildcard_base and cfg.is_bugbounty and d.status != "excluded":
        import scope as scopemod
        pol, _ = scopemod.active_policy(cfg)
        if pol is not None and pol.covers_subdomains_of(domain):
            return None
    if d.status == "excluded" or "non-empty scope" in d.reason:
        return _denied(domain, d.reason)
    return _denied(domain, f"target {domain!r} is out of scope for bugbounty mode. ({d.reason})")


def _record(original_target: str, hostname: str, source: str,
            dns_records: Optional[dict] = None, resolved_ips: Optional[list] = None,
            status: str = "ok") -> dict:
    return {
        "original_target": original_target,
        "hostname": _norm(hostname),
        "source": source,
        "dns_records": dns_records or {},
        "resolved_ips": sorted(set(resolved_ips or [])),
        "scope_status": get_config().scope_status(hostname),
        "timestamp": _now(),
        "status": status,
    }


def _maybe_record_session(kind: str, text: str, meta: dict) -> None:
    """Persist a summary into the active engagement session store, if any.
    No-op when no session is active — the tools stay usable standalone."""
    try:
        if sessionmod.get_current_session() is None:
            return
        sessionmod.session_note(kind, text, meta)
    except Exception:  # noqa: BLE001 - never let session recording break a scan
        pass


# ---- dig-based primitives (dig -> host fallback -> python socket) ----


async def _dig_short(name: str, rrtype: str, nameserver: Optional[str] = None,
                     port: Optional[int] = None, timeout: int = 10) -> dict:
    """Resolve one (name, rrtype). Returns {"values": [...], "tool": ..., "status": ...}.
    enforce_scope=False: the domain-level gate already ran, and @nameserver IPs
    are infrastructure."""
    resolution: ToolResolution = depman.resolve("dig")
    tool = resolution.tool_to_use
    if tool == "dig":
        cmd = ["dig", "+short", "+tries=1", f"+time={max(1, timeout // 2)}"]
        if nameserver:
            cmd.append(f"@{nameserver}")
        if port:
            cmd += ["-p", str(port)]
        cmd += [name, rrtype]
        r = await run_command(cmd, timeout=timeout, enforce_scope=False)
        if r.get("denied"):
            return {"values": [], "tool": tool, "status": "denied", "reason": r["denied_reason"]}
        # dig writes ";; ..." diagnostics (timeouts, comments) to stdout even with
        # +short — never treat those as record data.
        vals = [ln.strip() for ln in r["stdout"].splitlines()
                if ln.strip() and not ln.strip().startswith(";")]
        return {"values": vals, "tool": tool, "status": "ok" if r["returncode"] == 0 else "error"}
    if tool == "host":
        cmd = ["host", "-t", rrtype, "-W", str(timeout), name]
        if nameserver:
            cmd.append(nameserver)
        r = await run_command(cmd, timeout=timeout, enforce_scope=False)
        if r.get("denied"):
            return {"values": [], "tool": tool, "status": "denied", "reason": r["denied_reason"]}
        vals = _parse_host_output(r["stdout"], rrtype)
        return {"values": vals, "tool": tool, "status": "ok" if r["returncode"] == 0 else "error"}
    # python socket fallback (A/AAAA only)
    return await _socket_resolve(name, rrtype)


def _parse_host_output(text: str, rrtype: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or "not found" in line or "no servers" in line.lower():
            continue
        # e.g. "www.example.com has address 1.2.3.4" / "... is an alias for ..."
        if " has address " in line:
            out.append(line.split(" has address ")[-1].strip())
        elif " has IPv6 address " in line:
            out.append(line.split(" has IPv6 address ")[-1].strip())
        elif " is an alias for " in line:
            out.append(line.split(" is an alias for ")[-1].strip().rstrip("."))
        elif " mail is handled by " in line:
            out.append(line.split(" mail is handled by ")[-1].strip().rstrip("."))
        elif " name server " in line:
            out.append(line.split(" name server ")[-1].strip().rstrip("."))
        elif " domain name pointer " in line:
            out.append(line.split(" domain name pointer ")[-1].strip().rstrip("."))
        elif rrtype == "TXT" and " descriptive text " in line:
            out.append(line.split(" descriptive text ")[-1].strip())
    return out


async def _socket_resolve(name: str, rrtype: str) -> dict:
    """Last-resort resolver using the stdlib. A/AAAA only."""
    fam = {"A": socket.AF_INET, "AAAA": socket.AF_INET6}.get(rrtype)
    if fam is None:
        return {"values": [], "tool": "python-socket", "status": "unsupported"}
    loop = asyncio.get_event_loop()
    try:
        infos = await loop.getaddrinfo(name, None, family=fam)
        vals = sorted({i[4][0] for i in infos})
        return {"values": vals, "tool": "python-socket", "status": "ok"}
    except (socket.gaierror, OSError):
        return {"values": [], "tool": "python-socket", "status": "ok"}  # no record != error


# ---- wildcard DNS detection ----


async def _detect_wildcard(domain: str, timeout: int = 10) -> dict:
    """Query a random, almost-certainly-nonexistent subdomain. If it resolves,
    the zone has wildcard DNS and bulk subdomain A-records can't be trusted."""
    probe = f"wildcard-probe-{uuid.uuid4().hex[:12]}.{_norm(domain)}"
    res = await _dig_short(probe, "A", timeout=timeout)
    ips = res.get("values", [])
    return {"detected": bool(ips), "ips": sorted(set(ips)), "probe": probe}


# ---- 1. subdomain_enum ----


async def subdomain_enum(domain: str, resolve: bool = True, timeout: int = 180,
                         attach_to: Optional[str] = None, observe: bool = False,
                         parent_run_id: Optional[str] = None) -> dict:
    """Passive subdomain discovery via subfinder + crt.sh. Out-of-scope
    discoveries are kept but not actively resolved. Detects wildcard DNS."""
    domain = _norm(domain)
    gate = _scope_gate(domain, allow_wildcard_base=True)
    if gate:
        return _final("subdomain_enum", domain, {"resolve": resolve}, gate,
                      attach_to, observe, parent_run_id)

    cfg = get_config()
    sources: dict[str, set] = {}   # host -> set(sources)
    tool_notes: list[str] = []
    tool_used: list[str] = []

    # subfinder (or amass alternative)
    resolution = depman.resolve("subfinder")
    log_dependency_event("subfinder", resolution.source, resolution.message)
    if resolution.tool_to_use == "subfinder":
        cmd = ["subfinder", "-d", domain, "-silent", *_rate_flag("subfinder")]
        r = await run_command(cmd, timeout=timeout, enforce_scope=False)
        tool_used.append("subfinder")
        for ln in r.get("stdout", "").splitlines():
            h = _norm(ln)
            if h.endswith(domain):
                sources.setdefault(h, set()).add("subfinder")
    elif resolution.tool_to_use == "amass":
        cmd = ["amass", "enum", "-passive", "-d", domain, *_rate_flag("amass")]
        r = await run_command(cmd, timeout=timeout, enforce_scope=False)
        tool_used.append("amass")
        for ln in r.get("stdout", "").splitlines():
            h = _norm(ln)
            if h.endswith(domain):
                sources.setdefault(h, set()).add("amass")
    else:
        tool_notes.append(resolution.message)

    # crt.sh passive certificate-transparency lookup (public service)
    crtsh = await _crtsh(domain, timeout=min(timeout, 60))
    if crtsh["status"] == "ok":
        tool_used.append("crt.sh")
        for h in crtsh["hosts"]:
            sources.setdefault(h, set()).add("crt.sh")
    else:
        tool_notes.append(f"crt.sh: {crtsh.get('reason', 'unavailable')}")

    # always include the apex itself
    sources.setdefault(domain, set()).add("seed")

    wildcard = await _detect_wildcard(domain)

    # build records; resolve only in-scope (or CTF) hosts
    records = []
    for host in sorted(sources):
        src = ",".join(sorted(sources[host]))
        status = get_config().scope_status(host)
        dns_records, ips = {}, []
        actively = cfg.is_ctf or get_config().in_scope(host)
        if resolve and actively:
            lk = await _lookup_core(domain, host, ["A", "AAAA", "CNAME"], timeout=15, gate=False)
            dns_records = lk["dns_records"]
            ips = lk["resolved_ips"]
        rec = _record(domain, host, src, dns_records, ips,
                      status="ok" if actively or not resolve else "not_enumerated_out_of_scope")
        records.append(rec)

    in_scope_n = sum(1 for r in records if r["scope_status"] in ("in_scope", "unscoped"))
    out_scope_n = sum(1 for r in records if r["scope_status"] == "out_of_scope")

    _maybe_record_session("finding", f"subdomain_enum {domain}: {len(records)} hosts "
                          f"({out_scope_n} out of scope)",
                          {"tool": "subdomain_enum", "domain": domain,
                           "count": len(records), "wildcard": wildcard["detected"]})

    out = {
        "status": "ran",
        "tool_used": tool_used,
        "domain": domain,
        "wildcard_dns": wildcard,
        "count": len(records),
        "in_scope_count": in_scope_n,
        "out_of_scope_count": out_scope_n,
        "notes": tool_notes,
        "hosts": records,
        "timestamp": _now(),
    }
    return _final("subdomain_enum", domain, {"resolve": resolve}, out, attach_to, observe, parent_run_id)


async def _crtsh(domain: str, timeout: int = 60) -> dict:
    """crt.sh certificate-transparency subdomain source. Best-effort; a failure
    here degrades rather than aborts the enumeration."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(url, headers={"User-Agent": "ctf-recon/0.1"})
        if resp.status_code != 200:
            return {"status": "error", "reason": f"http {resp.status_code}", "hosts": []}
        data = resp.json()
    except Exception as e:  # noqa: BLE001
        return {"status": "error", "reason": str(e)[:120], "hosts": []}

    hosts = set()
    for entry in data if isinstance(data, list) else []:
        name_value = entry.get("name_value", "")
        for name in str(name_value).splitlines():
            name = _norm(name)
            if name.startswith("*."):
                continue  # wildcard cert entry, not a resolvable host
            if name.endswith(domain):
                hosts.add(name)
    return {"status": "ok", "hosts": sorted(hosts)}


# ---- 2. dns_lookup ----


async def _lookup_core(original_target: str, host: str, types: list[str],
                       timeout: int, gate: bool) -> dict:
    """Shared record-lookup worker. `gate=False` skips the scope gate (used when
    the caller already gated, e.g. subdomain_enum resolving in-scope hosts)."""
    host = _norm(host)
    dns_records: dict[str, list] = {}
    tools_used = set()
    for rrtype in types:
        if rrtype == "PTR" and not _is_ip(host):
            continue
        name = host
        res = await _dig_short(name, rrtype, timeout=timeout)
        tools_used.add(res.get("tool"))
        if res["values"]:
            dns_records[rrtype] = res["values"]
    resolved = sorted(set(dns_records.get("A", []) + dns_records.get("AAAA", [])))

    # CNAME scope analysis — never auto-authorize the destination
    cname_targets = [_norm(c) for c in dns_records.get("CNAME", [])]
    cname_analysis = []
    for ct in cname_targets:
        cstatus = get_config().scope_status(ct)
        cname_analysis.append({"cname": ct, "scope_status": cstatus})
    host_in_scope = get_config().scope_status(host) in ("in_scope", "unscoped")
    cname_violation = [c["cname"] for c in cname_analysis
                       if host_in_scope and c["scope_status"] == "out_of_scope"]

    return {
        "dns_records": dns_records,
        "resolved_ips": resolved,
        "tools_used": sorted(t for t in tools_used if t),
        "cname_analysis": cname_analysis,
        "cname_scope_violation": cname_violation,
    }


async def dns_lookup(host: str, types: Optional[list[str]] = None,
                     nameserver: Optional[str] = None, timeout: int = 30,
                     attach_to: Optional[str] = None, observe: bool = False,
                     parent_run_id: Optional[str] = None) -> dict:
    """Look up A/AAAA/CNAME/MX/NS/TXT/SOA/PTR (or a chosen subset) for one host.
    Flags CNAME destinations that fall out of scope (never auto-authorized)."""
    host = _norm(host)
    gate = _scope_gate(host)
    if gate:
        return _final("dns_lookup", host, {"types": types}, gate, attach_to, observe, parent_run_id)
    types = types or DEFAULT_RECORD_TYPES

    core = await _lookup_core(host, host, types, timeout=timeout, gate=False)
    rec = _record(host, host, "dns",
                  core["dns_records"], core["resolved_ips"])
    rec["cname_analysis"] = core["cname_analysis"]
    rec["cname_scope_violation"] = core["cname_scope_violation"]

    _maybe_record_session("finding", f"dns_lookup {host}: "
                          f"{sum(len(v) for v in core['dns_records'].values())} records",
                          {"tool": "dns_lookup", "host": host,
                           "cname_violation": core["cname_scope_violation"]})

    out = {
        "status": "ran",
        "tool_used": core["tools_used"],
        "record": rec,
        "cname_scope_violation": core["cname_scope_violation"],
        "timestamp": _now(),
    }
    return _final("dns_lookup", host, {"types": types}, out, attach_to, observe, parent_run_id)


# ---- 3. dns_resolve (bulk) ----


async def dns_resolve(hosts, timeout: int = 60,
                      attach_to: Optional[str] = None, observe: bool = False,
                      parent_run_id: Optional[str] = None) -> dict:
    """Bulk hostname resolution (dnsx preferred, python-socket fallback). In
    bugbounty mode out-of-scope hosts are kept in the output but not resolved."""
    if isinstance(hosts, str):
        hosts = [h for h in hosts.replace(",", "\n").splitlines()]
    norm = []
    seen = set()
    for h in hosts:
        n = _norm(h)
        if n and n not in seen:
            seen.add(n)
            norm.append(n)

    cfg = get_config()
    to_resolve, skipped = [], []
    for h in norm:
        if cfg.is_ctf or cfg.in_scope(h):
            to_resolve.append(h)
        else:
            skipped.append(h)

    resolution = depman.resolve("dnsx")
    log_dependency_event("dnsx", resolution.source, resolution.message)

    records = []
    if resolution.tool_to_use == "dnsx" and to_resolve:
        records = await _dnsx_bulk(to_resolve, timeout)
        tool_used = "dnsx"
    else:
        # python-socket fallback (concurrent)
        tool_used = "python-socket"
        async def one(h):
            r = await _socket_resolve(h, "A")
            r6 = await _socket_resolve(h, "AAAA")
            ips = r["values"] + r6["values"]
            return _record("bulk", h, "dns_resolve", {"A": r["values"], "AAAA": r6["values"]}, ips)
        if to_resolve:
            records = await asyncio.gather(*[one(h) for h in to_resolve])
            records = list(records)

    # keep out-of-scope hosts in output, unresolved
    for h in skipped:
        records.append(_record("bulk", h, "dns_resolve", {}, [],
                               status="not_enumerated_out_of_scope"))

    _maybe_record_session("finding", f"dns_resolve: {len(to_resolve)} resolved, "
                          f"{len(skipped)} skipped (out of scope)",
                          {"tool": "dns_resolve", "resolved": len(to_resolve)})

    out = {
        "status": "ran",
        "tool_used": tool_used,
        "count": len(records),
        "resolved_count": len(to_resolve),
        "skipped_out_of_scope": len(skipped),
        "hosts": records,
        "timestamp": _now(),
    }
    return _final("dns_resolve", (norm[0] if norm else "bulk"),
                  {"count": len(norm)}, out, attach_to, observe, parent_run_id)


async def _dnsx_bulk(hosts: list[str], timeout: int) -> list[dict]:
    cfg = get_config()
    infile = cfg.output_dir / f"dnsx-in-{uuid.uuid4().hex[:8]}.txt"
    infile.write_text("\n".join(hosts))
    try:
        cmd = ["dnsx", "-l", str(infile), "-a", "-aaaa", "-cname", "-resp",
               "-json", "-silent", *_rate_flag("dnsx")]
        r = await run_command(cmd, timeout=timeout, enforce_scope=False)
    finally:
        try:
            infile.unlink()
        except OSError:
            pass
    records = []
    for line in r.get("stdout", "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        host = _norm(obj.get("host", ""))
        a = obj.get("a", []) or []
        aaaa = obj.get("aaaa", []) or []
        cname = obj.get("cname", []) or []
        drec = {}
        if a:
            drec["A"] = a
        if aaaa:
            drec["AAAA"] = aaaa
        if cname:
            drec["CNAME"] = cname
        records.append(_record("bulk", host, "dnsx", drec, a + aaaa))
    return records


# ---- 4. dns_zone_transfer (explicit) ----


async def dns_zone_transfer(domain: str, nameserver: Optional[str] = None,
                            port: int = 53, timeout: int = 30,
                            attach_to: Optional[str] = None, observe: bool = False,
                            parent_run_id: Optional[str] = None) -> dict:
    """Explicit AXFR test. Tries each authoritative NS (or a given one). A
    successful transfer is a finding; extracted hosts are scope-tagged and
    CNAME destinations are never auto-authorized."""
    domain = _norm(domain)
    gate = _scope_gate(domain)
    if gate:
        return _final("dns_zone_transfer", domain, {"nameserver": nameserver, "port": port},
                      gate, attach_to, observe, parent_run_id)

    # determine nameservers to try
    if nameserver:
        nameservers = [nameserver]
    else:
        ns_res = await _dig_short(domain, "NS", timeout=timeout)
        nameservers = [n.rstrip(".") for n in ns_res.get("values", [])]
    if not nameservers:
        return _final("dns_zone_transfer", domain, {"nameserver": nameserver, "port": port},
                      {"status": "ran", "domain": domain, "transferred": False,
                       "nameservers_tried": [], "reason": "no nameservers found",
                       "records": [], "timestamp": _now()}, attach_to, observe, parent_run_id)

    attempts = []
    all_records: dict[str, dict] = {}
    transferred = False
    tool_used = None

    resolution = depman.resolve("dig")
    for ns in nameservers:
        if resolution.tool_to_use == "dig":
            cmd = ["dig", "+tcp", "+noall", "+answer", f"+time={max(1, timeout // 2)}",
                   "+tries=1", f"@{ns}"]
            if port != 53:
                cmd += ["-p", str(port)]
            cmd += ["axfr", domain]
            tool_used = "dig"
        else:  # host fallback
            cmd = ["host", "-W", str(timeout), "-t", "axfr", domain, ns]
            tool_used = resolution.tool_to_use
        r = await run_command(cmd, timeout=timeout, enforce_scope=False)
        ok = not r.get("denied") and r.get("returncode") == 0
        parsed = _parse_axfr(r.get("stdout", "")) if ok else []
        succeeded = len(parsed) > 1  # more than the leading SOA => real transfer
        attempts.append({"nameserver": ns, "succeeded": succeeded,
                         "records_found": len(parsed),
                         "denied": r.get("denied", False)})
        if succeeded:
            transferred = True
            for host, rrtype, value in parsed:
                h = _norm(host)
                entry = all_records.setdefault(h, {"host": h, "records": {}})
                entry["records"].setdefault(rrtype, []).append(value)

    # build scope-tagged records
    records = []
    for h, entry in sorted(all_records.items()):
        drec = entry["records"]
        ips = drec.get("A", []) + drec.get("AAAA", [])
        records.append(_record(domain, h, "axfr", drec, ips))

    if transferred:
        _maybe_record_session("finding",
                              f"ZONE TRANSFER (AXFR) succeeded for {domain} "
                              f"— {len(records)} records exposed",
                              {"tool": "dns_zone_transfer", "domain": domain,
                               "severity": "high", "record_count": len(records)})

    out = {
        "status": "ran",
        "tool_used": tool_used,
        "domain": domain,
        "transferred": transferred,
        "nameservers_tried": attempts,
        "count": len(records),
        "records": records,
        "timestamp": _now(),
    }
    return _final("dns_zone_transfer", domain, {"nameserver": nameserver, "port": port},
                  out, attach_to, observe, parent_run_id)


def _parse_axfr(text: str) -> list[tuple[str, str, str]]:
    """Parse `dig axfr` answer lines into (name, rrtype, value) tuples."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        name, _ttl, _cls, rrtype = parts[0], parts[1], parts[2], parts[3]
        value = " ".join(parts[4:])
        out.append((name.rstrip("."), rrtype, value.rstrip(".")))
    return out
