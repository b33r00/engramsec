"""snmp_enum — SNMP version identification, access check with EXPLICITLY
SUPPLIED community strings / v3 credentials, system info, interface inventory,
read-only MIB walks (net-snmp snmpget / snmpwalk).

Hard rules:
  * No community-string guessing or brute forcing: without a supplied community
    (or v3 user) only SNMPv3 engine discovery runs (an RFC 3414 USM discovery
    request carries no credential; the agent answers with a report PDU).
  * GET / GETNEXT only — never SET.
  * Communities and v3 passphrases are registered as secrets: they are redacted
    from command evidence, traces, capsules and the activity log.
"""
from __future__ import annotations

import re
from typing import Optional

from tools.services import core

SYSTEM_OIDS = {"sysDescr": "1.3.6.1.2.1.1.1.0", "sysObjectID": "1.3.6.1.2.1.1.2.0",
               "sysUpTime": "1.3.6.1.2.1.1.3.0", "sysContact": "1.3.6.1.2.1.1.4.0",
               "sysName": "1.3.6.1.2.1.1.5.0", "sysLocation": "1.3.6.1.2.1.1.6.0"}
WALKS = {"standard": ["1.3.6.1.2.1.1", "1.3.6.1.2.1.2.2.1", "1.3.6.1.2.1.4.20.1"],
         "full": ["1.3.6.1.2.1"]}
_LINE = re.compile(r"^(\S+)\s+=\s+(?:([\w\- ]+):\s*)?(.*)$")
_IF_COLS = {"1": "index", "2": "descr", "3": "type", "4": "mtu", "5": "speed", "6": "mac",
            "7": "admin_status", "8": "oper_status"}


def _auth_args(version: str, community: Optional[str], v3: dict) -> list[str]:
    if version in ("1", "2c"):
        return ["-v", version, "-c", community]
    a = ["-v3", "-l", v3["level"], "-u", v3["user"]]
    if v3["level"] in ("authNoPriv", "authPriv"):
        a += ["-a", v3["auth_proto"], "-A", v3["auth_pass"]]
    if v3["level"] == "authPriv":
        a += ["-x", v3["priv_proto"], "-X", v3["priv_pass"]]
    return a


def _addr(host: str, port: int) -> str:
    return f"udp:{host}:{port}" if ":" not in host else f"udp6:[{host}]:{port}"


def parse_lines(text: str) -> list[dict]:
    out = []
    for ln in text.splitlines():
        m = _LINE.match(ln.strip())
        if m and not ln.startswith(("Timeout", "No Response")):
            out.append({"oid": m.group(1), "type": (m.group(2) or "").strip() or None,
                        "value": m.group(3).strip().strip('"')})
    return out


def interfaces(rows: list[dict]) -> list[dict]:
    ifs: dict = {}
    for r in rows:
        m = re.search(r"(?:ifEntry|1\.3\.6\.1\.2\.1\.2\.2\.1)\.(\d+)\.(\d+)$", r["oid"]) or \
            re.search(r"if(Index|Descr|Type|Mtu|Speed|PhysAddress|AdminStatus|OperStatus)\.(\d+)$", r["oid"])
        if not m:
            continue
        col, idx = m.group(1), m.group(2)
        name = _IF_COLS.get(col) or {"Index": "index", "Descr": "descr", "Type": "type", "Mtu": "mtu",
                                     "Speed": "speed", "PhysAddress": "mac", "AdminStatus": "admin_status",
                                     "OperStatus": "oper_status"}.get(col)
        if name:
            ifs.setdefault(idx, {"index": idx})[name] = r["value"]
    return [ifs[k] for k in sorted(ifs, key=lambda x: int(x))]


async def snmp_enum(host: str, port: int = 161, community: Optional[str] = None, version: Optional[str] = None,
                    v3_user: Optional[str] = None, v3_auth_proto: str = "SHA", v3_auth_pass: Optional[str] = None,
                    v3_priv_proto: str = "AES", v3_priv_pass: Optional[str] = None,
                    walk: str = "standard", max_rows: int = 2000, timeout: int = 60,
                    observe: bool = True, attach_to: Optional[str] = None,
                    force: bool = False, max_age: Optional[int] = None,
                   parent_run_id: Optional[str] = None) -> dict:
    """SNMP (UDP): v3 engine discovery (no credentials); with an EXPLICITLY
    SUPPLIED community: v1/v2c version identification + access check; with
    v3_user (+ auth/priv passphrases): v3 access check. Then system info,
    interface inventory and read-only walks (walk='standard'|'full'|'none').
    Never guesses communities, never SETs."""
    tool = "snmp_enum"
    secrets = [x for x in (community, v3_auth_pass, v3_priv_pass) if x]
    import evidence
    for sec in secrets:
        evidence.register_secret(sec)
    args = {"port": port, "community_supplied": bool(community), "v3_user": v3_user, "walk": walk,
            "version": version}
    reason = await core.gate(host, port, tool, protocol="udp")
    if reason:
        return core.denied(tool, host, port, args, reason, parent_run_id)
    hit = core.reuse(tool, host, port, "udp", args, secrets=(community, v3_auth_pass, v3_priv_pass),
                     force=force, max_age=max_age, parent_run_id=parent_run_id)
    if hit:  # Step 4: equivalent earlier result reused (scope re-validated above)
        return hit
    if not core.available("snmpget"):
        return core.unavailable(tool, host, port, args, core.missing_note("snmpget") +
                                " (net-snmp utilities required)", parent_run_id)
    target = f"{host}:{port}"
    addr = _addr(host, port)
    ev, obs, notes = [], [], []

    async def get(auth: list[str], oids: list[str]) -> dict:
        r = await core.run_external(tool, ["snmpget", "-t", "2", "-r", "1", *auth, addr, *oids],
                                    target=host, port=port, protocol="udp", timeout=timeout, secrets=secrets)
        ev.append(core.store_command(tool, target, r))
        return r

    # v3 engine discovery (credential-less USM discovery)
    r3 = await core.run_external(tool, ["snmpget", "-t", "2", "-r", "1", "-v3", "-l", "noAuthNoPriv",
                                        "-u", "discovery", addr, SYSTEM_OIDS["sysDescr"]],
                                 target=host, port=port, protocol="udp", timeout=timeout, secrets=secrets)
    ev.append(core.store_command(tool, target, r3))
    blob3 = (r3.get("stdout", "") + r3.get("stderr", "")).lower()
    v3_supported = any(x in blob3 for x in ("unknown user name", "unknownusername", "authorizationerror",
                                            "unsupported security level", "usmstats"))
    versions = {"3": v3_supported}

    access, auth_used = {}, None
    if community:
        vers = [version] if version in ("1", "2c") else ["1", "2c"]
        for v in vers:
            r = await get(_auth_args(v, community, {}), [SYSTEM_OIDS["sysDescr"]])
            ok = r.get("returncode") == 0 and bool(parse_lines(r.get("stdout", "")))
            access[f"v{v}"] = ok
            versions[v] = ok
            if ok and auth_used is None or (ok and v == "2c"):
                auth_used = _auth_args(v, community, {})
    if v3_user:
        level = "authPriv" if v3_priv_pass else ("authNoPriv" if v3_auth_pass else "noAuthNoPriv")
        v3 = {"level": level, "user": v3_user, "auth_proto": v3_auth_proto, "auth_pass": v3_auth_pass,
              "priv_proto": v3_priv_proto, "priv_pass": v3_priv_pass}
        r = await get(_auth_args("3", None, v3), [SYSTEM_OIDS["sysDescr"]])
        ok = r.get("returncode") == 0 and bool(parse_lines(r.get("stdout", "")))
        access["v3"] = ok
        if ok:
            versions["3"] = True
            auth_used = _auth_args("3", None, v3)

    system, rows, ifs = {}, [], []
    if auth_used:
        r = await get(auth_used, list(SYSTEM_OIDS.values()))
        vals = parse_lines(r.get("stdout", ""))
        names = list(SYSTEM_OIDS)
        for i, v in enumerate(vals[:len(names)]):
            system[names[i]] = v["value"]
        for base in WALKS.get(walk, []):
            if not core.available("snmpwalk"):
                notes.append(core.missing_note("snmpwalk"))
                break
            w = await core.run_external(tool, ["snmpwalk", "-t", "2", "-r", "1", *auth_used, addr, base],
                                        target=host, port=port, protocol="udp", timeout=timeout, secrets=secrets)
            ev.append(core.store_command(tool, target, w))
            rows += parse_lines(w.get("stdout", ""))
            if len(rows) >= max_rows:
                notes.append(f"walk truncated at {max_rows} rows (full output in evidence)")
                break
        ifs = interfaces(rows)
    elif not community and not v3_user:
        notes.append("No community string / v3 user supplied: only SNMPv3 engine discovery was performed. "
                     "Community strings are never guessed — supply an authorized one to enumerate.")

    if community and any(access.get(k) for k in ("v1", "v2c")):
        vs = [k for k in ("v1", "v2c") if access.get(k)]
        obs.append({"title": f"SNMP {target}: supplied community grants read access ({'/'.join(vs)})",
                    "dedup_key": f"snmp|{host}|{port}|community-read", "lead_priority": "high",
                    "notes": "SNMPv1/v2c communities travel in cleartext. Write access was NOT tested (no SET)."})
    if versions.get("1"):
        obs.append({"title": f"SNMP {target} accepts SNMPv1", "dedup_key": f"snmp|{host}|{port}|v1",
                    "lead_priority": "low"})
    if system.get("sysDescr"):
        obs.append({"title": f"SNMP {target} discloses system description: {system['sysDescr'][:120]}",
                    "dedup_key": f"snmp|{host}|{port}|sysdescr", "lead_priority": "low", "severity": "info"})
    summary = {"versions": versions, "access": access, "sysName": system.get("sysName"),
               "interfaces": len(ifs), "rows": len(rows)}
    out = {"status": "ran", "target": target, "proto": "udp", "versions": versions, "access": access,
           "system": system, "interfaces": ifs[:50], "interfaces_total": len(ifs),
           "mib_rows": len(rows), "mib_sample": rows[:40], "walk": walk if auth_used else None,
           "dependency_notes": notes, "summary": summary, "result": core.native_result(True)}
    return core.finalize(tool, host, port, "udp", args, out, evidence_refs=ev, observations=obs,
                         product="SNMP", version="v" + "/".join(k for k, v in versions.items() if v) if any(
                             versions.values()) else None,
                         banner=system.get("sysDescr"), service_name="snmp", observe=observe,
                         attach_to=attach_to, parent_run_id=parent_run_id)
