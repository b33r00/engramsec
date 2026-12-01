"""rdp_enum — RDP discovery, security protocols, NLA, certificate metadata.

Native: X.224 Connection Requests with an RDP Negotiation Request
([MS-RDPBCGR] 2.2.1.1) for different requestedProtocols values; the server's
Negotiation Response / Failure tells which security layers it accepts. For
TLS-capable servers the TLS handshake yields the certificate. No credentials,
no CredSSP/NTLM exchange (optionally: approved nmap rdp-ntlm-info).
"""
from __future__ import annotations

import ssl
import struct
from typing import Optional

from tools.services import core

PROTO = {0: "RDP (standard security)", 1: "TLS", 2: "CredSSP (NLA)", 4: "RDSTLS", 8: "CredSSP EX (NLA)"}
FAILURES = {1: "SSL_REQUIRED_BY_SERVER", 2: "SSL_NOT_ALLOWED_BY_SERVER", 3: "SSL_CERT_NOT_ON_SERVER",
            4: "INCONSISTENT_FLAGS", 5: "HYBRID_REQUIRED_BY_SERVER", 6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER"}
RSP_FLAGS = {0x01: "EXTENDED_CLIENT_DATA_SUPPORTED", 0x02: "DYNVC_GFX_PROTOCOL_SUPPORTED",
             0x08: "RESTRICTED_ADMIN_MODE_SUPPORTED", 0x10: "REDIRECTED_AUTHENTICATION_MODE_SUPPORTED"}


def connection_request(requested: int) -> bytes:
    cookie = b"Cookie: mstshash=ctfrecon\r\n"
    neg = struct.pack("<BBHI", 0x01, 0x00, 8, requested)
    body = bytes([0xE0, 0, 0, 0, 0, 0]) + cookie + neg
    x224 = bytes([len(body)]) + body
    return struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224


def parse_confirm(data: bytes) -> dict:
    if len(data) < 11 or data[0] != 3:
        return {"rdp": False, "raw_len": len(data)}
    li = data[4]
    if data[5] & 0xF0 != 0xD0:
        return {"rdp": False, "x224_code": hex(data[5])}
    out = {"rdp": True}
    neg = data[11:11 + 8] if li >= 14 and len(data) >= 19 else b""
    if len(neg) == 8:
        typ, flags, _ln, val = struct.unpack("<BBHI", neg)
        if typ == 0x02:
            out.update({"selected": val, "selected_name": PROTO.get(val, hex(val)),
                        "flags": [n for b, n in RSP_FLAGS.items() if flags & b]})
        elif typ == 0x03:
            out.update({"failure": val, "failure_name": FAILURES.get(val, hex(val))})
    else:
        out.update({"selected": 0, "selected_name": PROTO[0], "legacy_no_negotiation": True})
    return out


def _negotiate(host, port, timeout, requested: int, grab_cert: bool) -> dict:
    s = core.tcp_connect(host, port, timeout)
    try:
        data = b""
        try:
            s.sendall(connection_request(requested))
            while len(data) < 4:
                chunk = s.recv(1024)
                if not chunk:
                    break
                data += chunk
            if len(data) >= 4 and data[0] == 3:
                total = struct.unpack(">H", data[2:4])[0]
                while len(data) < total:
                    chunk = s.recv(1024)
                    if not chunk:
                        break
                    data += chunk
        except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError) as e:
            # connected, but the peer rejected/dropped an X.224 request: not RDP
            return {"requested": requested, "rdp": False, "error": type(e).__name__, "raw_len": len(data)}
        res = {"requested": requested, **parse_confirm(data)}
        if grab_cert and res.get("selected") in (1, 2, 8):
            try:
                ts = core.insecure_tls_context().wrap_socket(s, server_hostname=None)
                res["cert"] = core.cert_meta(ts.getpeercert(binary_form=True), ts.version(), ts.cipher())
                ts.close()
            except (ssl.SSLError, OSError) as e:
                res["tls_error"] = str(e)[:200]
        return res
    finally:
        try:
            s.close()
        except OSError:
            pass


async def rdp_enum(host: str, port: int = 3389, use_nmap: bool = False, timeout: int = 15,
                   observe: bool = True, attach_to: Optional[str] = None,
                   force: bool = False, max_age: Optional[int] = None,
                   parent_run_id: Optional[str] = None) -> dict:
    """RDP: is it RDP, which security protocols are accepted (standard RDP
    security / TLS / CredSSP), whether NLA is available and REQUIRED, server
    negotiation flags, and TLS certificate metadata. use_nmap adds the approved
    rdp-enum-encryption and rdp-ntlm-info scripts."""
    tool = "rdp_enum"
    args = {"port": port, "nmap": use_nmap}
    reason = await core.gate(host, port, tool)
    if reason:
        return core.denied(tool, host, port, args, reason, parent_run_id)
    hit = core.reuse(tool, host, port, "tcp", args, secrets=(),
                     force=force, max_age=max_age, parent_run_id=parent_run_id)
    if hit:  # Step 4: equivalent earlier result reused (scope re-validated above)
        return hit
    target = f"{host}:{port}"
    probes = {}
    try:
        probes["all"] = await core.native(_negotiate, host, port, timeout, 0x0B, True)       # TLS|NLA|NLA-EX
        if probes["all"].get("rdp"):
            probes["standard"] = await core.native(_negotiate, host, port, timeout, 0x00, False)
            probes["tls_only"] = await core.native(_negotiate, host, port, timeout, 0x01, False)
    except OSError as e:
        out = {"status": "ran", "target": target, "reachable": False, "error": f"{type(e).__name__}: {e}",
               "result": core.native_result(False, str(e))}
        return core.finalize(tool, host, port, "tcp", args, out, observe=False, parent_run_id=parent_run_id)
    ev = [core.store_probe(tool, target, probes)]
    a = probes["all"]
    if not a.get("rdp"):
        out = {"status": "ran", "target": target, "reachable": True, "is_rdp": False,
               "summary": {"is_rdp": False}, "result": core.native_result(True)}
        return core.finalize(tool, host, port, "tcp", args, out, evidence_refs=ev, observe=False,
                             parent_run_id=parent_run_id)
    std, tls_only = probes.get("standard", {}), probes.get("tls_only", {})
    nla_available = a.get("selected") in (2, 8)
    standard_allowed = std.get("rdp") and std.get("selected") == 0 and "failure" not in std
    tls_without_nla = tls_only.get("selected") == 1
    nla_required = nla_available and not standard_allowed and not tls_without_nla
    accepted = sorted({PROTO.get(p["selected"]) for p in (a, std, tls_only) if p.get("selected") is not None})

    nmap_info = None
    notes = []
    if use_nmap:
        if core.available("nmap"):
            r = await core.run_external(tool, core.nmap_cmd(host, port, ["rdp-enum-encryption", "rdp-ntlm-info"]),
                                        target=host, port=port, protocol="tcp", timeout=120)
            ev.append(core.store_command(tool, target, r))
            nmap_info = {"returncode": r.get("returncode"),
                         "script_output": "\n".join(ln for ln in r.get("stdout", "").splitlines()
                                                    if ln.startswith("|"))[:3000]}
        else:
            notes.append(core.missing_note("nmap"))
    obs = []
    if not nla_required:
        obs.append({"title": f"RDP {target} does not require NLA "
                             f"({'standard RDP security' if standard_allowed else 'TLS without CredSSP'} accepted)",
                    "dedup_key": f"rdp|{host}|{port}|nla-not-required", "lead_priority": "medium",
                    "notes": "The login screen is reachable before authentication."})
    if standard_allowed:
        obs.append({"title": f"RDP {target} accepts legacy standard RDP security (no TLS)",
                    "dedup_key": f"rdp|{host}|{port}|standard-security", "lead_priority": "medium"})
    obs += core.cert_observations(a.get("cert"), host, port, "RDP")
    summary = {"is_rdp": True, "accepted_protocols": accepted, "nla_available": nla_available,
               "nla_required": nla_required, "standard_rdp_security": bool(standard_allowed),
               "certificate_subject": (a.get("cert") or {}).get("subject")}
    out = {"status": "ran", "target": target, "reachable": True, "is_rdp": True,
           "selected_protocol": a.get("selected_name"), "accepted_protocols": accepted,
           "nla": {"available": nla_available, "required": nla_required},
           "standard_rdp_security_allowed": bool(standard_allowed), "tls_without_nla": tls_without_nla,
           "server_flags": a.get("flags"),
           "negotiation": {k: {x: v.get(x) for x in ("selected_name", "failure_name")} for k, v in probes.items()},
           "certificate": a.get("cert"), "nmap": nmap_info, "dependency_notes": notes,
           "summary": summary, "result": core.native_result(True, requests=3)}
    return core.finalize(tool, host, port, "tcp", args, out, evidence_refs=ev, observations=obs,
                         product="RDP", service_name="ms-wbt-server", observe=observe, attach_to=attach_to,
                         parent_run_id=parent_run_id)
