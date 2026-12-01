"""Shared core for P7 service enumeration (one implementation, many tools).

Every enumerator (smb/ftp/snmp/ssh/smtp/ldap/rdp) uses these helpers so policy
lives in one place:

  * gate()            scope + CNAME boundary against the CURRENT config before
                      any packet is sent (fail-closed without bugbounty scope)
  * nmap_cmd()        builds an nmap command from APPROVED read-only NSE scripts
                      only (config.NMAP_APPROVED_SCRIPTS) — anything else raises
  * run_external()    runs a binary through tools.runner (central policy: scope,
                      intrusive markers) while holding a lease on the shared
                      engagement rate budget; supplied credentials are passed as
                      `secrets` so every recorded copy is redacted
  * native()          runs a blocking stdlib probe (ftplib/smtplib/socket) in a
                      thread, inside a central rate-limiter slot
  * cert_meta()       TLS certificate metadata (never the private side)
  * finalize()        upsert the service record, create/merge CANDIDATE P4
                      observations, emit ONE P5 trace event whose parent is the
                      originating Nmap scan run, record the enumeration on the
                      service, return a compact summary with evidence ids
"""
from __future__ import annotations

import asyncio
import hashlib
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import evidence
import service_inventory as si
import trace as tracemod
from config import get_config, nmap_script_violations
from dependency_manager import DependencyManager
from tools import webcore
from tools.runner import log_dependency_event, run_command
from tools.webcore import native_result  # noqa: F401  (re-exported for enumerators)

depman = DependencyManager()


class PolicyError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---- policy ----


async def gate(host: str, port: Optional[int] = None, tool: Optional[str] = None,
               protocol: str = "tcp") -> Optional[str]:
    """Scope (host + port + protocol, per-target forbidden tools, CTF name
    association) + CNAME boundary."""
    return await webcore.full_gate(host, None, tool, port, protocol=protocol)


def available(tool: str) -> bool:
    ok = depman.is_available(tool)
    log_dependency_event(tool, "already-available" if ok else "missing",
                         f"{tool} {'found' if ok else 'not found'} on PATH")
    return ok


def missing_note(tool: str) -> str:
    res = depman.resolve(tool, attempt_install=False)
    return f"{tool} not installed" + (f" (install: {res.install_hint})" if res.install_hint else "")


def nmap_cmd(host: str, port: int, scripts: list[str], script_args: Optional[list[str]] = None,
             udp: bool = False, version_detect: bool = False) -> list[str]:
    bad = nmap_script_violations(scripts, script_args)
    if bad:
        raise PolicyError(f"nmap scripts/args not on the approved read-only list: {bad}")
    cmd = ["nmap", "-Pn", "-n", "-p", str(port)]
    if udp:
        cmd.append("-sU")
    if version_detect:
        cmd.append("-sV")
    cmd += ["--script", ",".join(scripts)]
    if script_args:
        cmd += ["--script-args", ",".join(script_args)]
    return cmd + [host]


async def run_external(tool_label: str, cmd: list[str], target: str, timeout: int = 120,
                       secrets: Optional[list] = None, stdin_data: Optional[bytes] = None,
                       port: Optional[int] = None, protocol: Optional[str] = None,
                       env: Optional[dict] = None) -> dict:
    """Run through the central runner holding a shared rate-budget lease.
    nmap gets --max-rate from the lease. Returns the runner result."""
    import ratelimit
    try:
        async with webcore.external_rate(tool_label, timeout=timeout, target=target) as leased:
            if leased and cmd and cmd[0] == "nmap":
                cmd = cmd[:-1] + ["--max-rate", str(max(1, int(ratelimit.paced(leased)))), cmd[-1]]
            return await run_command(cmd, timeout=timeout, target=target, secrets=secrets,
                                     stdin_data=stdin_data, port=port, protocol=protocol, env=env)
    except ratelimit.RateBudgetBusy as e:
        return {"cmd": [evidence.redact_secrets(str(c)) for c in cmd], "returncode": None, "stdout": "",
                "stderr": "", "denied": True, "denied_reason": str(e)}


async def native(fn, *args, **kwargs):
    """Blocking stdlib probe in a worker thread, inside a central limiter slot."""
    async with webcore.LIMITER.slot():
        return await asyncio.to_thread(fn, *args, **kwargs)


def tcp_connect(host: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((host, int(port)), timeout=timeout)


def insecure_tls_context() -> ssl.SSLContext:
    """Enumeration only: we want the server's certificate whatever it is, and we
    never send secrets over a connection whose certificate we didn't inspect."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    return ctx


def cert_meta(der: Optional[bytes], tls_version: Optional[str] = None,
              cipher: Optional[tuple] = None) -> Optional[dict]:
    if not der:
        return None
    out = {"sha256": hashlib.sha256(der).hexdigest(), "tls_version": tls_version,
           "cipher": cipher[0] if cipher else None}
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID
        c = x509.load_der_x509_certificate(der)
        nb = c.not_valid_before_utc
        na = c.not_valid_after_utc
        now = datetime.now(timezone.utc)
        sans = []
        try:
            sans = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value \
                .get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass
        pk = c.public_key()
        out.update({
            "subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(),
            "self_signed": c.subject == c.issuer, "serial": hex(c.serial_number),
            "not_before": nb.isoformat(), "not_after": na.isoformat(),
            "expired": na < now, "not_yet_valid": nb > now,
            "days_left": (na - now).days, "san_dns": list(sans)[:20],
            "signature_hash": c.signature_hash_algorithm.name if c.signature_hash_algorithm else None,
            "public_key": f"{type(pk).__name__.replace('_', '')} {getattr(pk, 'key_size', '')}".strip(),
        })
    except Exception as e:  # noqa: BLE001 - malformed cert must not abort enumeration
        out["parse_error"] = f"{type(e).__name__}: {e}"
    return out


def cert_observations(meta: Optional[dict], host: str, port: int, svc: str) -> list[dict]:
    obs = []
    if not meta or meta.get("parse_error"):
        return obs
    if meta.get("expired"):
        obs.append({"title": f"{svc} certificate on {host}:{port} is expired ({meta['not_after'][:10]})",
                    "dedup_key": f"{svc}|{host}|{port}|cert-expired", "lead_priority": "low"})
    if meta.get("self_signed"):
        obs.append({"title": f"{svc} certificate on {host}:{port} is self-signed",
                    "dedup_key": f"{svc}|{host}|{port}|cert-selfsigned", "lead_priority": "low",
                    "severity": "info"})
    if meta.get("signature_hash") in ("md5", "sha1"):
        obs.append({"title": f"{svc} certificate on {host}:{port} uses {meta['signature_hash']} signature",
                    "dedup_key": f"{svc}|{host}|{port}|cert-weak-sig", "lead_priority": "low"})
    return obs


# ---- evidence ----


def store_command(tool: str, target: str, result: dict) -> Optional[str]:
    """Complete command output as immutable evidence (runner already redacted
    supplied credentials in cmd/stdout/stderr)."""
    if not result or result.get("denied") or "cmd" not in result:
        return None
    try:
        return evidence.store_evidence("command", tool, target, {
            "command": result.get("cmd"), "returncode": result.get("returncode"),
            "stdout": result.get("stdout", ""), "stderr": result.get("stderr", ""),
            "duration_s": result.get("duration_s"), "timed_out": result.get("timed_out")})["evidence_id"]
    except evidence.EvidenceError:
        return None


def store_probe(tool: str, target: str, transcript: dict) -> Optional[str]:
    """Native protocol transcript (sanitized: credentials never recorded)."""
    import json
    import redaction
    safe = redaction.deep_redact(json.loads(json.dumps(transcript, default=str)))  # structural: JSON stays valid
    try:
        return evidence.store_evidence("service_probe", tool, target, {"transcript": safe})["evidence_id"]
    except evidence.EvidenceError:
        return None


# ---- the shared tail ----


def origin_run(host: str, port: int, proto: str) -> Optional[str]:
    runs = (si.find(host, port, proto) or {}).get("source_runs") or []
    return runs[-1] if runs else None


def denied(tool: str, host: str, port: int, args: dict, reason: str,
           parent_run_id: Optional[str] = None, policy: str = "scope") -> dict:
    out = {"status": "denied", "target": f"{host}:{port}", "reason": reason, "policy": policy,
           "result": {"denied": True, "denied_reason": reason}}
    return tracemod.finalize_tool(tool, f"{host}:{port}", args, out, parent_run_id=parent_run_id)


def unavailable(tool: str, host: str, port: int, args: dict, message: str,
                parent_run_id: Optional[str] = None) -> dict:
    out = {"status": "unavailable", "target": f"{host}:{port}", "dependency_message": message, "result": None}
    return tracemod.finalize_tool(tool, f"{host}:{port}", args, out, parent_run_id=parent_run_id)


# ---- Step 4: shared reuse cache (scan_cache) ----

_SVC_BINS = {"smb_enum": ("smbclient", "rpcclient", "enum4linux-ng", "nmap"), "snmp_enum": ("snmpget", "snmpwalk"),
             "ssh_enum": ("ssh-keyscan", "ssh", "nmap"), "rdp_enum": ("nmap",), "ftp_enum": (), "smtp_enum": (),
             "ldap_enum": ()}
_PENDING: dict = {}


def reuse(tool: str, host: str, port: int, proto: str, args: dict, secrets: tuple = (), force: bool = False,
          max_age: Optional[int] = None, parent_run_id: Optional[str] = None) -> Optional[dict]:
    """Call AFTER the scope gate. Computes the run fingerprint (kept for the
    store step in finalize) and, unless force=True, returns the response of an
    equivalent, still-valid earlier run instead of probing again."""
    import scan_cache
    fp, comp = scan_cache.fingerprint(tool, f"{host}:{port}", args, proto=proto, port=int(port),
                                      binaries=_SVC_BINS.get(tool, ()), secrets=tuple(x for x in secrets if x))
    _PENDING[(tool, host, int(port), proto)] = (fp, comp)
    if force:
        return None
    e = scan_cache.lookup(fp, tool, max_age=max_age, cache="service")
    if not e:
        return None
    out = scan_cache.hit_response(e, tool, f"{host}:{port}", parent_run_id)
    out["service_id"] = si.resolve_id(host, proto, port)
    return out


def finalize(tool: str, host: str, port: int, proto: str, args: dict, out: dict, *,
             evidence_refs: Optional[list] = None, observations: Optional[list] = None,
             product: Optional[str] = None, version: Optional[str] = None, banner: Optional[str] = None,
             service_name: Optional[str] = None, observe: bool = True, attach_to: Optional[str] = None,
             parent_run_id: Optional[str] = None) -> dict:
    target = f"{host}:{port}"
    ev_refs = [e for e in (evidence_refs or []) if e]
    # 1. service record (exists even when no nmap scan preceded the enumeration)
    si.upsert(host, port, proto, "open", name=service_name, product=product, version=version,
              banner=banner, source_tool=tool, evidence_id=ev_refs[0] if ev_refs else None)
    parent = parent_run_id or origin_run(host, port, proto)
    # 2. candidate observations (never verified automatically)
    fids: list[str] = []
    if observe and out.get("status") == "ran":
        for ob in observations or []:
            try:
                f = evidence.add_finding(
                    ob["title"], target, tool=tool, severity=ob.get("severity", "unknown"),
                    lead_priority=ob.get("lead_priority", "low"), verification_status="candidate",
                    dedup_key=ob["dedup_key"], evidence_ids=[e for e in (ob.get("evidence_ids") or ev_refs) if e],
                    notes=evidence.sanitize_text(ob.get("notes", "")), engagement=None, trace_op=False)
                if f["finding_id"] not in fids:
                    fids.append(f["finding_id"])
            except evidence.EvidenceError:
                break
    if attach_to and ev_refs and out.get("status") == "ran":
        try:
            evidence.update_finding(attach_to, add_evidence_ids=ev_refs, trace_op=False)
            fids.append(attach_to)
        except evidence.EvidenceError as e:
            out["attach_error"] = str(e)
    # 3. one trace event, child of the originating nmap scan
    out = tracemod.finalize_tool(tool, target, args, out, parent_run_id=parent,
                                 extra_evidence_refs=ev_refs, extra_finding_refs=fids)
    # 4. enumeration recorded on the service
    si.record_enumeration(host, port, proto, tool, out.get("run_id"), out.get("summary") or {},
                          ev_refs, fids)
    rec = si.find(host, port, proto)
    out["service_id"] = rec["service_id"] if rec else None
    out["originating_scan_run"] = parent
    if ev_refs:
        out["evidence_refs"] = ev_refs
    if fids:
        out["observation_ids"] = fids
    pend = _PENDING.pop((tool, host, int(port), proto), None)
    try:
        import scan_cache
        if pend and out.get("run_id") and scan_cache.is_complete(out):
            scan_cache.store(pend[0], pend[1], tool, f"{host}:{port}", out["run_id"], ev_refs,
                             {k: v for k, v in out.items() if k not in ("result", "run_id", "output_flags")})
    except Exception:  # noqa: BLE001 - caching never breaks a tool
        pass
    return out


def nmap_script_blocks(text: str) -> dict[str, list[str]]:
    """Split nmap normal output into {script_name: [content lines]} with the
    '|', '|_' prefixes removed (indentation kept)."""
    import re
    blocks: dict[str, list[str]] = {}
    cur = None
    for ln in (text or "").splitlines():
        if not ln.startswith("|"):
            cur = None
            continue
        body = ln[2:] if ln.startswith("|_") else ln[1:]
        m = re.match(r"^\s?([a-z0-9][\w.\-]+):\s*(.*)$", body) if body[:2] != "  " else None
        if m and (ln.startswith("| ") or ln.startswith("|_")) and not body.startswith("   "):
            cur = m.group(1)
            blocks[cur] = [m.group(2)] if m.group(2) else []
            continue
        if cur:
            blocks[cur].append(body.rstrip())
    return blocks


def empty_smb_conf() -> Optional[str]:
    """smbclient/rpcclient refuse to start without a config file on hosts that
    have no /etc/samba/smb.conf — give them an empty one."""
    if Path("/etc/samba/smb.conf").exists():
        return None
    p = Path(get_config().output_dir).resolve() / "smb-client-empty.conf"
    p.parent.mkdir(parents=True, exist_ok=True)
    if not p.exists():
        p.write_text("[global]\n")
    return str(p)
