"""smb_enum — SMB dialects/version, shares, anonymous access, domain/workgroup,
read-only permission inspection, signing, accessible resource inventory.

Tools (all read-only):
  * smbclient -L  (share list) and `smbclient //host/share -c ls` (READ probe:
    root directory listing only; WRITE is never tested — that would alter state)
  * rpcclient srvinfo / lsaquery / enumdomains / querydominfo (null session or
    supplied credentials)
  * nmap with APPROVED scripts only: smb-protocols, smb2-security-mode,
    smb-security-mode, smb-os-discovery, smb2-capabilities
  * enum4linux-ng (optional) with -A (no RID cycling, no brute force)
Supplied credentials are written to a 0600 authfile (-A) — never on argv — and
registered as secrets for redaction.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Optional

from tools.services import core

NMAP_SCRIPTS = ["smb-protocols", "smb2-security-mode", "smb-security-mode", "smb-os-discovery",
                "smb2-capabilities"]
_SKIP_SHARES = {"IPC$", "print$"}


def _conf_args() -> list[str]:
    c = core.empty_smb_conf()
    return ["-s", c] if c else []


def _auth(username, password, domain, workdir: Path) -> tuple[list[str], Optional[str]]:
    if not username:
        return ["-U", "", "-N"], None
    f = workdir / "auth"
    f.write_text(f"username={username}\npassword={password or ''}\n" + (f"domain={domain}\n" if domain else ""))
    os.chmod(f, 0o600)
    return ["-A", str(f)], str(f)


def parse_share_list(text: str) -> dict:
    shares, workgroups = [], []
    for ln in text.splitlines():
        parts = ln.split("|")
        if len(parts) >= 2 and parts[0] in ("Disk", "IPC", "Printer"):
            shares.append({"name": parts[1], "type": parts[0], "comment": parts[2] if len(parts) > 2 else ""})
        elif len(parts) >= 2 and parts[0] == "Workgroup":
            workgroups.append({"workgroup": parts[1], "master": parts[2] if len(parts) > 2 else ""})
    return {"shares": shares, "workgroups": workgroups}


def parse_ls(text: str, limit: int = 50) -> list[dict]:
    out = []
    for ln in text.splitlines():
        m = re.match(r"^\s{2}(.+?)\s+([ADHSRNV]*)\s+(\d+)\s+\w{3}\s+\w{3}\s+\d+\s+[\d:]+\s+\d{4}$", ln)
        if m and m.group(1) not in (".", ".."):
            out.append({"name": m.group(1).strip(), "attrs": m.group(2), "size": int(m.group(3)),
                        "dir": "D" in m.group(2)})
            if len(out) >= limit:
                break
    return out


def parse_rpc(text: str) -> dict:
    info: dict = {}
    for key, rx in (("domain_name", r"Domain Name:\s*(\S+)"), ("domain_sid", r"Domain Sid:\s*(.+)"),
                    ("os_version", r"os version\s*:\s*(\S+)"), ("server_type", r"server type\s*:\s*(\S+)"),
                    ("platform_id", r"platform_id\s*:\s*(\S+)")):
        m = re.search(rx, text)
        if m:
            info[key] = m.group(1).strip()
    m = re.search(r"^\s+(\S+)\s+(Wk.*)$", text, re.M)
    if m:
        info["server_name"] = m.group(1)
        info["server_comment"] = m.group(2)
    info["domains"] = re.findall(r"name:\[([^\]]+)\] idx", text)
    return info


def parse_nmap_smb(text: str) -> dict:
    b = core.nmap_script_blocks(text)
    out: dict = {}
    if "smb-protocols" in b:
        lines = [ln.strip() for ln in b["smb-protocols"]]
        if "dialects:" in lines:
            out["dialects"] = [ln for ln in lines[lines.index("dialects:") + 1:] if ln]
            out["smbv1"] = any("SMBv1" in d or "NT LM 0.12" in d for d in out["dialects"])
    if "smb2-security-mode" in b:
        modes = [ln.strip() for ln in b["smb2-security-mode"] if ln.strip() and not ln.strip().endswith(":")]
        if modes:
            out["smb2_signing"] = modes[0]
            out["signing_required"] = "required" in modes[0] and "not required" not in modes[0]
    for name in ("smb-security-mode", "smb-os-discovery"):
        kv = {}
        for ln in b.get(name, []):
            m = re.match(r"^\s*([\w \-]+):\s*(.+)$", ln)
            if m:
                kv[m.group(1).strip()] = m.group(2).strip()
        if kv.get("ERROR"):
            out.setdefault("script_errors", {})[name] = kv.pop("ERROR")
        if kv:
            out["security_mode" if name == "smb-security-mode" else "os_discovery"] = kv
    sm = out.get("security_mode") or {}
    if sm.get("message_signing"):
        out["smb1_message_signing"] = sm["message_signing"]
    if sm.get("account_used"):
        out["account_used"] = sm["account_used"]
    caps = b.get("smb2-capabilities")
    if caps:
        out["smb2_dialects"] = [ln.strip().rstrip(":") for ln in caps if re.match(r"^\s+[\d.]+:$", ln)]
    return out


async def smb_enum(host: str, port: int = 445, username: Optional[str] = None, password: Optional[str] = None,
                   domain: Optional[str] = None, check_shares: bool = True, max_shares: int = 25,
                   use_nmap: bool = True, use_enum4linux: bool = True, timeout: int = 90,
                   observe: bool = True, attach_to: Optional[str] = None,
                   force: bool = False, max_age: Optional[int] = None,
                   parent_run_id: Optional[str] = None) -> dict:
    """SMB: dialects (SMBv1?), signing configuration, OS/domain/workgroup,
    share list, per-share READ access (root listing only; write never tested),
    null-session RPC info. Anonymous unless username/password are explicitly
    supplied (sent via a 0600 authfile, redacted everywhere)."""
    tool = "smb_enum"
    secrets = [x for x in (password,) if x]
    import evidence
    for sec in secrets:
        evidence.register_secret(sec)
    args = {"port": port, "username": username, "domain": domain, "check_shares": check_shares,
            "nmap": use_nmap}
    reason = await core.gate(host, port, tool)
    if reason:
        return core.denied(tool, host, port, args, reason, parent_run_id)
    hit = core.reuse(tool, host, port, "tcp", args, secrets=(password,),
                     force=force, max_age=max_age, parent_run_id=parent_run_id)
    if hit:  # Step 4: equivalent earlier result reused (scope re-validated above)
        return hit
    target = f"{host}:{port}"
    if not core.available("smbclient") and not core.available("rpcclient") and not core.available("nmap"):
        return core.unavailable(tool, host, port, args, "; ".join(core.missing_note(t) for t in
                                                                  ("smbclient", "rpcclient", "nmap")), parent_run_id)
    ev, notes, obs = [], [], []
    tmp = Path(tempfile.mkdtemp(prefix="smbenum-", dir=str(Path(core.get_config().output_dir).resolve())))
    try:
        auth, authfile = _auth(username, password, domain, tmp)
        conf = _conf_args()
        mode = "credentialed" if username else "anonymous"

        listing = {"shares": [], "workgroups": []}
        list_ok = False
        if core.available("smbclient"):
            r = await core.run_external(tool, ["smbclient", *conf, "-L", f"//{host}", "-p", str(port), "-g",
                                               *auth], target=host, port=port, protocol="tcp", timeout=timeout, secrets=secrets)
            ev.append(core.store_command(tool, target, r))
            listing = parse_share_list(r.get("stdout", ""))
            list_ok = bool(listing["shares"])
            if not list_ok:
                m = re.search(r"NT_STATUS_\w+", r.get("stdout", "") + r.get("stderr", ""))
                listing["error"] = m.group(0) if m else (r.get("stderr", "") or "")[:200]
        else:
            notes.append(core.missing_note("smbclient"))

        share_access = []
        if check_shares and core.available("smbclient"):
            for sh in [s for s in listing["shares"] if s["type"] == "Disk" and s["name"] not in _SKIP_SHARES][:max_shares]:
                r = await core.run_external(tool, ["smbclient", *conf, f"//{host}/{sh['name']}", "-p", str(port),
                                                   *auth, "-c", "ls"], target=host, port=port, protocol="tcp", timeout=timeout,
                                            secrets=secrets)
                eid = core.store_command(tool, target, r)
                ev.append(eid)
                blob = r.get("stdout", "") + r.get("stderr", "")
                err = re.search(r"NT_STATUS_\w+", blob)
                entries = parse_ls(r.get("stdout", ""))
                readable = r.get("returncode") == 0 and not err
                share_access.append({"share": sh["name"], "read": readable,
                                     "error": err.group(0) if err and not readable else None,
                                     "write": "not tested (read-only policy)",
                                     "entries": entries[:20], "entry_count": len(entries), "evidence_id": eid})

        rpc = {}
        if core.available("rpcclient"):
            r = await core.run_external(tool, ["rpcclient", *conf, "-p", str(port), *auth,
                                               "-c", "srvinfo;lsaquery;enumdomains;querydominfo", host],
                                        target=host, port=port, protocol="tcp", timeout=timeout, secrets=secrets)
            ev.append(core.store_command(tool, target, r))
            rpc = parse_rpc(r.get("stdout", ""))
            rpc["session_ok"] = bool(rpc.get("os_version") or rpc.get("domain_name"))
            if not rpc["session_ok"]:
                m = re.search(r"NT_STATUS_\w+", r.get("stdout", "") + r.get("stderr", ""))
                rpc["error"] = m.group(0) if m else None
        else:
            notes.append(core.missing_note("rpcclient"))

        nm = {}
        if use_nmap:
            if core.available("nmap"):
                sargs = [f"smbport={port}"] if int(port) not in (139, 445) else None
                r = await core.run_external(tool, core.nmap_cmd(host, port, NMAP_SCRIPTS, sargs),
                                            target=host, port=port, protocol="tcp", timeout=max(timeout, 120))
                ev.append(core.store_command(tool, target, r))
                nm = parse_nmap_smb(r.get("stdout", ""))
            else:
                notes.append(core.missing_note("nmap"))

        e4l = None
        if use_enum4linux:
            if core.available("enum4linux-ng"):
                outbase = tmp / "e4l"
                cmd = ["enum4linux-ng", "-A", "-oJ", str(outbase)]
                if username:
                    cmd += ["-u", username, "-p", password or ""]
                r = await core.run_external(tool, cmd + [host], target=host, protocol="tcp",  # contacts several ports: unknown => refused on port-restricted hosts
                                             timeout=max(timeout, 180),
                                            secrets=secrets)
                ev.append(core.store_command(tool, target, r))
                jf = Path(str(outbase) + ".json")
                if jf.exists():
                    ev.append(core.store_probe(tool, target, {"enum4linux_ng": json.loads(jf.read_text())}))
                    e4l = {"json_evidence": ev[-1]}
                if int(port) != 445:
                    notes.append("enum4linux-ng targets standard ports (139/445); non-standard port ignored by it")
            else:
                notes.append(core.missing_note("enum4linux-ng") + " — smbclient/rpcclient/nmap used instead")
    finally:
        for p in tmp.glob("*"):
            p.unlink(missing_ok=True)
        tmp.rmdir()

    readable = [s for s in share_access if s["read"]]
    if nm.get("smbv1"):
        obs.append({"title": f"SMB {target} supports SMBv1 (NT LM 0.12)", "dedup_key": f"smb|{host}|{port}|smbv1",
                    "lead_priority": "medium"})
    if nm.get("smb2_signing") and nm.get("signing_required") is False:
        obs.append({"title": f"SMB {target} message signing not required ({nm['smb2_signing']})",
                    "dedup_key": f"smb|{host}|{port}|signing-not-required", "lead_priority": "medium",
                    "notes": "Configuration observation (relay attacks are out of scope and were not attempted)."})
    if mode == "anonymous" and rpc.get("session_ok"):
        obs.append({"title": f"SMB {target} allows null-session RPC (domain {rpc.get('domain_name', '?')})",
                    "dedup_key": f"smb|{host}|{port}|null-session", "lead_priority": "medium"})
    if mode == "anonymous" and list_ok:
        obs.append({"title": f"SMB {target} lists shares anonymously ({len(listing['shares'])} shares)",
                    "dedup_key": f"smb|{host}|{port}|anon-share-list", "lead_priority": "low"})
    for s in readable:
        obs.append({"title": f"SMB share \\\\{host}\\{s['share']} readable ({mode})",
                    "dedup_key": f"smb|{host}|{port}|read|{s['share']}|{mode}",
                    "lead_priority": "high" if mode == "anonymous" else "medium",
                    "evidence_ids": [s["evidence_id"]],
                    "notes": f"{s['entry_count']} root entries listed; write access not tested."})
    osd = nm.get("os_discovery") or {}
    product = "Samba" if "Samba" in (osd.get("OS") or "") or rpc.get("platform_id") == "500" else "SMB"
    version = (osd.get("OS") or rpc.get("os_version"))
    max_dialect = (nm.get("dialects") or [None])[-1]
    summary = {"mode": mode, "dialects": nm.get("dialects"), "smbv1": nm.get("smbv1"),
               "signing_required": nm.get("signing_required"), "shares": [s["name"] for s in listing["shares"]],
               "readable_shares": [s["share"] for s in readable], "null_session": rpc.get("session_ok"),
               "domain": rpc.get("domain_name") or osd.get("Domain name") or
               ((listing.get("workgroups") or [{}])[0].get("workgroup"))}
    out = {"status": "ran", "target": target, "mode": mode,
           "dialects": nm.get("dialects"), "max_dialect": max_dialect, "smbv1": nm.get("smbv1"),
           "signing": {"smb2": nm.get("smb2_signing"), "required": nm.get("signing_required"),
                       "smb1": nm.get("smb1_message_signing")},
           "os_discovery": osd or None, "domain_info": {k: v for k, v in rpc.items() if k != "session_ok"},
           "null_session": rpc.get("session_ok") if mode == "anonymous" else None,
           "shares": listing["shares"], "workgroups": listing["workgroups"],
           "share_list_error": listing.get("error"), "share_access": share_access,
           "enum4linux_ng": e4l, "dependency_notes": notes, "summary": summary,
           "result": core.native_result(True)}
    return core.finalize(tool, host, port, "tcp", args, out, evidence_refs=ev, observations=obs,
                         product=product, version=version, service_name="microsoft-ds", observe=observe,
                         attach_to=attach_to, parent_run_id=parent_run_id)
