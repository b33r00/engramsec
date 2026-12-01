"""ftp_enum — FTP banner/version, FEAT, TLS availability, anonymous access,
optional (explicitly authorized) directory listing.

Native (stdlib ftplib) — no external binary required. Data connections use the
CONTROL host (ftplib ignores the server-supplied PASV address), so a hostile
PASV reply cannot redirect traffic out of scope. Never uploads, deletes,
renames or retrieves file contents.
"""
from __future__ import annotations

import ftplib
import re
from typing import Optional

from tools.services import core

_VER_RE = re.compile(r"(vsFTPd|ProFTPD|Pure-FTPd|FileZilla Server|Microsoft FTP Service|wu-ftpd|"
                     r"Serv-U|pyftpdlib|Xlight|CrushFTP|glFTPd)[ /_-]*(v?[\d][\w.\-]*)?", re.I)


def _connect(host, port, timeout, tls: bool):
    f = ftplib.FTP_TLS(context=core.insecure_tls_context()) if tls else ftplib.FTP()
    f.trust_server_pasv_ipv4_address = False  # always reuse the (scope-checked) control host
    banner = f.connect(host, port, timeout=timeout)
    return f, banner


def _probe_basic(host, port, timeout) -> dict:
    f, banner = _connect(host, port, timeout, tls=False)
    out = {"banner": banner}
    try:
        for cmd in ("SYST", "FEAT", "HELP"):
            try:
                out[cmd.lower()] = f.sendcmd(cmd)
            except ftplib.all_errors as e:
                out[cmd.lower()] = f"error: {e}"
    finally:
        try:
            f.quit()
        except ftplib.all_errors:
            f.close()
    return out


def _probe_tls(host, port, timeout) -> dict:
    f, _ = _connect(host, port, timeout, tls=True)
    try:
        resp = f.auth()
        der = f.sock.getpeercert(binary_form=True)
        return {"auth_tls": True, "response": resp,
                "cert": core.cert_meta(der, f.sock.version(), f.sock.cipher())}
    except ftplib.all_errors as e:
        return {"auth_tls": False, "response": str(e)[:200]}
    finally:
        try:
            f.close()
        except Exception:  # noqa: BLE001
            pass


def _login(host, port, timeout, user, password, tls, list_files, path, max_entries) -> dict:
    f, _ = _connect(host, port, timeout, tls=tls)
    out = {"user": user, "tls": tls}
    try:
        try:
            out["response"] = f.login(user, password)
            out["success"] = True
        except ftplib.error_perm as e:
            out["success"] = False
            out["response"] = str(e)[:200]
            return out
        if tls:
            try:
                f.prot_p()
            except ftplib.all_errors:
                pass
        try:
            out["pwd"] = f.pwd()
        except ftplib.all_errors:
            pass
        if list_files:
            lines: list[str] = []
            try:
                f.cwd(path)
                f.retrlines("LIST", lambda ln: lines.append(ln) if len(lines) < max_entries else None)
                out["listing"] = {"path": path, "entries": lines, "truncated": len(lines) >= max_entries}
            except ftplib.all_errors as e:
                out["listing"] = {"path": path, "error": str(e)[:200]}
        return out
    finally:
        try:
            f.quit()
        except ftplib.all_errors:
            f.close()


async def ftp_enum(host: str, port: int = 21, check_anonymous: bool = True,
                   username: Optional[str] = None, password: Optional[str] = None,
                   list_files: bool = False, list_path: str = "/", max_entries: int = 100,
                   allow_plaintext_credentials: bool = False, timeout: int = 15,
                   observe: bool = True, attach_to: Optional[str] = None,
                   force: bool = False, max_age: Optional[int] = None,
                   parent_run_id: Optional[str] = None) -> dict:
    """FTP banner/version, SYST/FEAT/HELP, AUTH TLS availability (+cert),
    anonymous login status, and an explicitly supplied credential check.
    Directory listing ONLY with list_files=True (explicit authorization).
    Supplied credentials go over TLS when offered; over plaintext only with
    allow_plaintext_credentials=True."""
    tool = "ftp_enum"
    if username:
        import evidence
        evidence.register_secret(password)
    args = {"port": port, "check_anonymous": check_anonymous, "credentials_supplied": bool(username),
            "list_files": list_files, "list_path": list_path}
    reason = await core.gate(host, port, tool)
    if reason:
        return core.denied(tool, host, port, args, reason, parent_run_id)
    hit = core.reuse(tool, host, port, "tcp", args, secrets=(username, password),
                     force=force, max_age=max_age, parent_run_id=parent_run_id)
    if hit:  # Step 4: equivalent earlier result reused (scope re-validated above)
        return hit
    target = f"{host}:{port}"
    try:
        basic = await core.native(_probe_basic, host, port, timeout)
    except (OSError, EOFError, ftplib.Error) as e:
        out = {"status": "ran", "target": target, "reachable": False, "error": f"{type(e).__name__}: {e}",
               "result": core.native_result(False, str(e))}
        return core.finalize(tool, host, port, "tcp", args, out, observe=False, parent_run_id=parent_run_id)
    feats = [ln.strip() for ln in str(basic.get("feat", "")).splitlines()[1:-1] if ln.strip()]
    try:  # probed even when FEAT doesn't advertise AUTH (many servers omit it)
        tls = await core.native(_probe_tls, host, port, timeout)
    except (OSError, EOFError, ftplib.Error) as e:
        tls = {"auth_tls": False, "response": f"{type(e).__name__}: {e}"}
    anon = None
    if check_anonymous:
        anon = await core.native(_login, host, port, timeout, "anonymous", "anonymous@example.invalid",
                                 False, list_files, list_path, max_entries)
    creds = None
    if username:
        use_tls = bool(tls.get("auth_tls"))
        if not use_tls and not allow_plaintext_credentials:
            creds = {"user": username, "skipped": True,
                     "reason": "server offers no AUTH TLS; refusing to send credentials in cleartext "
                               "(pass allow_plaintext_credentials=True to override)"}
        else:
            creds = await core.native(_login, host, port, timeout, username, password or "", use_tls,
                                      list_files, list_path, max_entries)
    transcript = {"basic": basic, "tls": tls, "anonymous": anon,
                  "credentialed": {k: v for k, v in (creds or {}).items()} if creds else None}
    ev = [core.store_probe(tool, target, transcript)]

    m = _VER_RE.search(basic.get("banner") or "") or _VER_RE.search(str(basic.get("syst") or ""))
    product, version = (m.group(1), m.group(2)) if m else (None, None)
    obs = []
    if anon and anon.get("success"):
        obs.append({"title": f"FTP {target} allows anonymous login",
                    "dedup_key": f"ftp|{host}|{port}|anonymous", "lead_priority": "high",
                    "notes": "Anonymous USER/PASS accepted (230). Listing "
                             + ("captured." if list_files else "not performed (list_files=False).")})
    if not tls.get("auth_tls"):
        obs.append({"title": f"FTP {target} offers no AUTH TLS (credentials travel in cleartext)",
                    "dedup_key": f"ftp|{host}|{port}|no-tls", "lead_priority": "low"})
    obs += core.cert_observations(tls.get("cert"), host, port, "FTP")
    if product and version:
        obs.append({"title": f"FTP {target} banner discloses {product} {version}",
                    "dedup_key": f"ftp|{host}|{port}|banner", "lead_priority": "low", "severity": "info"})
    if creds and creds.get("success"):
        obs.append({"title": f"FTP {target}: supplied credentials for '{username}' are valid",
                    "dedup_key": f"ftp|{host}|{port}|cred|{username}", "lead_priority": "medium",
                    "severity": "info", "notes": "Explicitly authorized access check (single attempt)."})
    listing = (anon or {}).get("listing") or (creds or {}).get("listing")
    summary = {"banner": basic.get("banner"), "product": product, "version": version,
               "auth_tls": tls.get("auth_tls"), "anonymous": (anon or {}).get("success"),
               "credentials_valid": (creds or {}).get("success") if creds else None,
               "listing_entries": len((listing or {}).get("entries", [])) if listing else None}
    out = {"status": "ran", "target": target, "reachable": True, "banner": basic.get("banner"),
           "product": product, "version": version, "syst": basic.get("syst"), "features": feats,
           "tls": {k: v for k, v in tls.items() if k != "response"},
           "anonymous": {k: v for k, v in (anon or {}).items() if k != "listing"} if anon else None,
           "credential_check": {k: v for k, v in creds.items() if k != "listing"} if creds else None,
           "listing": listing, "summary": summary, "result": core.native_result(True, requests=4)}
    return core.finalize(tool, host, port, "tcp", args, out, evidence_refs=ev, observations=obs,
                         product=product, version=version, banner=basic.get("banner"), service_name="ftp",
                         observe=observe, attach_to=attach_to, parent_run_id=parent_run_id)
