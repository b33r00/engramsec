"""ssh_enum — SSH banner/version, algorithms, host keys, advertised auth methods.

* banner + KEXINIT: native (we send our identification, read the server's
  banner and its unencrypted KEXINIT packet, then disconnect — no key exchange)
* host keys + SHA256 fingerprints: ssh-keyscan
* auth methods: `ssh -v` with PreferredAuthentications=none — the server lists
  the methods that "can continue"; no credential is ever sent, no user config,
  agent or key is used.
"""
from __future__ import annotations

import base64
import hashlib
import re
import struct
from typing import Optional

from tools.services import core

WEAK = {
    "kex": {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1", "gss-group1-sha1-", "rsa1024-sha1"},
    "hostkey": {"ssh-dss", "ssh-rsa", "ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com"},
    "cipher": {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc",
               "arcfour", "arcfour128", "arcfour256", "rijndael-cbc@lysator.liu.se", "des-cbc", "none"},
    "mac": {"hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-md5-etm@openssh.com",
            "hmac-md5-96-etm@openssh.com", "hmac-sha1-96-etm@openssh.com", "umac-64@openssh.com",
            "umac-64-etm@openssh.com", "none"},
}
_LISTS = ["kex_algorithms", "server_host_key_algorithms", "encryption_client_to_server",
          "encryption_server_to_client", "mac_client_to_server", "mac_server_to_client",
          "compression_client_to_server", "compression_server_to_client"]


def _probe(host: str, port: int, timeout: float) -> dict:
    s = core.tcp_connect(host, port, timeout)
    try:
        s.sendall(b"SSH-2.0-ctf-recon_0.7\r\n")
        buf, banner, pre = b"", None, []
        while banner is None and len(buf) < 16384:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf and banner is None:
                line, buf = buf.split(b"\n", 1)
                line = line.rstrip(b"\r")
                if line.startswith(b"SSH-"):
                    banner = line.decode(errors="replace")
                else:
                    pre.append(line.decode(errors="replace")[:200])
        out = {"banner": banner, "pre_banner": pre[:5], "kexinit": None}
        if not banner or not banner.startswith(("SSH-2.0", "SSH-1.99")):
            return out
        while len(buf) < 5:
            chunk = s.recv(4096)
            if not chunk:
                return out
            buf += chunk
        plen = struct.unpack(">I", buf[:4])[0]
        if plen > 35000:
            return out
        while len(buf) < 4 + plen:
            chunk = s.recv(8192)
            if not chunk:
                break
            buf += chunk
        pad = buf[4]
        payload = buf[5:4 + plen - pad]
        if not payload or payload[0] != 20:
            return out
        off, lists = 17, {}
        for name in _LISTS:
            n = struct.unpack(">I", payload[off:off + 4])[0]
            lists[name] = [x for x in payload[off + 4:off + 4 + n].decode(errors="replace").split(",") if x]
            off += 4 + n
        out["kexinit"] = lists
        return out
    finally:
        s.close()


def parse_banner(banner: Optional[str]) -> dict:
    m = re.match(r"SSH-([\d.]+)-(\S+)(?:\s+(.*))?", banner or "")
    if not m:
        return {}
    software = m.group(2)
    pm = re.match(r"([A-Za-z][A-Za-z\-]*)[_-]?([\d][\w.\-]*)?", software)
    return {"protocol": m.group(1), "software": software, "comments": m.group(3),
            "product": pm.group(1) if pm else software, "version": pm.group(2) if pm else None}


def _fingerprint(b64: str) -> tuple[str, Optional[int]]:
    blob = base64.b64decode(b64)
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    bits = None
    try:
        off = 0
        n = struct.unpack(">I", blob[off:off + 4])[0]
        ktype = blob[4:4 + n].decode()
        off = 4 + n
        if ktype == "ssh-rsa":
            e_len = struct.unpack(">I", blob[off:off + 4])[0]
            off += 4 + e_len
            n_len = struct.unpack(">I", blob[off:off + 4])[0]
            modulus = blob[off + 4: off + 4 + n_len].lstrip(b"\x00")
            bits = len(modulus) * 8
    except (struct.error, UnicodeDecodeError):
        pass
    return fp, bits


async def ssh_enum(host: str, port: int = 22, use_keyscan: bool = True, check_auth_methods: bool = True,
                   probe_user: str = "enumprobe", timeout: int = 30, observe: bool = True,
                   attach_to: Optional[str] = None, force: bool = False, max_age: Optional[int] = None,
                   parent_run_id: Optional[str] = None) -> dict:
    """SSH banner/version, KEX/host-key/cipher/MAC algorithms, host key SHA256
    fingerprints and the auth methods the server advertises. Read-only; no
    credentials are sent (auth-method discovery uses the 'none' method)."""
    tool = "ssh_enum"
    args = {"port": port, "keyscan": use_keyscan, "auth_methods": check_auth_methods}
    reason = await core.gate(host, port, tool)
    if reason:
        return core.denied(tool, host, port, args, reason, parent_run_id)
    hit = core.reuse(tool, host, port, "tcp", args, secrets=(),
                     force=force, max_age=max_age, parent_run_id=parent_run_id)
    if hit:  # Step 4: equivalent earlier result reused (scope re-validated above)
        return hit
    ev, notes, obs = [], [], []
    try:
        probe = await core.native(_probe, host, port, min(timeout, 15))
    except OSError as e:
        out = {"status": "ran", "target": f"{host}:{port}", "reachable": False,
               "error": f"{type(e).__name__}: {e}", "result": core.native_result(False, str(e))}
        return core.finalize(tool, host, port, "tcp", args, out, observe=False, parent_run_id=parent_run_id)
    ev.append(core.store_probe(tool, f"{host}:{port}", probe))
    info = parse_banner(probe.get("banner"))
    kex = probe.get("kexinit") or {}

    keys = []
    if use_keyscan:
        if core.available("ssh-keyscan"):
            r = await core.run_external(tool, ["ssh-keyscan", "-p", str(port), "-T", "8",
                                               "-t", "rsa,ecdsa,ed25519", host], target=host, port=port, protocol="tcp", timeout=timeout)
            ev.append(core.store_command(tool, f"{host}:{port}", r))
            for ln in r.get("stdout", "").splitlines():
                parts = ln.split()
                if len(parts) >= 3 and not ln.startswith("#"):
                    try:
                        fp, bits = _fingerprint(parts[2])
                    except (ValueError, IndexError):
                        continue
                    keys.append({"type": parts[1], "fingerprint": fp, "bits": bits})
        else:
            notes.append(core.missing_note("ssh-keyscan"))

    methods = None
    if check_auth_methods:
        if core.available("ssh"):
            r = await core.run_external(tool, [
                "ssh", "-F", "/dev/null", "-v", "-p", str(port),
                "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
                "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "GlobalKnownHostsFile=/dev/null", "-o", "IdentityAgent=none",
                "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=8", "-o", "LogLevel=DEBUG1",
                f"{probe_user}@{host}", "true"], target=host, port=port, protocol="tcp", timeout=timeout)
            ev.append(core.store_command(tool, f"{host}:{port}", r))
            m = re.findall(r"Authentications that can continue: ([\w,@.\-]+)", r.get("stderr", ""))
            if m:
                methods = m[-1].split(",")
        else:
            notes.append(core.missing_note("ssh"))

    weak = {}
    for cat, keys_ in (("kex", ["kex_algorithms"]), ("hostkey", ["server_host_key_algorithms"]),
                       ("cipher", ["encryption_client_to_server", "encryption_server_to_client"]),
                       ("mac", ["mac_client_to_server", "mac_server_to_client"])):
        found = sorted({a for k in keys_ for a in kex.get(k, []) if a in WEAK[cat] or
                        any(a.startswith(w) for w in WEAK[cat] if w.endswith("-"))})
        if found:
            weak[cat] = found
    target = f"{host}:{port}"
    if weak:
        obs.append({"title": f"SSH {target} offers weak algorithms: " +
                             "; ".join(f"{k}={','.join(v)}" for k, v in weak.items()),
                    "dedup_key": f"ssh|{host}|{port}|weak-algos", "lead_priority": "low"})
    if methods and ("password" in methods or "keyboard-interactive" in methods):
        obs.append({"title": f"SSH {target} advertises password-based authentication ({','.join(methods)})",
                    "dedup_key": f"ssh|{host}|{port}|password-auth", "lead_priority": "low", "severity": "info",
                    "notes": "Configuration observation only — no login was attempted."})
    if info.get("protocol") == "1.99":
        obs.append({"title": f"SSH {target} still accepts protocol 1 (banner SSH-1.99)",
                    "dedup_key": f"ssh|{host}|{port}|sshv1", "lead_priority": "medium"})
    if info.get("comments") or info.get("version"):
        obs.append({"title": f"SSH {target} banner discloses {info.get('software')}"
                             f"{' ' + info['comments'] if info.get('comments') else ''}",
                    "dedup_key": f"ssh|{host}|{port}|banner", "lead_priority": "low", "severity": "info"})
    summary = {"banner": probe.get("banner"), "product": info.get("product"), "version": info.get("version"),
               "host_keys": len(keys), "auth_methods": methods, "weak": weak}
    out = {"status": "ran", "target": target, "reachable": True, "banner": probe.get("banner"),
           "software": info, "algorithms": kex, "weak_algorithms": weak, "host_keys": keys,
           "auth_methods": methods, "dependency_notes": notes, "summary": summary,
           "result": core.native_result(True)}
    return core.finalize(tool, host, port, "tcp", args, out, evidence_refs=ev, observations=obs,
                         product=info.get("product"), version=info.get("version"), banner=probe.get("banner"),
                         service_name="ssh", observe=observe, attach_to=attach_to, parent_run_id=parent_run_id)
