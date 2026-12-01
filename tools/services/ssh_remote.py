"""Authenticated SSH enumeration adapter (v1.0.1) — remote, read-only, scoped.

This is NOT the local tmux shell (shell.py) and it is not a general remote
command runner. It executes a FIXED catalog of read-only Linux enumeration
checks over one OpenSSH client connection:

* Scope: the central execution gate (host + port + TCP, CTF name association)
  is checked before the host-key fetch and again by the runner before ssh runs.
* Host key: strict. The operator supplies the expected SHA256 fingerprint
  (e.g. from ssh_enum, confirmed out of band). The server's key is fetched,
  matched against it, pinned into sessions/<slug>/ssh/known_hosts, and ssh runs
  with StrictHostKeyChecking=yes against that file only. No match = no login.
* Credentials: a password file (mode 0600, owned by the operator), a password
  value, or an identity file. A password is handed to ssh through a private
  SSH_ASKPASS helper (0700 temp dir, deleted afterwards) — never on argv, never
  in the environment of other processes, never in results/trace/evidence. Every
  password is registered with the ephemeral redaction registry first.
* Commands: only catalog checks (no free-form input); `sudo -n -l` never sends
  a password. Nothing modifies the target; no privilege escalation.
* Output: compact parsed facts; the complete (redacted) transcript is stored as
  immutable evidence and the run is one trace event linked to the service.
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Optional

import evidence
import redaction
import session as sessionmod
from tools.services import core
from tools.services.ssh import _fingerprint

TOOL = "ssh_authenticated_enum"

# name -> remote command. Read-only, no redirection into files, no state change.
CHECKS: dict[str, str] = {
    "whoami": "whoami",
    "id": "id",
    "groups": "groups",
    "hostname": "hostname",
    "uname": "uname -a",
    "os_release": "cat /etc/os-release",
    "pwd": "pwd",
    "shell": "printf '%s\\n' \"$SHELL\"",
    "passwd_entry": "getent passwd \"$(id -un)\"",
    "shells": "cat /etc/shells",
    "uptime": "uptime",
    "nproc": "nproc",
    "memory": "free -h",
    "disk_home": "df -h ~",
    "logged_in": "who | wc -l",
    "sudo_list": "sudo -n -l",
    "home_listing": "ls -la ~",
    "home_tree": "find ~ -maxdepth 2 -printf '%M %u:%g %s %p\\n' 2>/dev/null | head -200",
}
PROFILES: dict[str, list[str]] = {
    "identity": ["whoami", "id", "groups", "hostname"],
    "basic": ["whoami", "id", "groups", "hostname", "uname", "os_release", "pwd", "shell", "passwd_entry",
              "uptime", "sudo_list"],
    "system": ["uname", "os_release", "uptime", "nproc", "memory", "disk_home", "shells", "logged_in"],
    "home": ["pwd", "home_listing", "home_tree"],
    "full": list(CHECKS),
}
_FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}=?$")
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_MARK = "@@ENGRAMSEC:"
MAX_CHECK_CHARS = 2000


# ====================================================================== helpers


def _script(names: list[str]) -> str:
    parts = []
    for n in names:
        parts.append(f"printf '\\n{_MARK}{n}@@\\n'; {CHECKS[n]} 2>&1; printf '\\n{_MARK}rc=%s@@\\n' \"$?\"")
    return "; ".join(parts)


def parse_sections(stdout: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    cur, buf = None, []
    for ln in (stdout or "").splitlines():
        m = re.fullmatch(re.escape(_MARK) + r"(.+?)@@", ln.strip())
        if m:
            tag = m.group(1)
            if tag.startswith("rc=") and cur:
                text = "\n".join(buf).strip("\n")
                out[cur] = {"rc": int(tag[3:]) if tag[3:].isdigit() else None,
                            "output": text[:MAX_CHECK_CHARS], "truncated": len(text) > MAX_CHECK_CHARS}
                cur, buf = None, []
            elif tag in CHECKS:
                cur, buf = tag, []
            continue
        if cur:
            buf.append(ln)
    return out


def derive_facts(sec: dict) -> dict:
    def o(name):
        return (sec.get(name) or {}).get("output", "").strip()
    facts: dict = {}
    if o("whoami"):
        facts["user"] = o("whoami").splitlines()[0]
    m = re.search(r"uid=(\d+)\(([^)]*)\)\s+gid=(\d+)\(([^)]*)\)(?:\s+groups=(\S+))?", o("id"))
    if m:
        facts.update({"uid": int(m.group(1)), "gid": int(m.group(3)), "primary_group": m.group(4),
                      "groups": re.findall(r"\d+\(([^)]*)\)", m.group(5) or "")})
    if o("hostname"):
        facts["hostname"] = o("hostname").splitlines()[0]
    if o("uname"):
        facts["kernel"] = o("uname").splitlines()[0]
    pm = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', o("os_release"), re.M)
    if pm:
        facts["os"] = pm.group(1)
    if o("pwd"):
        facts["cwd"] = o("pwd").splitlines()[0]
    pe = o("passwd_entry").split(":")
    if len(pe) >= 7:
        facts["home"], facts["login_shell"] = pe[5], pe[6]
    elif o("shell"):
        facts["login_shell"] = o("shell")
    sl = o("sudo_list")
    if "sudo_list" in sec:
        if re.search(r"(?i)a password is required|password is required", sl):
            facts["sudo"] = "password_required (not supplied; sudo -n)"
        elif re.search(r"(?i)may not run sudo|not allowed to run sudo|not in the sudoers", sl):
            facts["sudo"] = "not_permitted"
        elif re.search(r"(?i)command not found|no such file", sl):
            facts["sudo"] = "sudo_unavailable"
        elif re.search(r"(?i)may run the following", sl):
            facts["sudo"] = "entries_listed"
            facts["sudo_nopasswd_entries"] = [x.strip() for x in sl.splitlines() if "NOPASSWD" in x][:20]
        else:
            facts["sudo"] = "unknown"
    return facts


def _check_secret_file(path: str) -> Optional[str]:
    p = Path(path).expanduser()
    try:
        st = p.lstat()
    except OSError as e:
        return f"cannot read credential file: {type(e).__name__}"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return "credential file must be a regular file (no symlinks)"
    if st.st_uid != os.getuid():
        return "credential file must be owned by the current user"
    if st.st_mode & 0o077:
        return "credential file must not be readable by group/others (chmod 600)"
    return None


def _known_hosts_line(host: str, port: int, keyline: str) -> str:
    parts = keyline.split()
    name = host if int(port) == 22 else f"[{host}]:{port}"
    return f"{name} {parts[1]} {parts[2]}\n"


# ====================================================================== tool


async def ssh_authenticated_enum(host: str, username: str, host_key_fingerprint: Optional[str] = None,
                                 port: int = 22, password_file: Optional[str] = None,
                                 password: Optional[str] = None, identity_file: Optional[str] = None,
                                 profile: str = "basic", checks: Optional[list] = None,
                                 connect_timeout: int = 15, timeout: int = 90, observe: bool = True,
                                 attach_to: Optional[str] = None, parent_run_id: Optional[str] = None) -> dict:
    """Read-only authenticated Linux enumeration over SSH (fixed check catalog)."""
    # 0. register the secret BEFORE anything can echo, log or trace it
    if password:
        redaction.register_secret(password, username)
    auth = "password" if password else ("password_file" if password_file else
                                        ("identity_file" if identity_file else None))
    names = list(dict.fromkeys(checks)) if checks else list(PROFILES.get(profile, []))
    args = {"port": port, "username": username, "auth": auth, "profile": None if checks else profile,
            "checks": names, "host_key_fingerprint": host_key_fingerprint}

    def refuse(msg: str, policy: str = "input") -> dict:
        return core.denied(TOOL, host, port, args, msg, parent_run_id, policy=policy)

    if sum(bool(x) for x in (password, password_file, identity_file)) != 1:
        return refuse("exactly one of password_file, password or identity_file is required")
    if not checks and profile not in PROFILES:
        return refuse(f"unknown profile {profile!r} (choose from {sorted(PROFILES)})")
    bad = [c for c in names if c not in CHECKS]
    if bad or not names:
        return refuse(f"unknown checks {bad} — only the read-only catalog is allowed: {sorted(CHECKS)}")
    if not _USER_RE.match(username or ""):
        return refuse("invalid username")
    if not host or host.startswith("-") or not re.fullmatch(r"[A-Za-z0-9.:\-\[\]_]+", host):
        return refuse("invalid host")
    if not sessionmod.get_current_engagement():
        return {"status": "error", "message": "No active engagement — session_start() first (evidence and "
                                              "scope are per engagement)."}
    if not host_key_fingerprint or not _FP_RE.match(host_key_fingerprint):
        return refuse("host_key_fingerprint (SHA256:...) is required — run ssh_enum, confirm the fingerprint "
                      "out of band, then pass it. Unknown or unverified host keys are never trusted.",
                      policy="host_key")

    # 1. central scope gate (host + port + TCP, CTF name association)
    reason = await core.gate(host, port, TOOL)
    if reason:
        return core.denied(TOOL, host, port, args, reason, parent_run_id)
    for b in ("ssh", "ssh-keyscan"):
        if not core.available(b):
            return core.unavailable(TOOL, host, port, args, core.missing_note(b), parent_run_id)

    work = Path(tempfile.mkdtemp(prefix="engramsec-ssh-"))
    os.chmod(work, 0o700)
    ev: list = []
    try:
        # 2. credentials
        env = {k: v for k, v in os.environ.items() if k not in ("SSH_AUTH_SOCK", "SSH_ASKPASS",
                                                               "SSH_ASKPASS_REQUIRE", "SSHPASS")}
        if password_file or password:
            if password_file:
                why = _check_secret_file(password_file)
                if why:
                    return refuse(why)
                secret = Path(password_file).expanduser().read_text(errors="replace").rstrip("\r\n")
                if not secret:
                    return refuse("credential file is empty")
                redaction.register_secret(secret, username)
            else:
                secret = password
            pw = work / "pw"
            fd = os.open(pw, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secret + "\n")
            helper = work / "askpass"
            helper.write_text('#!/bin/sh\nexec cat "$ENGRAMSEC_ASKPASS_FILE"\n')
            os.chmod(helper, 0o700)
            env.update({"SSH_ASKPASS": str(helper), "SSH_ASKPASS_REQUIRE": "force",
                        "ENGRAMSEC_ASKPASS_FILE": str(pw), "DISPLAY": env.get("DISPLAY", ":0")})
            auth_opts = ["-o", "PreferredAuthentications=password,keyboard-interactive",
                         "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
                         "-o", "BatchMode=no"]
        else:
            why = _check_secret_file(identity_file)
            if why:
                return refuse(why.replace("credential file", "identity file"))
            auth_opts = ["-i", str(Path(identity_file).expanduser()), "-o", "IdentitiesOnly=yes",
                         "-o", "PreferredAuthentications=publickey", "-o", "PasswordAuthentication=no",
                         "-o", "KbdInteractiveAuthentication=no", "-o", "BatchMode=yes"]

        # 3. strict host key: fetch, match the operator's fingerprint, pin
        ks = await core.run_external(TOOL, ["ssh-keyscan", "-p", str(port), "-T", str(int(connect_timeout)),
                                            "-t", "rsa,ecdsa,ed25519", host],
                                     target=host, port=port, protocol="tcp", timeout=connect_timeout + 10)
        ev.append(core.store_command(TOOL, f"{host}:{port}", ks))
        if ks.get("denied"):
            return core.denied(TOOL, host, port, args, ks.get("denied_reason", "denied"), parent_run_id)
        match, seen = None, []
        for ln in ks.get("stdout", "").splitlines():
            parts = ln.split()
            if len(parts) < 3 or ln.startswith("#"):
                continue
            try:
                fp, _bits = _fingerprint(parts[2])
            except (ValueError, IndexError):
                continue
            seen.append({"type": parts[1], "fingerprint": fp})
            if fp == host_key_fingerprint:
                match = ln
        if not match:
            out = {"status": "error", "target": f"{host}:{port}", "host_key_verified": False,
                   "message": "host key verification FAILED: no presented key matches host_key_fingerprint "
                              "— not logging in (possible interception or wrong fingerprint)",
                   "presented_host_keys": seen, "result": core.native_result(False, "host key mismatch")}
            return core.finalize(TOOL, host, port, "tcp", args, out, evidence_refs=ev, observe=False,
                                 parent_run_id=parent_run_id)
        slug = sessionmod.get_current_engagement()
        kh_dir = sessionmod.SESSIONS_DIR / slug / "ssh"
        kh_dir.mkdir(parents=True, exist_ok=True)
        kh = kh_dir / "known_hosts"
        line = _known_hosts_line(host, port, match)
        existing = kh.read_text() if kh.exists() else ""
        if line not in existing:
            with open(kh, "a") as f:
                f.write(line)
        key_type = match.split()[1]

        # 4. one connection, fixed read-only script, no PTY, no forwarding
        cmd = ["ssh", "-F", "/dev/null", "-T", "-p", str(int(port)), "-l", username,
               "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh}",
               "-o", "GlobalKnownHostsFile=/dev/null", "-o", f"HostKeyAlgorithms={key_type}",
               "-o", "CheckHostIP=no", "-o", "UpdateHostKeys=no",
               "-o", f"ConnectTimeout={int(connect_timeout)}", "-o", "ServerAliveInterval=5",
               "-o", "ServerAliveCountMax=3", "-o", "IdentityAgent=none", "-o", "ForwardAgent=no",
               "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no",
               "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "RequestTTY=no",
               "-o", "LogLevel=ERROR", *auth_opts, "--", host, _script(names)]
        r = await core.run_external(TOOL, cmd, target=host, port=port, protocol="tcp", timeout=timeout, env=env)
        ev.append(core.store_command(TOOL, f"{host}:{port}", r))
        if r.get("denied"):
            return core.denied(TOOL, host, port, args, r.get("denied_reason", "denied"), parent_run_id)
        sections = parse_sections(r.get("stdout", ""))
        ok = r.get("returncode") not in (None, 255) and not r.get("timed_out") and bool(sections)
        facts = derive_facts(sections)
        target = f"{host}:{port}"
        out = {"status": "ran" if ok else "error", "target": target, "host_key_verified": True,
               "host_key": {"type": key_type, "fingerprint": host_key_fingerprint},
               "auth": auth, "username": username, "facts": facts,
               "checks": {n: sections.get(n, {"rc": None, "output": "", "missing": True}) for n in names},
               "summary": {"user": facts.get("user"), "uid": facts.get("uid"), "hostname": facts.get("hostname"),
                           "os": facts.get("os"), "sudo": facts.get("sudo"), "checks_run": len(sections)},
               "result": {"cmd": r.get("cmd"), "returncode": r.get("returncode"), "timed_out": r.get("timed_out"),
                          "stderr": redaction.redact_text((r.get("stderr") or "")[-1500:]),
                          "duration_s": r.get("duration_s")},
               "policy": "read-only catalog; no free-form commands; sudo -n never sends a password"}
        if not ok:
            out["message"] = ("ssh failed (authentication, connection or timeout) — see result.stderr"
                              if r.get("returncode") == 255 or r.get("timed_out") else "no check output parsed")
        obs = []
        if ok and facts.get("user"):
            obs.append({"title": f"SSH {target}: authenticated read-only enumeration as {facts['user']}"
                                 f"{' (uid ' + str(facts['uid']) + ')' if 'uid' in facts else ''}",
                        "dedup_key": f"ssh-auth|{host}|{port}|{facts['user']}", "lead_priority": "low",
                        "severity": "info",
                        "notes": "Enumeration record only (candidate). Facts: " +
                                 ", ".join(f"{k}={facts[k]}" for k in ("hostname", "os", "kernel", "sudo")
                                           if facts.get(k))})
        if ok and facts.get("sudo_nopasswd_entries"):
            obs.append({"title": f"SSH {target}: sudo -n -l lists NOPASSWD entries for {facts.get('user')}",
                        "dedup_key": f"ssh-auth|{host}|{port}|sudo-nopasswd", "lead_priority": "medium",
                        "severity": "unknown",
                        "notes": "Candidate lead only — nothing was executed with sudo."})
        return core.finalize(TOOL, host, port, "tcp", args, out, evidence_refs=ev, observations=obs,
                             service_name="ssh", observe=observe, attach_to=attach_to,
                             parent_run_id=parent_run_id)
    finally:
        shutil.rmtree(work, ignore_errors=True)

