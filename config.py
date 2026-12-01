"""Central configuration: mode (ctf/bugbounty), scope, flag patterns, output, tool policy.

Resolution order (lowest -> highest precedence):
    built-in defaults  <  config.yaml  <  environment (CTF_RECON_*)  <  explicit overrides

Mode semantics
--------------
ctf (default)  aggressive: full port ranges, no rate limiting, intrusive
               templates allowed, flag extraction active, scope not enforced.
bugbounty      polite: scope validation enforced (empty scope = everything
               denied), intrusive actions denied, enumeration only, optional
               rate limiting.

Both modes are enumeration-only by policy — the toolkit never exploits. The
mode flag only tightens what enumeration is allowed to touch and how loudly.

A single process-wide Config lives behind get_config(); both the CLI entry
point and the MCP server read/replace it so tool code stays mode-agnostic and
simply asks the config what it's allowed to do.
"""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import yaml

CONFIG_PATH = Path(__file__).parent / "config.yaml"

VALID_MODES = {"ctf", "bugbounty"}

# Default flag formats seen on HTB/THM/jeopardy. Case-sensitive prefix on
# purpose — 'flag{' and 'FLAG{' are distinct enough to keep separate signal.
DEFAULT_FLAG_PATTERNS = [
    r"flag\{[^}\r\n]{1,256}\}",
    r"FLAG\{[^}\r\n]{1,256}\}",
    r"HTB\{[^}\r\n]{1,256}\}",
    r"THM\{[^}\r\n]{1,256}\}",
]

# Substrings that mark a command as intrusive (exploitation / active attack /
# brute-force), denied in bugbounty mode. Enumeration tools are absent here on
# purpose. Matched case-insensitively against the argv, joined by spaces.
INTRUSIVE_MARKERS = [
    "sqlmap",
    "hydra",
    "medusa",
    "-batch",          # sqlmap non-interactive exploit run
    "nuclei",          # only when intrusive templates requested; see is_intrusive_cmd
    "metasploit",
    "msfconsole",
    "msfvenom",
]

# nuclei is enumeration-safe only with passive/info templates; these tags/flags
# turn it intrusive.
NUCLEI_INTRUSIVE_FLAGS = ["-itags", "intrusive", "fuzzing", "-dast", "cve,sqli"]

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# --- nmap flag policy for bugbounty mode (DEFAULT-DENY allowlist) ---
# In bugbounty mode nmap may only use these flags; anything else (intrusive NSE
# via --script, aggressive -A/-T5, evasion -D/-S/-f/--spoof-mac, target-file
# -iL that would bypass scope, etc.) is denied. CTF mode is unrestricted.
NMAP_ALLOWED_BOOL_FLAGS = {
    # scan types (enumeration)
    "-sS", "-sT", "-sV", "-sU", "-sn", "-sC", "-sY",
    # host discovery / name resolution / fast
    "-Pn", "-n", "-F", "-O", "-6", "-R",
    # verbosity / output selection
    "-v", "-vv", "-vvv", "--open", "--reason",
    "--version-all", "--version-light",
    # timing: polite..normal..aggressive-but-not-insane (T5 deliberately excluded)
    "-T0", "-T1", "-T2", "-T3", "-T4",
}
# Flags that consume the following token as a value (the value is not itself
# re-validated as a flag). -iL is intentionally absent: a target file bypasses
# scope enforcement.
NMAP_ALLOWED_VALUE_FLAGS = {
    "-p", "--top-ports", "--max-rate", "--max-retries", "--exclude-ports",
    "--host-timeout", "--version-intensity",
    "-oN", "-oX", "-oG", "-oA", "-oS",
}


# --- approved Nmap NSE scripts (P7) ---
# Read-only service enumeration only. Brute-force (*-brute), vulnerability /
# exploit checks (*-vuln-*, *-backdoor, psexec, webexec, flood/DoS), user
# enumeration and scripts that WRITE to the target (smb-enum-shares creates a
# test file to probe write access) are deliberately absent. Scripts not listed
# here are refused in every mode.
NMAP_APPROVED_SCRIPTS = {
    # SMB
    "smb-protocols", "smb2-security-mode", "smb-security-mode", "smb-os-discovery",
    "smb2-capabilities", "smb2-time",
    # FTP
    "ftp-syst",
    # SSH
    "ssh2-enum-algos", "ssh-hostkey", "ssh-auth-methods",
    # SMTP
    "smtp-commands", "smtp-ntlm-info",
    # LDAP
    "ldap-rootdse",
    # RDP
    "rdp-enum-encryption", "rdp-ntlm-info",
    # generic
    "banner", "ssl-cert",
}
# script-args that may accompany approved scripts (no credential/brute args)
NMAP_APPROVED_SCRIPT_ARGS = {"smbport", "ssh.user", "smtp.domain"}


def nmap_script_violations(scripts, script_args=None) -> list[str]:
    """Scripts / script-args NOT on the approved read-only allowlist."""
    bad = [s for s in scripts if s not in NMAP_APPROVED_SCRIPTS]
    for a in script_args or []:
        key = a.split("=", 1)[0].strip()
        if key not in NMAP_APPROVED_SCRIPT_ARGS:
            bad.append(f"script-arg:{key}")
    return bad


@dataclass
class Config:
    mode: str = "ctf"
    scope: list[str] = field(default_factory=list)          # CIDRs and/or exact hostnames
    output_dir: Path = field(default_factory=lambda: Path(__file__).parent / "output")
    threads: int = 50
    rate_limit: Optional[float] = None                      # requests/sec (bugbounty politeness)
    flag_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_FLAG_PATTERNS))
    extract_flags: Optional[bool] = None                    # None => derived from mode
    scope_owner: Optional[str] = None                       # engagement that set an inline scope (isolation)

    # ---- derived policy ----

    @property
    def is_ctf(self) -> bool:
        return self.mode == "ctf"

    @property
    def is_bugbounty(self) -> bool:
        return self.mode == "bugbounty"

    @property
    def intrusive_allowed(self) -> bool:
        """Intrusive enumeration (aggressive nuclei templates etc.) is only
        permitted in CTF mode. Note: 'intrusive' here means loud/active
        enumeration — actual exploitation is never performed in either mode."""
        return self.is_ctf

    @property
    def flag_extraction_on(self) -> bool:
        if self.extract_flags is not None:
            return self.extract_flags
        return self.is_ctf

    # ---- scope ----

    def scope_check(self, target: Optional[str], port: Optional[int] = None, method: Optional[str] = None):
        """THE central scope decision (scope.py engine) used by every gate.

        bugbounty: the engagement's scope file (or its own inline scope) must
                   authorize the target — missing/invalid scope fails closed.
        ctf:       operator-trusted (status 'unscoped'), EXCEPT explicit
                   exclusions of a loaded scope file, which always win."""
        import scope as scopemod
        if not target:
            return scopemod.Decision("out_of_scope", False, "no target given")
        pol, origin = scopemod.active_policy(self)
        if self.is_ctf:
            if pol is not None and origin.startswith("file:"):
                ex = pol.is_excluded(target, port)
                if ex:
                    return scopemod.Decision("excluded", False, f"{target!r} is explicitly excluded by "
                                                                f"out_of_scope rule {ex!r}", exclusion=ex)
            if pol is not None:
                # the engagement's effective scope (the supplied target, or a
                # scope file) LABELS matching targets in_scope. CTF enforcement is
                # unchanged: no path/port/rate restrictions are carried over and
                # anything else stays allowed as operator-trusted 'unscoped'.
                d = pol.check(target, port, method)
                if d.allowed:
                    return scopemod.Decision("in_scope", True, f"ctf mode: matches the engagement scope "
                                                               f"({d.rule or origin})", rule=d.rule)
            return scopemod.Decision("unscoped", True, "ctf mode: operator-trusted target")
        if pol is None:
            why = origin if "belongs to" in origin else "no scope defined"
            return scopemod.Decision("out_of_scope", False,
                                     f"bugbounty mode requires a non-empty scope; nothing is in scope yet ({why}).")
        d = pol.check(target, port, method)
        if pol.empty and not d.allowed and "fail-closed" in d.reason:
            d.reason = "bugbounty mode requires a non-empty scope; nothing is in scope yet."
        return d

    def scope_status(self, target: Optional[str]) -> str:
        """Label a target's scope relationship for result output. CTF mode does
        not enforce scope: a target matching the engagement's effective scope
        (the supplied target host, or a scope file) is 'in_scope'; anything else
        is 'unscoped' (honest — we don't claim a discovered CNAME destination is
        in scope just because CTF trusts the operator) unless a loaded scope
        file explicitly excludes it. Bugbounty
        mode returns 'in_scope' / 'out_of_scope' (explicit exclusions included)."""
        d = self.scope_check(target)
        if d.status == "unscoped":
            return "unscoped"
        return "in_scope" if d.allowed else "out_of_scope"

    def in_scope(self, target: Optional[str]) -> bool:
        """True if `target` (IP, host, URL, or CIDR) is allowed in the current
        mode — delegated to the central scope engine (scope.py)."""
        return self.scope_check(target).allowed

    def is_intrusive_cmd(self, cmd: list[str]) -> bool:
        joined = " ".join(cmd).lower()
        if "nuclei" in joined:
            return any(flag in joined for flag in NUCLEI_INTRUSIVE_FLAGS)
        return any(marker in joined for marker in INTRUSIVE_MARKERS if marker != "nuclei")

    def nmap_flag_violations(self, flags: list[str]) -> list[str]:
        """Return the nmap flags that are NOT on the bugbounty allowlist.
        Empty list => all flags permitted. CTF mode permits everything.

        `flags` is the parsed nmap argv WITHOUT the target (e.g. the port flag
        plus extra flags). Default-deny: an unrecognised flag — or a bare value
        not consumed by an allowed value-flag — is a violation."""
        if self.is_ctf:
            return []
        violations: list[str] = []
        i = 0
        while i < len(flags):
            tok = flags[i]
            if not tok.startswith("-"):
                # a stray value not consumed by a value-flag is suspicious
                violations.append(tok)
                i += 1
                continue
            # value-flags: exact form ("-p 22") or attached form ("-p22")
            matched = False
            for vf in NMAP_ALLOWED_VALUE_FLAGS:
                if tok == vf:
                    i += 2  # consume the value token too
                    matched = True
                    break
                if tok.startswith(vf) and len(tok) > len(vf):
                    i += 1
                    matched = True
                    break
            if matched:
                continue
            if tok in ("--script", "--script-args") and i + 1 < len(flags):
                vals = [v for v in flags[i + 1].split(",") if v]
                bad = nmap_script_violations(vals) if tok == "--script" else nmap_script_violations([], vals)
                violations += [f"{tok} {b}" for b in bad]
                i += 2
                continue
            if tok in NMAP_ALLOWED_BOOL_FLAGS:
                i += 1
                continue
            violations.append(tok)
            i += 1
        return violations

    def policy_denial(
        self,
        cmd: list[str],
        target: Optional[str] = None,
        intrusive: Optional[bool] = None,
        check_scope: bool = True,
    ) -> Optional[str]:
        """The single mode-enforcement check shared by the subprocess runner AND
        the interactive shell, so neither can bypass the other's policy. Returns
        a human-readable denial reason, or None to allow.

        CTF mode allows everything. Bugbounty mode: blocks intrusive commands,
        and (when check_scope) enforces scope against the explicit `target` plus
        any IPv4 literal in the command tokens.

        check_scope=False is for DNS enumeration, which enforces its own
        domain-level scope at the call site and then talks to nameserver IPs
        that are infrastructure, not the target — those must not trip the
        command-IP scope scan. The intrusive check still applies."""
        if not self.is_ctf:
            is_intr = self.is_intrusive_cmd(cmd) if intrusive is None else intrusive
            if is_intr:
                return ("disabled in current mode: intrusive actions are not permitted "
                        "in bugbounty mode (enumeration only).")

        if not check_scope:
            return None

        candidates: list[str] = []
        if target:
            candidates.append(target)
        import scope as scopemod
        try:
            target_host = scopemod.parse_target(target).host if target else None
        except (scopemod.ScopeError, ValueError):
            target_host = None
        # IPs embedded in the command (other than the already-checked target host)
        candidates.extend(ip for ip in IPV4_RE.findall(" ".join(map(str, cmd))) if ip != target_host)
        for cand in candidates:
            d = self.scope_check(cand)
            if not d.allowed:
                if self.is_ctf:
                    return d.reason
                if d.status == "excluded":
                    return d.reason
                if "non-empty scope" in d.reason:
                    return d.reason
                return f"target {cand!r} is out of scope for bugbounty mode. ({d.reason})"
            forbid = (d.restrictions or {}).get("forbid_tools") or []
            if cmd and Path(str(cmd[0])).name in forbid:
                return f"tool {Path(str(cmd[0])).name!r} is forbidden for {cand!r} by the scope file"
        return None

    def with_overrides(self, **kwargs) -> "Config":
        """Return a copy with non-None overrides applied (CLI flags / MCP args)."""
        clean = {k: v for k, v in kwargs.items() if v is not None}
        if "mode" in clean and clean["mode"] not in VALID_MODES:
            raise ValueError(f"mode must be one of {sorted(VALID_MODES)}, got {clean['mode']!r}")
        if "output_dir" in clean:
            clean["output_dir"] = Path(clean["output_dir"]).expanduser()
        return replace(self, **clean)

    def summary(self) -> dict:
        try:
            import scope as scopemod
            pol, origin = scopemod.active_policy(self)
            scope_info = {"origin": origin, **(pol.summary() if pol else {})}
        except Exception:  # noqa: BLE001 - summary must never fail
            scope_info = None
        return {
            "mode": self.mode,
            "scope": self.scope,
            "scope_policy": scope_info,
            "scope_enforced": self.is_bugbounty,
            "intrusive_allowed": self.intrusive_allowed,
            "flag_extraction_on": self.flag_extraction_on,
            "rate_limit": self.rate_limit,
            "threads": self.threads,
            "output_dir": str(self.output_dir),
            "flag_patterns": self.flag_patterns,
        }


# ---- helpers ----


def _host_of(target: str) -> Optional[str]:
    """Reduce an IP / host / URL / CIDR to the bare host or network string."""
    target = target.strip()
    if not target:
        return None
    if "://" in target:
        parsed = urlparse(target)
        return parsed.hostname or None
    # strip :port but keep CIDR suffix and IPv6
    if target.count(":") == 1 and "/" not in target.split(":")[1]:
        host, _, _port = target.partition(":")
        return host or target
    return target


def _as_ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _as_network(value: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def scope_entry(target: str) -> str:
    """A single scope entry that pins exactly `target`: /32 (IPv4) or /128
    (IPv6) for an IP literal, or the bare host for a hostname/URL. Used by
    session initialization to default CTF scope to the supplied host."""
    host = _host_of(target) or target
    ip = _as_ip(host)
    if ip is not None:
        return f"{host}/32" if ip.version == 4 else f"{host}/128"
    return host


def normalize_scope(scope) -> list[str]:
    """Accept None, a string (comma/space separated), or a list -> clean list."""
    if not scope:
        return []
    if isinstance(scope, str):
        scope = re.split(r"[,\s]+", scope.strip())
    return [s.strip() for s in scope if s and s.strip()]


def _load_yaml(path: Path) -> dict:
    if not path.exists():
        return {}
    with open(path) as f:
        return yaml.safe_load(f) or {}


def _env_overrides() -> dict:
    out: dict = {}
    if (mode := os.environ.get("CTF_RECON_MODE")):
        out["mode"] = mode.strip().lower()
    if (scope := os.environ.get("CTF_RECON_SCOPE")):
        out["scope"] = [s for s in re.split(r"[,\s]+", scope.strip()) if s]
    if (out_dir := os.environ.get("CTF_RECON_OUTPUT_DIR")):
        out["output_dir"] = Path(out_dir).expanduser()
    if (threads := os.environ.get("CTF_RECON_THREADS")):
        try:
            out["threads"] = int(threads)
        except ValueError:
            pass
    if (rate := os.environ.get("CTF_RECON_RATE_LIMIT")):
        try:
            out["rate_limit"] = float(rate)
        except ValueError:
            pass
    return out


def load_config(config_path: Path = CONFIG_PATH, **overrides) -> Config:
    """Build a Config from defaults <- config.yaml <- env <- explicit overrides."""
    data = _load_yaml(config_path)
    cfg = Config()

    merged: dict = {}
    if "mode" in data:
        merged["mode"] = str(data["mode"]).strip().lower()
    if "scope" in data and data["scope"]:
        merged["scope"] = list(data["scope"])
    if "output_dir" in data:
        merged["output_dir"] = Path(str(data["output_dir"])).expanduser()
    if "threads" in data:
        merged["threads"] = int(data["threads"])
    if "rate_limit" in data and data["rate_limit"] is not None:
        merged["rate_limit"] = float(data["rate_limit"])
    if data.get("flag_patterns"):
        merged["flag_patterns"] = list(data["flag_patterns"])
    if data.get("extract_flags") is not None:
        merged["extract_flags"] = bool(data["extract_flags"])

    merged.update(_env_overrides())
    merged.update({k: v for k, v in overrides.items() if v is not None})

    if merged.get("mode") and merged["mode"] not in VALID_MODES:
        raise ValueError(f"mode must be one of {sorted(VALID_MODES)}, got {merged['mode']!r}")

    cfg = cfg.with_overrides(**merged)
    cfg.output_dir.mkdir(parents=True, exist_ok=True)
    return cfg


# ---- process-wide singleton ----

_CONFIG: Optional[Config] = None


def get_config() -> Config:
    global _CONFIG
    if _CONFIG is None:
        _CONFIG = load_config()
    return _CONFIG


def set_config(cfg: Config) -> Config:
    global _CONFIG
    _CONFIG = cfg
    return _CONFIG
