"""Secret-aware redaction (v1.0.1) — ONE implementation for every persistent
write and every MCP response.

Two layers:

1. Ephemeral secret registry. Credentials explicitly supplied to a tool (SSH /
   SMB / LDAP / FTP passwords, SNMP communities, `secret_register`) are held in
   process memory only — never written anywhere — and every registered value
   (plus its URL-encoded, JSON-escaped and HTTP-Basic forms) is replaced by
   ``<redacted:credential>`` wherever text is persisted or returned.

2. Credential patterns, for secrets that were never registered: URL userinfo,
   ``sshpass -p``, ``SSHPASS=`` / ``*_PASSWORD=`` style environment variables,
   ``password=`` / ``"password": "..."`` key-value pairs, ``--password X`` style
   flags, ``smbclient -U user%pass``, ``curl -u user:pass``, Bearer tokens.

Ordinary values are preserved on purpose: ``-p 5000`` (nmap/ssh/smbclient
ports), ``ffuf -u http://host:80/FUZZ``, ``PasswordAuthentication yes``,
``auth methods: publickey,password``. ``redact_argv`` knows which programs use
``-p`` for a password (sshpass, enum4linux-ng, smbmap, netexec, ...) and which
use it for a port.

A bare password that was never registered cannot be recognised in free text
(it is indistinguishable from any other word) — register it first; the SSH
adapter and every credentialed tool do that automatically.
"""
from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote, quote_plus

MASK = "<redacted:credential>"
MASK_PLAIN = "<redacted>"

_SECRETS: set[str] = set()


# ====================================================================== registry


def register_secret(value: Any, username: Optional[str] = None) -> None:
    """Register an explicitly supplied secret for this process (memory only)."""
    if value is None:
        return
    v = str(value)
    if len(v) < 2:
        return
    forms = {v, quote(v, safe=""), quote_plus(v), json.dumps(v)[1:-1]}
    if username:
        forms.add(base64.b64encode(f"{username}:{v}".encode()).decode())
    _SECRETS.update(f for f in forms if f and len(f) >= 2)


def forget_secrets() -> None:
    """Drop every registered secret (tests / explicit operator request)."""
    _SECRETS.clear()


def registered_count() -> int:
    return len(_SECRETS)


def redact_registered(text: str) -> str:
    if not text or not _SECRETS:
        return text
    for sec in sorted(_SECRETS, key=len, reverse=True):
        if sec in text:
            text = text.replace(sec, MASK)
    return text


# ====================================================================== text patterns

_KEYS = (r"password|passwd|passphrase|pwd|client[_-]?secret|secret[_-]?key|secret|api[_-]?key|"
         r"access[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|token")
_VALUE = r"(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s,;&\"'}\]<>]+)"

_PATTERNS: list[tuple[re.Pattern, str]] = [
    # scheme://user:password@host
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)"), r"\1" + MASK_PLAIN + r"\3"),
    # sshpass -p secret / sshpass -psecret (other sshpass flags may come first)
    (re.compile(r"(\bsshpass\b(?:[ \t]+-[a-zA-Z](?![a-zA-Z0-9]))*[ \t]+-p)([ \t]*)(\S+)"),
     r"\1\2" + MASK_PLAIN),
    # SSHPASS=..., DB_PASSWORD=..., API_TOKEN=..., MY_SECRET=... (env style, upper case)
    (re.compile(r"\b(SSHPASS|[A-Z0-9_]*(?:PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|API_?KEY))=(\"[^\"\n]*\"|"
                r"'[^'\n]*'|[^\s;&|]+)"), r"\1=" + MASK_PLAIN),
    # mysql -pSECRET (attached form only; mysql's port flag is -P)
    (re.compile(r"(\b(?:mysql|mariadb|mysqldump)\b[^\n]*?[ \t]-p)([^\s-][^\s]*)"), r"\1" + MASK_PLAIN),
    # --password X / --password=X / --token X ...
    (re.compile(r"(?i)(--(?:password|passwd|pass|secret|token|api-key|apikey|auth-token)(?:=|[ \t]+))(\S+)"),
     r"\1" + MASK_PLAIN),
    # smbclient/rpcclient -U user%password
    (re.compile(r"(-U[ \t]*['\"]?[^\s%'\"]+%)([^\s'\"]+)"), r"\1" + MASK_PLAIN),
    # curl -u user:password (never a URL: ffuf/whatweb -u http://host:80 stays)
    (re.compile(r"((?:^|\s)(?:-u|--user)(?:=|[ \t]+)['\"]?)(?![a-zA-Z][a-zA-Z0-9+.-]*://)([^\s:/'\"]+):([^\s'\"]+)"),
     r"\1\2:" + MASK_PLAIN),
    # "password": "x" / password=x / Password: x  (same line only; quotes kept so JSON stays valid)
    (re.compile(r"(?i)([\"']?\b(?:" + _KEYS + r")\b[\"']?[ \t]*[:=][ \t]*)(" + _VALUE + r")"),
     lambda m: m.group(1) + (m.group(2)[0] + MASK_PLAIN + m.group(2)[0]
                            if m.group(2)[:1] in ("\"", "'") else MASK_PLAIN)),
    # Authorization: Bearer xxx
    (re.compile(r"(?i)(bearer\s+)\S+"), r"\1" + MASK_PLAIN),
]


def _pattern_redact(text: str) -> str:
    for rx, rep in _PATTERNS:
        text = rx.sub(rep, text)
    return text


def redact_text(text: Any) -> Any:
    """Registered secrets + credential patterns + HTB_TOKEN. Non-strings pass."""
    if not isinstance(text, str) or not text:
        return text
    text = redact_registered(text)
    token = os.environ.get("HTB_TOKEN")
    if token and len(token) >= 4:
        text = text.replace(token, "<redacted:HTB_TOKEN>")
    return _pattern_redact(text)


# ====================================================================== argv

# programs whose -p / -P means "password" (everything else: -p is a port,
# a profile, a path... and is preserved)
_PW_DASH_P = {"enum4linux", "enum4linux-ng", "smbmap", "netexec", "nxc", "crackmapexec", "cme",
              "evil-winrm", "kerbrute", "psexec.py", "wmiexec.py", "smbexec.py", "mssqlclient.py"}
_PW_ATTACHED_P = {"mysql", "mariadb", "mysqldump"}           # -pSECRET (attached only)
_PW_LONG = {"--password", "--passwd", "--pass", "--secret", "--token", "--api-key", "--apikey",
            "--auth-token", "--hashes"}
_SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
                      "proxy-authorization", "x-csrf-token", "x-xsrf-token", "x-amz-security-token"}


def redact_argv(cmd: Optional[list]) -> Optional[list]:
    """Token-aware command redaction. Ports and ordinary flags are preserved."""
    if cmd is None:
        return None
    argv = [str(c) for c in cmd]
    prog = Path(argv[0]).name if argv else ""
    if prog == "sshpass":  # sshpass [-p pw|-f file|-d fd|-e|-P prompt|-v] program args...
        out, i = [argv[0]], 1
        while i < len(argv) and argv[i].startswith("-"):
            a = argv[i]
            if a == "-p" and i + 1 < len(argv):
                out += [a, MASK_PLAIN]
                i += 2
            elif a.startswith("-p") and len(a) > 2:
                out.append("-p" + MASK_PLAIN)
                i += 1
            elif a in ("-f", "-d", "-P") and i + 1 < len(argv):
                out += [a, redact_text(argv[i + 1])]
                i += 2
            else:
                out.append(redact_text(a))
                i += 1
        return out + (redact_argv(argv[i:]) if i < len(argv) else [])
    out: list[str] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        low = tok.lower()
        nxt = argv[i + 1] if i + 1 < len(argv) else None
        if i > 0 and prog in _PW_DASH_P and tok in ("-p", "-P") and nxt is not None:
            out += [tok, MASK_PLAIN]
            i += 2
            continue
        if i > 0 and (prog in _PW_DASH_P or prog in _PW_ATTACHED_P) and tok.startswith("-p") \
                and len(tok) > 2 and not tok.startswith("--"):
            out.append("-p" + MASK_PLAIN)
        elif low in _PW_LONG and nxt is not None:
            out += [tok, MASK_PLAIN]
            i += 2
            continue
        elif any(low.startswith(f + "=") for f in _PW_LONG):
            out.append(tok.split("=", 1)[0] + "=" + MASK_PLAIN)
        elif tok == "-H" and nxt is not None:
            name = nxt.split(":", 1)[0].strip()
            out += [tok, f"{name}: {MASK_PLAIN}" if name.lower() in _SENSITIVE_HEADERS else redact_text(nxt)]
            i += 2
            continue
        elif tok.startswith("/p:") and prog in ("xfreerdp", "xfreerdp3", "wlfreerdp"):
            out.append("/p:" + MASK_PLAIN)
        elif i > 0 and argv[i - 1] in ("-u", "--user") and ":" in tok and "://" not in tok:
            out.append(redact_registered(tok.split(":", 1)[0]) + ":" + MASK_PLAIN)
        elif i > 0 and argv[i - 1] in ("-U", "--user") and "%" in tok:
            out.append(redact_registered(tok.split("%", 1)[0]) + "%" + MASK_PLAIN)
        else:
            out.append(redact_text(tok))
        i += 1
    return out


# ====================================================================== structures


def deep_redact(obj: Any, argv_keys: tuple = ("cmd", "command", "reproducible_command")) -> Any:
    """Recursively redact every string in dicts/lists (keys preserved); lists
    under command keys are treated as argv."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in argv_keys and isinstance(v, list) and all(isinstance(x, (str, int, float)) for x in v):
                out[k] = redact_argv(v)
            else:
                out[k] = deep_redact(v, argv_keys)
        return out
    if isinstance(obj, (list, tuple)):
        return [deep_redact(v, argv_keys) for v in obj]
    return obj


def deep_redact_registered(obj: Any) -> Any:
    """Registered secrets only (raw evidence: exact operator-supplied values are
    removed, target output — which may itself be a finding — is otherwise kept)."""
    if not _SECRETS:
        return obj
    if isinstance(obj, str):
        return redact_registered(obj)
    if isinstance(obj, dict):
        return {k: deep_redact_registered(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [deep_redact_registered(v) for v in obj]
    return obj


def safe_error(exc: BaseException) -> str:
    """An exception message that is safe to return or log."""
    return redact_text(f"{type(exc).__name__}: {exc}")
