"""ProjectDiscovery adapters (subfinder, dnsx, naabu, httpx, katana, nuclei,
interactsh) + ffuf. Each defines ONLY argv construction, option validation and
output parsing; every policy decision lives in adapters.run (base contract)."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from adapters.base import Adapter, read_jsonl

PORT_SPEC = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")


def _rate(flag: str, rate: Optional[int]) -> list:
    return [flag, str(rate)] if rate else []


# ---------------------------------------------------------------- subfinder
def _subfinder_build(a, lst, o, rate, thr, work):
    return ["subfinder", "-dL", str(lst), "-oJ", "-o", str(work / "out.jsonl"), "-silent", "-duc", "-nc",
            *_rate("-rl", rate), "-t", str(thr), *(["-all"] if o.get("all_sources") else [])]


def _subfinder_parse(text):
    return [{"host": r.get("host"), "input": r.get("input"), "source": r.get("source")}
            for r in read_jsonl(text) if r.get("host")]


# ---------------------------------------------------------------- dnsx
def _dnsx_build(a, lst, o, rate, thr, work):
    return ["dnsx", "-l", str(lst), "-json", "-o", str(work / "out.jsonl"), "-silent", "-duc", "-nc",
            "-a", "-aaaa", "-cname", "-resp", *_rate("-rl", rate), "-t", str(thr)]


def _dnsx_parse(text):
    return [{"host": r.get("host"), "a": r.get("a") or [], "aaaa": r.get("aaaa") or [],
             "cname": r.get("cname") or [], "status": r.get("status_code")} for r in read_jsonl(text) if r.get("host")]


def _dnsx_found(r):
    return [("ip", x) for x in r["a"] + r["aaaa"]] + [("host", c.rstrip(".")) for c in r["cname"]]


# ---------------------------------------------------------------- naabu
def _naabu_validate(o):
    p = o.get("ports")
    if p is not None and not PORT_SPEC.match(str(p)):
        return "ports must be a list like '80,443,8000-8100'"
    if o.get("top_ports") not in (None, 100, 1000):
        return "top_ports must be 100 or 1000"
    return None


def _naabu_build(a, lst, o, rate, thr, work):
    ports = ["-p", str(o["ports"])] if o.get("ports") else ["-top-ports", str(o.get("top_ports") or 100)]
    return ["naabu", "-list", str(lst), "-json", "-o", str(work / "out.jsonl"), "-silent", "-duc", "-nc",
            "-scan-type", "c", *ports, *_rate("-rate", rate), "-c", str(thr)]


def _naabu_parse(text):
    out = []
    for r in read_jsonl(text):
        port = r.get("port")
        if isinstance(port, dict):
            port = port.get("Port")
        if str(port or "").isdigit() and (r.get("ip") or r.get("host")):
            out.append({"host": r.get("host") or r.get("ip"), "ip": r.get("ip"), "port": int(port),
                        "proto": r.get("protocol") or "tcp"})
    return out


# ---------------------------------------------------------------- httpx (ProjectDiscovery)
def _httpx_build(a, lst, o, rate, thr, work):
    return ["httpx", "-l", str(lst), "-json", "-o", str(work / "out.jsonl"), "-silent", "-duc", "-nc",
            "-sc", "-title", "-td", "-ip", "-cname", "-server", "-cl", "-ct",
            *_rate("-rl", rate), "-t", str(thr)]   # no -fr: redirects are never followed (no authorization)


def _httpx_parse(text):
    out = []
    for r in read_jsonl(text):
        url = r.get("url")
        if not url:
            continue
        out.append({"url": url, "status": r.get("status_code") or r.get("status-code"), "title": r.get("title"),
                    "tech": r.get("tech") or r.get("technologies") or [], "server": r.get("webserver"),
                    "ip": r.get("host") if re.match(r"^[\d.:a-f]+$", str(r.get("host") or "")) else None,
                    "cname": r.get("cname") or [], "content_length": r.get("content_length"),
                    "content_type": r.get("content_type"), "location": r.get("location")})
    return out


def _httpx_found(r):
    f = [("url", r["url"])]
    if r.get("location"):
        f.append(("url", r["location"]))
    f += [("host", c.rstrip(".")) for c in r.get("cname") or []]
    return f


# ---------------------------------------------------------------- katana (via the scope proxy)
def _katana_validate(o):
    d = o.get("depth", 2)
    if not isinstance(d, int) or not 1 <= d <= 5:
        return "depth must be 1..5"
    return None


def _katana_build(a, lst, o, rate, thr, work):
    return ["katana", "-list", str(lst), "-jsonl", "-o", str(work / "out.jsonl"), "-silent", "-duc", "-nc",
            "-d", str(o.get("depth", 2)), "-fs", "fqdn", "-jc", *_rate("-rl", rate), "-c", str(thr)]


def _katana_parse(text):
    out = []
    for r in read_jsonl(text):
        req = r.get("request") or {}
        ep = req.get("endpoint") or r.get("endpoint")
        if ep:
            out.append({"url": ep, "method": req.get("method") or "GET",
                        "status": (r.get("response") or {}).get("status_code"), "source": req.get("source")})
    return out


# ---------------------------------------------------------------- nuclei (gate.active_scan)
# Template selection is resolved and validated by adapters.nuclei_policy: one policy for explicit
# paths and tags; nuclei receives only `-t <validated file>` (it never resolves tags/dirs itself).
def _nuclei_validate(o):
    from adapters import nuclei_policy as npol
    sev = o.get("severity")
    if sev and not set(str(sev).split(",")) <= {"info", "low", "medium", "high", "critical"}:
        return "severity must be from info,low,medium,high,critical"
    sel = npol.select(o)
    if not sel["ok"]:
        rej = sel.get("rejected") or []
        return sel["error"] + (f"; rejected: {rej[:5]}" if rej else "")
    o["_selection"] = sel
    return None


def _nuclei_pinned(o):
    from adapters import nuclei_policy as npol
    return npol.audit_record(o["_selection"])


def _nuclei_build(a, lst, o, rate, thr, work):
    sel = []
    for m in o["_selection"]["selected"]:
        sel += ["-t", m["abs"]]
    return ["nuclei", "-l", str(lst), "-jsonl", "-o", str(work / "out.jsonl"), "-silent", "-duc", "-nc",
            "-ni", "-nmhe", "-disable-redirects", "-etags", "dos", *sel,
            *(["-severity", str(o["severity"])] if o.get("severity") else []),
            *_rate("-rl", rate), "-c", str(thr)]


def _nuclei_parse(text):
    out = []
    for r in read_jsonl(text):
        info = r.get("info") or {}
        out.append({"template": r.get("template-id") or r.get("templateID"), "name": info.get("name"),
                    "severity": info.get("severity"), "matched": r.get("matched-at") or r.get("matched"),
                    "host": r.get("host"), "type": r.get("type"),
                    "extracted": (r.get("extracted-results") or [])[:5]})
    return out


def _nuclei_found(r):
    return [("url", r["matched"])] if r.get("matched") and "://" in str(r.get("matched")) else []


# ---------------------------------------------------------------- interactsh (gate.oob_interaction, config)
def interactsh_server() -> Optional[str]:
    return (os.environ.get("PENTEST_MCP_INTERACTSH_SERVER") or "").strip() or None


def _interactsh_config():
    s = interactsh_server()
    if not s:
        return ("no operator-owned interaction server configured (PENTEST_MCP_INTERACTSH_SERVER); "
                "EngramSec never uses a default public server")
    if not re.match(r"^[a-z0-9.-]+(:\d+)?$", s, re.I):
        return "PENTEST_MCP_INTERACTSH_SERVER must be a bare host[:port]"
    return interactsh_token()[1]


def _interactsh_validate(o):
    d = o.get("duration", 60)
    if not isinstance(d, int) or not 5 <= d <= 300:
        return "duration must be 5..300 seconds"
    return None


def interactsh_token() -> tuple[Optional[str], Optional[str]]:
    """(token, error). Preferred: PENTEST_MCP_INTERACTSH_TOKEN_FILE (owner-only file).
    Fallback: PENTEST_MCP_INTERACTSH_TOKEN in the server's own environment. Either way
    the token reaches the client ONLY through a private 0600 -config file (never argv,
    never the child's environment); see adapters.secret_config."""
    f = (os.environ.get("PENTEST_MCP_INTERACTSH_TOKEN_FILE") or "").strip()
    if f:
        if not os.path.isabs(f) or not os.path.isfile(f) or os.path.islink(f):
            return None, "PENTEST_MCP_INTERACTSH_TOKEN_FILE must be an absolute path to a regular file"
        st = os.stat(f)
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            return None, "PENTEST_MCP_INTERACTSH_TOKEN_FILE must be owned by you and not group/world accessible (chmod 600)"
        tok = Path(f).read_text(encoding="utf-8", errors="strict").strip()
    else:
        tok = (os.environ.get("PENTEST_MCP_INTERACTSH_TOKEN") or "").strip()
    if not tok:
        return None, None
    if any(ord(c) < 0x21 or ord(c) == 0x7f for c in tok) or len(tok) > 512:
        return None, "interactsh token contains whitespace/control characters or is too long"
    return tok, None


def _interactsh_build(a, lst, o, rate, thr, work):
    sess = Path(o["_session_file"])
    argv = ["interactsh-client", "-server", interactsh_server(), "-n", "1", "-json", "-o",
            str(work / "out.jsonl"), "-ps", "-psf", str(work / "payload.txt"), "-sf", str(sess), "-duc", "-nc"]
    if o.get("_token_config"):  # path of a private 0600 YAML holding `token:`; the token is never in argv
        argv += ["-config", o["_token_config"]]
    return argv


def _interactsh_parse(text):
    return [{"protocol": r.get("protocol"), "unique_id": r.get("unique-id"), "full_id": r.get("full-id"),
             "remote_address": r.get("remote-address"), "timestamp": r.get("timestamp")}
            for r in read_jsonl(text) if r.get("protocol")]


# ---------------------------------------------------------------- registry
ADAPTERS = {
    "subfinder": Adapter("subfinder", "subfinder", "recon.subdomain.passive",
                         "passive subdomain sources (third-party queries)", "domain",
                         ("projectdiscovery", "subfinder"), _subfinder_build, _subfinder_parse,
                         gates=("gate.third_party_query",), third_party=True, max_targets=50,
                         options={"all_sources": "bool"},
                         discovered=lambda r: [("host", r["host"])]),
    "dnsx": Adapter("dnsx", "dnsx", "dns.resolve", "resolve A/AAAA/CNAME", "host",
                    ("projectdiscovery", "dnsx"), _dnsx_build, _dnsx_parse, discovered=_dnsx_found),
    "naabu": Adapter("naabu", "naabu", "net.port_discovery", "TCP connect port discovery", "host",
                     ("projectdiscovery", "naabu"), _naabu_build, _naabu_parse, max_targets=256,
                     options={"ports": "str", "top_ports": "100|1000"}, validate_options=_naabu_validate),
    "httpx": Adapter("httpx", "httpx", "http.probe", "HTTP probe + tech detect (no redirect following)", "url",
                     ("projectdiscovery",), _httpx_build, _httpx_parse, discovered=_httpx_found),
    "katana": Adapter("katana", "katana", "web.crawl", "crawler (through the scope proxy)", "url",
                      ("projectdiscovery", "katana"), _katana_build, _katana_parse, max_targets=20,
                      options={"depth": "int 1..5"}, validate_options=_katana_validate,
                      discovered=lambda r: [("url", r["url"])]),
    "nuclei": Adapter("nuclei", "nuclei", "web.template_detection",
                      "pinned, explicit templates only; candidates never verified", "url",
                      ("projectdiscovery", "nuclei"), _nuclei_build, _nuclei_parse, max_targets=100,
                      options={"template_dir": "abs path", "templates": "list", "tags": "list",
                               "severity": "csv"},
                      validate_options=_nuclei_validate, pinned_inputs=_nuclei_pinned, discovered=_nuclei_found),
    "interactsh": Adapter("interactsh", "interactsh-client", "oob.interaction",
                          "operator-owned interaction server only", "none",
                          ("projectdiscovery", "interactsh"), _interactsh_build, _interactsh_parse,
                          options={"duration": "int 5..300", "session": "str (resume)"},
                          validate_options=_interactsh_validate, needs_config=_interactsh_config,
                          default_timeout=320),
    # ffuf: delegated to the hardened ffuf_fuzz tool (same policy); listed for the contract/health view
    "ffuf": Adapter("ffuf", "ffuf", "web.content_discovery", "delegates to ffuf_fuzz", "url",
                    ("ffuf",), lambda *a: [], lambda t: [], version_args=("-V",),
                    options={"wordlist": "path|wl-id", "wordlist_profile": "str", "wordlist_purpose": "str",
                             "extra_args": "str", "max_words": "int", "approve_state_change": "bool"}),
}


def host_of(target: str) -> tuple[str, Optional[int]]:
    if "://" in target:
        p = urlsplit(target)
        return (p.hostname or ""), p.port
    return target, None
