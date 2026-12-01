"""Centralized scope policy (core architecture §2) — bug-bounty scope files.

One engine decides, for every active operation in every tool, whether a target
is authorized. Independent implementation; design notes and the reference
pitfalls it avoids are in references/audit/scope-matching.md.

Scope file (YAML)
-----------------
    program: Example Corp VDP
    defaults:                       # optional, apply to every in-scope target
      rate_limit: 5                 # req/s (engagement budget if config has none)
      max_concurrency: 10
      restrictions: {methods: [GET, HEAD, OPTIONS]}
    in_scope:
      - example.com                 # exact host only
      - "*.example.com"             # subdomains at any depth, DNS-label boundary, NOT the apex
      - 192.0.2.10                  # IPv4      - "2001:db8::/48"   # IPv6 CIDR
      - 10.0.0.0/24                 # CIDR
      - https://app.example.com/api/   # URL scope: scheme + host + port + path prefix (segment boundary)
      - target: shop.example.com    # per-target restrictions
        ports: [443, 8443]
        rate_limit: 2
        max_concurrency: 2
        restrictions: {methods: [GET, HEAD], forbid_tools: [web_dir_scan, ffuf], allow_state_change: false}
    out_of_scope:                   # ALWAYS wins over in_scope
      - admin.example.com
      - "*.internal.example.com"
      - https://app.example.com/api/payments/
      - {target: 192.0.2.10, ports: [22]}

Matching semantics
------------------
* Exclusions are evaluated first and under the MOST conservative reading of
  the target (raw, decoded, double-decoded, ';'-params stripped, case-folded
  paths; any scheme/port unless the exclusion names a port). Any hit excludes.
* Allow rules are strict: exact host; `*.` wildcard on label boundaries
  (never the apex, never `evilexample.com`); IPs/CIDRs by address (IPv4-mapped
  IPv6 normalized); URL rules require scheme, host, port AND a path prefix on
  a segment boundary (`/api` matches `/api`, `/api/x`, not `/apiv2`,
  `/api-internal`) for EVERY decoding interpretation of the path.
* A bare host check (no URL) is only authorized by host/wildcard/IP/CIDR
  rules — URL-only scopes never authorize port scans or whole-host crawls.
* Names are never resolved: DNS answers, CNAME destinations and redirects can
  only restrict, never authorize.
* URLs with userinfo (`user@host`), backslashes, whitespace or control
  characters in the authority are refused (parser-confusion tricks).

Storage (per engagement, never shared)
--------------------------------------
    sessions/<slug>/scope/original-<sha12>.yaml   byte-for-byte copy (read-only)
    sessions/<slug>/scope/normalized.json         normalized rules + sha256 of the original
    sessions/<slug>/scope/history.ndjson          every import
The original's SHA-256 is re-verified on load; a mismatch fails closed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import posixpath
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import unquote, urlsplit

import yaml

SCHEMA = "pentest-mcp/scope/v1"
DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_BAD_AUTH = re.compile(r"[\\\s\x00-\x1f\x7f@]")
_ALLOWED_ENTRY_KEYS = {"target", "host", "url", "ip", "cidr", "ports", "protocols", "schemes", "rate_limit",
                       "max_concurrency", "restrictions", "label", "notes"}
PROTOCOLS = {"tcp", "udp"}
_PROTO_SUFFIX = re.compile(r"^(?P<body>.+?)/(?P<proto>tcp|udp)$", re.I)
_ALLOWED_RESTRICTIONS = {"methods", "forbid_tools", "allow_state_change"}
_ALLOWED_TOP = {"program", "version", "defaults", "in_scope", "out_of_scope", "notes", "platform", "url"}


class ScopeError(ValueError):
    def __init__(self, message: str, errors: Optional[list] = None):
        super().__init__(message)
        self.errors = errors or [message]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ====================================================================== normalization helpers


def norm_host(h: str) -> str:
    h = (h or "").strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    ip = as_ip(h)
    if ip is not None:
        return str(ip)
    try:
        h = h.encode("idna").decode("ascii") if any(ord(c) > 127 for c in h) else h
    except UnicodeError:
        raise ScopeError(f"invalid internationalized hostname {h!r}")
    return h


def valid_hostname(h: str) -> bool:
    if not h or len(h) > 253:
        return False
    return all(_LABEL.match(lbl) for lbl in h.split("."))


def as_ip(s: str):
    try:
        ip = ipaddress.ip_address(s.strip("[]"))
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def _decode_once(p: str, everything: bool) -> str:
    if everything:
        return unquote(p)
    # decode only characters that change path structure or are unreserved
    def rep(m):
        ch = chr(int(m.group(1), 16))
        return ch if (ch.isalnum() or ch in "-._~/\\") else m.group(0)
    return re.sub(r"%([0-9A-Fa-f]{2})", rep, p)


def _resolve(p: str) -> str:
    p = p.replace("\\", "/")
    p = re.sub(r"/{2,}", "/", p)
    trailing = p.endswith("/")
    r = posixpath.normpath("/" + p.lstrip("/"))
    if r.startswith("//"):
        r = "/" + r.lstrip("/")
    if trailing and r != "/":
        r += "/"
    return r


def path_variants(path: str) -> set[str]:
    """Every plausible server-side interpretation of a request path."""
    raw = path or "/"
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in raw):
        raise ScopeError("control characters in path")
    v = {_resolve(raw), _resolve(_decode_once(raw, False))}
    deep = raw
    for _ in range(3):  # double/triple encoding
        deep = _decode_once(deep, True)
        v.add(_resolve(deep))
    v |= {_resolve(re.sub(r";[^/]*", "", x)) for x in list(v)}  # matrix params (/admin;x/)
    return v


def canonical_path(path: str) -> str:
    return _resolve(_decode_once(path or "/", False))


def _prefix_norm(p: str) -> str:
    c = canonical_path(p)
    return c.rstrip("/") or "/"


def under(path: str, prefix: str, fold: bool = False) -> bool:
    if fold:
        path, prefix = path.lower(), prefix.lower()
    if prefix == "/":
        return True
    p = path.rstrip("/") if path != "/" else "/"
    return p == prefix or p.startswith(prefix + "/")


# ====================================================================== rules


@dataclass
class Rule:
    kind: str                         # host | wildcard | ip | cidr | url
    source: str                       # original text for reports
    host: Optional[str] = None        # host or wildcard base (without '*.')
    net: object = None                # ip_network for ip/cidr
    scheme: Optional[str] = None      # url rules
    path: Optional[str] = None        # url rules (normalized prefix)
    url_wildcard: bool = False
    ports: Optional[frozenset] = None
    schemes: Optional[frozenset] = None   # protocol restriction (validated independently of ports)
    protocols: Optional[frozenset] = None  # transport restriction (tcp/udp); None = any
    rate_limit: Optional[float] = None
    max_concurrency: Optional[int] = None
    restrictions: dict = field(default_factory=dict)
    label: Optional[str] = None

    def host_matches(self, host: str, ip) -> bool:
        if self.kind == "host":
            return host == self.host
        if self.kind == "wildcard" or (self.kind == "url" and self.url_wildcard):
            return host != self.host and host.endswith("." + self.host)
        if self.kind == "url":
            return host == self.host
        if self.kind in ("ip", "cidr"):
            return ip is not None and ip in self.net
        return False

    def to_dict(self) -> dict:
        d = {"kind": self.kind, "source": self.source}
        for k in ("host", "scheme", "path", "rate_limit", "max_concurrency", "label"):
            if getattr(self, k) not in (None, False):
                d[k] = getattr(self, k)
        if self.url_wildcard:
            d["url_wildcard"] = True
        if self.net is not None:
            d["net"] = str(self.net)
        if self.ports:
            d["ports"] = sorted(self.ports)
        if self.schemes:
            d["schemes"] = sorted(self.schemes)
        if self.protocols:
            d["protocols"] = sorted(self.protocols)
        if self.restrictions:
            d["restrictions"] = self.restrictions
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        return cls(kind=d["kind"], source=d["source"], host=d.get("host"),
                   net=ipaddress.ip_network(d["net"], strict=False) if d.get("net") else None,
                   scheme=d.get("scheme"), path=d.get("path"), url_wildcard=d.get("url_wildcard", False),
                   ports=frozenset(d["ports"]) if d.get("ports") else None,
                   schemes=frozenset(d["schemes"]) if d.get("schemes") else None,
                   protocols=frozenset(d["protocols"]) if d.get("protocols") else None, rate_limit=d.get("rate_limit"),
                   max_concurrency=d.get("max_concurrency"), restrictions=d.get("restrictions") or {},
                   label=d.get("label"))


def _parse_ports(v) -> Optional[frozenset]:
    if v in (None, "", []):
        return None
    items = v if isinstance(v, list) else str(v).split(",")
    out = set()
    for it in items:
        s = str(it).strip()
        if re.fullmatch(r"\d+-\d+", s):
            a, b = map(int, s.split("-"))
            if not (1 <= a <= b <= 65535) or b - a > 10000:
                raise ScopeError(f"invalid port range {s!r}")
            out |= set(range(a, b + 1))
        elif s.isdigit() and 1 <= int(s) <= 65535:
            out.add(int(s))
        else:
            raise ScopeError(f"invalid port {s!r}")
    return frozenset(out)


def _host_or_wildcard(text: str, source: str, warnings: list) -> Rule:
    t = text.strip()
    if "*" in t:
        if not t.startswith("*.") or "*" in t[2:]:
            raise ScopeError(f"unsupported wildcard {source!r}: only a leading '*.' label is allowed")
        base = norm_host(t[2:])
        if not valid_hostname(base):
            raise ScopeError(f"invalid wildcard base in {source!r}")
        if base.count(".") < 1:
            raise ScopeError(f"wildcard {source!r} is too broad (covers a whole TLD)")
        return Rule("wildcard", source, host=base)
    h = norm_host(t)
    ip = as_ip(h)
    if ip is not None:
        return Rule("ip", source, host=str(ip), net=ipaddress.ip_network(str(ip)))
    if not valid_hostname(h):
        raise ScopeError(f"invalid hostname {source!r}")
    return Rule("host", source, host=h)


def _parse_protocols(v) -> Optional[frozenset]:
    if v in (None, "", []):
        return None
    items = v if isinstance(v, (list, tuple, set)) else str(v).split(",")
    out = frozenset(str(x).strip().lower() for x in items if str(x).strip())
    if out - PROTOCOLS:
        raise ScopeError(f"unsupported protocols {sorted(out - PROTOCOLS)} (tcp/udp only)")
    return out or None


def parse_entry(entry, warnings: list, legacy: bool = False, strict: bool = False) -> list[Rule]:
    """One scope entry (string or mapping) -> one or more rules.

    strict (CTF inline scope): exact hosts only (no implied subdomains), and an
    entry that names ports authorizes TCP only unless it states a protocol
    (`host:5000/udp`, or `protocols: [udp]` in a mapping)."""
    extra: dict = {}
    if isinstance(entry, dict):
        unknown = set(entry) - _ALLOWED_ENTRY_KEYS
        if unknown:
            raise ScopeError(f"unknown keys {sorted(unknown)} in entry {entry!r}")
        keys = [k for k in ("target", "host", "url", "ip", "cidr") if entry.get(k)]
        if len(keys) != 1:
            raise ScopeError(f"entry needs exactly one of target/host/url/ip/cidr: {entry!r}")
        text = str(entry[keys[0]]).strip()
        extra = entry
    elif isinstance(entry, (str, int)):
        text = str(entry).strip()
    else:
        raise ScopeError(f"unsupported entry {entry!r}")
    if not text:
        raise ScopeError("empty scope entry")
    source = text
    ports = _parse_ports(extra.get("ports"))
    protocols = _parse_protocols(extra.get("protocols"))
    rules: list[Rule] = []
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        m_proto = _PROTO_SUFFIX.match(text)
        if m_proto:
            text = m_proto.group("body")
            protocols = (protocols or frozenset()) | frozenset({m_proto.group("proto").lower()})

    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        p = urlsplit(text)
        scheme = p.scheme.lower()
        if scheme not in ("http", "https"):
            raise ScopeError(f"unsupported URL scheme in {source!r}")
        if _BAD_AUTH.search(p.netloc) or not p.hostname:
            raise ScopeError(f"invalid URL authority in {source!r} (userinfo/backslash/whitespace not allowed)")
        hostpart = p.hostname
        wild = hostpart.startswith("*.")
        if "*" in hostpart and not wild:
            raise ScopeError(f"unsupported wildcard in URL {source!r}")
        host = norm_host(hostpart[2:] if wild else hostpart)
        if not (valid_hostname(host) or as_ip(host)):
            raise ScopeError(f"invalid URL host in {source!r}")
        try:
            port = p.port or DEFAULT_PORTS[scheme]
        except ValueError:
            raise ScopeError(f"invalid port in {source!r}")
        if p.query or p.fragment:
            warnings.append(f"{source!r}: query/fragment ignored for matching")
        if legacy and not strict:  # historical behaviour: URL in an inline list authorized its host
            return [Rule("host", source, host=host) if not as_ip(host) else
                    Rule("ip", source, host=host, net=ipaddress.ip_network(host))]
        rules.append(Rule("url", source, host=host, scheme=scheme, path=_prefix_norm(p.path or "/"),
                          url_wildcard=wild, ports=ports or frozenset({port})))
    elif "/" in text and as_ip(text.split("/")[0]) is not None:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise ScopeError(f"invalid CIDR {source!r}")
        if str(net) != text:
            warnings.append(f"{source!r} normalized to {net} (host bits set)")
        if (net.version == 4 and net.prefixlen < 16) or (net.version == 6 and net.prefixlen < 32):
            warnings.append(f"{source!r} is a very large range")
        rules.append(Rule("cidr", source, net=net, ports=ports))
    else:
        m = re.match(r"^\[([0-9a-fA-F:.]+)\](?::(\d+))?$", text) or \
            (re.match(r"^([^:\[\]]+):(\d+)$", text) if text.count(":") == 1 else None)
        if m:
            text, port = m.group(1), m.group(2)
            if port:
                ports = (ports or frozenset()) | frozenset({int(port)})
        r = _host_or_wildcard(text, source, warnings)
        r.ports = ports
        rules.append(r)
        if legacy and not strict and r.kind == "host":  # historical inline lists: domain + its subdomains
            rules.append(Rule("wildcard", source, host=r.host, ports=ports))
    restr = extra.get("restrictions") or {}
    if set(restr) - _ALLOWED_RESTRICTIONS:
        raise ScopeError(f"unknown restrictions {sorted(set(restr) - _ALLOWED_RESTRICTIONS)} in {source!r}")
    if "methods" in restr:
        restr = {**restr, "methods": sorted({str(x).upper() for x in restr["methods"]})}
    schemes = None
    if extra.get("schemes"):
        schemes = frozenset(str(x).lower() for x in extra["schemes"])
        if schemes - {"http", "https"}:
            raise ScopeError(f"unsupported schemes {sorted(schemes - {'http', 'https'})} in {source!r}")
    if protocols is None and strict and ports:
        protocols = frozenset({"tcp"})  # a port without a protocol is a TCP port (fail-closed)
    for r in rules:
        if protocols is not None and r.kind != "url":
            r.protocols = protocols
        if schemes is not None:
            if r.kind == "url" and r.scheme not in schemes:
                raise ScopeError(f"{source!r}: URL scheme conflicts with schemes={sorted(schemes)}")
            r.schemes = schemes
        r.rate_limit = float(extra["rate_limit"]) if extra.get("rate_limit") else None
        r.max_concurrency = int(extra["max_concurrency"]) if extra.get("max_concurrency") else None
        r.restrictions = dict(restr)
        r.label = extra.get("label")
    return rules


# ====================================================================== target parsing


@dataclass
class Target:
    host: str
    ip: object
    port: Optional[int] = None
    scheme: Optional[str] = None
    path: Optional[str] = None          # None => host-level check
    net: object = None                  # CIDR target (range scans)
    raw: str = ""


def parse_target(target: str, port: Optional[int] = None) -> Target:
    t = (target or "").strip()
    if not t:
        raise ScopeError("empty target")
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", t):
        p = urlsplit(t)
        scheme = p.scheme.lower()
        if scheme not in DEFAULT_PORTS:
            raise ScopeError(f"unsupported scheme {scheme!r}")
        if _BAD_AUTH.search(p.netloc) or not p.hostname:
            raise ScopeError("invalid URL authority (userinfo/backslash/whitespace)")
        host = norm_host(p.hostname)
        try:
            prt = p.port or DEFAULT_PORTS[scheme]
        except ValueError:
            raise ScopeError("invalid port")
        sch = {"ws": "http", "wss": "https"}.get(scheme, scheme)
        return Target(host, as_ip(host), prt, sch, p.path or "/", raw=t)
    if "/" in t and as_ip(t.split("/")[0]) is not None:
        net = ipaddress.ip_network(t, strict=False)
        return Target(str(net), None, port, net=net, raw=t)
    m = re.match(r"^\[([0-9a-fA-F:.]+)\](?::(\d+))?$", t)
    if m:
        host, prt = m.group(1), m.group(2)
    elif t.count(":") == 1:
        host, _, prt = t.partition(":")
        if not prt.isdigit():
            raise ScopeError(f"invalid host:port {t!r}")
    else:
        host, prt = t, None
    if _BAD_AUTH.search(host):
        raise ScopeError(f"invalid host {host!r}")
    host = norm_host(host)
    ip = as_ip(host)
    if ip is None and not valid_hostname(host):
        raise ScopeError(f"invalid host {host!r}")
    return Target(host, ip, int(prt) if prt else port, raw=t)


# ====================================================================== policy


@dataclass
class Decision:
    status: str                       # in_scope | out_of_scope | excluded | unscoped
    allowed: bool
    reason: str
    rule: Optional[str] = None
    exclusion: Optional[str] = None
    ports: Optional[list] = None              # allowed ports at host level (None = any)
    protocols: Optional[list] = None          # allowed transports at host level (None = any)
    excluded_ports: list = field(default_factory=list)
    path_restricted: bool = False             # host has path-level rules (allow or exclude)
    rate_limit: Optional[float] = None
    max_concurrency: Optional[int] = None
    restrictions: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v not in (None, [], {}, False) or k in ("allowed",)}


class ScopePolicy:
    def __init__(self, allow: list[Rule], deny: list[Rule], defaults: Optional[dict] = None,
                 source: str = "inline", sha256: Optional[str] = None, program: Optional[str] = None,
                 enforce_allow: bool = True):
        self.allow, self.deny = allow, deny
        self.defaults = defaults or {}
        self.source, self.sha256, self.program = source, sha256, program
        self.integrity_error: Optional[str] = None

    @property
    def empty(self) -> bool:
        return not self.allow

    # ---- exclusions (conservative) ----
    def _excluded(self, t: Target) -> tuple[Optional[Rule], list, bool]:
        """(matching exclusion, port-only exclusions for this host, path exclusions exist)."""
        excl_ports, path_ex = [], False
        variants = path_variants(t.path) if t.path is not None else None
        for r in self.deny:
            if t.net is not None:
                if r.net is not None and t.net.overlaps(r.net) and not r.ports:
                    return r, [], False
                if r.kind in ("host", "wildcard", "url"):
                    continue
            if not r.host_matches(t.host, t.ip):
                continue
            if r.kind == "url":
                path_ex = True
                if variants is None:
                    continue                      # host-level check: path exclusion recorded only
                if r.ports and r.ports != frozenset({DEFAULT_PORTS.get(r.scheme, 0)}) and \
                        t.port not in r.ports:
                    continue
                if any(under(v, r.path, fold=True) for v in variants):
                    return r, [], True
                continue
            if r.ports:
                if t.port is None:
                    excl_ports += sorted(r.ports)
                    continue
                if t.port not in r.ports:
                    continue
            return r, [], path_ex
        return None, sorted(set(excl_ports)), path_ex

    # ---- main decision ----
    def check(self, target: str, port: Optional[int] = None, method: Optional[str] = None,
              protocol: Optional[str] = None) -> Decision:
        if self.integrity_error:
            return Decision("out_of_scope", False, self.integrity_error)
        try:
            t = parse_target(target, port)
        except (ScopeError, ValueError) as e:
            return Decision("out_of_scope", False, f"invalid target {target!r}: {e}")
        ex, excl_ports, path_ex = self._excluded(t)
        if ex is not None:
            return Decision("excluded", False, f"{target!r} is explicitly excluded by out_of_scope rule "
                                               f"{ex.source!r} (exclusions always win)", exclusion=ex.source)
        if self.empty:
            return Decision("out_of_scope", False, "scope is empty — nothing is authorized (fail-closed)")
        matched: list[Rule] = []
        host_level_url_only = False
        if t.net is not None:  # range target: must lie entirely inside one allowed network
            for r in self.allow:
                if r.kind in ("cidr", "ip") and t.net.version == r.net.version and t.net.subnet_of(r.net):
                    matched.append(r)
        else:
            variants = path_variants(t.path) if t.path is not None else None
            for r in self.allow:
                if not r.host_matches(t.host, t.ip):
                    continue
                if r.kind == "url":
                    if variants is None:
                        host_level_url_only = True
                        continue
                    if t.scheme != r.scheme or t.port not in (r.ports or set()):
                        continue
                    if all(under(v, r.path) for v in variants):
                        matched.append(r)
                    continue
                if r.ports and t.port is not None and t.port not in r.ports:
                    continue
                if r.schemes and t.scheme is not None and t.scheme not in r.schemes:
                    continue
                proto = (protocol or ("tcp" if t.scheme else None))
                if r.protocols and proto and proto.lower() not in r.protocols:
                    continue
                matched.append(r)
        if not matched:
            if host_level_url_only:
                return Decision("out_of_scope", False,
                                f"{t.host} is only authorized for specific URL paths "
                                f"({', '.join(r.source for r in self.allow if r.kind == 'url' and r.host_matches(t.host, t.ip))}); "
                                "host-level operations (port scans, whole-host crawls) are not authorized",
                                path_restricted=True)
            return Decision("out_of_scope", False, f"{target!r} does not match any in_scope rule")
        # merge restrictions: safest wins
        rates = [r.rate_limit for r in matched if r.rate_limit] + \
            ([self.defaults["rate_limit"]] if self.defaults.get("rate_limit") else [])
        concs = [r.max_concurrency for r in matched if r.max_concurrency] + \
            ([self.defaults["max_concurrency"]] if self.defaults.get("max_concurrency") else [])
        restr: dict = {}
        for src in [self.defaults.get("restrictions") or {}] + [r.restrictions for r in matched]:
            if "methods" in src:
                ms = set(src["methods"])
                restr["methods"] = sorted(ms & set(restr["methods"])) if "methods" in restr else sorted(ms)
            if src.get("forbid_tools"):
                restr["forbid_tools"] = sorted(set(restr.get("forbid_tools", [])) | set(src["forbid_tools"]))
            if "allow_state_change" in src:
                restr["allow_state_change"] = restr.get("allow_state_change", True) and bool(src["allow_state_change"])
        host_rules = [r for r in matched if r.kind != "url"]
        port_sets = [r.ports for r in host_rules if r.ports]
        ports = None
        if host_rules and all(r.ports for r in host_rules):
            ports = sorted(set().union(*port_sets))
        if t.port is None and ports is None and port_sets and len(port_sets) < len(host_rules):
            ports = None  # an unrestricted rule also matches
        protocols = None
        if host_rules and all(r.protocols for r in host_rules):
            protocols = sorted(set().union(*[r.protocols for r in host_rules]))
        path_restricted = path_ex or any(r.kind == "url" and r.host_matches(t.host, t.ip) for r in self.allow) \
            or any(r.kind == "url" for r in matched)
        if method and restr.get("methods") and method.upper() not in restr["methods"]:
            return Decision("out_of_scope", False, f"method {method.upper()} not permitted for {target!r} "
                                                   f"(allowed: {restr['methods']})", rule=matched[0].source,
                            restrictions=restr)
        return Decision("in_scope", True, f"matches in_scope rule {matched[0].source!r}", rule=matched[0].source,
                        ports=ports, protocols=protocols, excluded_ports=excl_ports, path_restricted=path_restricted,
                        rate_limit=min(rates) if rates else None, max_concurrency=min(concs) if concs else None,
                        restrictions=restr)

    def is_excluded(self, target: str, port: Optional[int] = None) -> Optional[str]:
        try:
            t = parse_target(target, port)
        except (ScopeError, ValueError):
            return None
        ex, _, _ = self._excluded(t)
        return ex.source if ex else None

    def covers_subdomains_of(self, domain: str) -> bool:
        d = norm_host(domain)
        return any(r.kind == "wildcard" and (r.host == d or d.endswith("." + r.host)) for r in self.allow)

    def summary(self) -> dict:
        return {"source": self.source, "program": self.program, "sha256": self.sha256,
                "in_scope": [r.source for r in self.allow], "out_of_scope": [r.source for r in self.deny],
                "defaults": self.defaults, "rules": len(self.allow) + len(self.deny),
                "integrity_error": self.integrity_error}

    def to_normalized(self) -> dict:
        return {"schema": SCHEMA, "program": self.program, "source": self.source, "sha256": self.sha256,
                "defaults": self.defaults, "in_scope": [r.to_dict() for r in self.allow],
                "out_of_scope": [r.to_dict() for r in self.deny]}

    @classmethod
    def from_normalized(cls, d: dict) -> "ScopePolicy":
        return cls([Rule.from_dict(x) for x in d.get("in_scope", [])],
                   [Rule.from_dict(x) for x in d.get("out_of_scope", [])],
                   d.get("defaults") or {}, d.get("source", "file"), d.get("sha256"), d.get("program"))


def parse_document(doc: dict, source: str = "file", sha256: Optional[str] = None) -> tuple[ScopePolicy, list]:
    if not isinstance(doc, dict):
        raise ScopeError("scope file must be a YAML mapping")
    unknown = set(doc) - _ALLOWED_TOP
    if unknown:
        raise ScopeError(f"unknown top-level keys {sorted(unknown)}")
    errors, warnings, allow, deny = [], [], [], []
    for key, bucket in (("in_scope", allow), ("out_of_scope", deny)):
        for i, e in enumerate(doc.get(key) or []):
            try:
                bucket.extend(parse_entry(e, warnings))
            except ScopeError as ex:
                errors.append(f"{key}[{i}]: {ex}")
    defaults = doc.get("defaults") or {}
    if set(defaults) - {"rate_limit", "max_concurrency", "restrictions"}:
        errors.append(f"unknown defaults keys {sorted(set(defaults) - {'rate_limit', 'max_concurrency', 'restrictions'})}")
    if set(defaults.get("restrictions") or {}) - _ALLOWED_RESTRICTIONS:
        errors.append("unknown default restrictions")
    if not allow and not errors:
        errors.append("in_scope is empty")
    if errors:
        raise ScopeError(f"{len(errors)} scope error(s)", errors)
    return ScopePolicy(allow, deny, defaults, source, sha256, doc.get("program")), warnings


def policy_from_list(entries: list, strict: bool = False) -> ScopePolicy:
    """Inline scope (session_start(scope=[...]) / --scope / config).

    Bug bounty (strict=False): a bare domain keeps its historical meaning
    (domain + subdomains). CTF (strict=True, v1.0.1): exact hosts only, ports
    restrict, a port without a protocol is TCP. Junk entries authorize nothing."""
    allow, warnings = [], []
    for e in entries or []:
        try:
            allow.extend(parse_entry(e, warnings, legacy=True, strict=strict))
        except ScopeError:
            continue
    return ScopePolicy(allow, [], source="inline")


def validate_inline(entries: list, strict: bool = True) -> list[str]:
    """Errors for an inline scope list (empty list = valid). CTF session_start
    refuses invalid entries instead of silently dropping them."""
    errors, warnings = [], []
    for i, e in enumerate(entries or []):
        try:
            parse_entry(e, warnings, legacy=True, strict=strict)
        except ScopeError as ex:
            errors.append(f"scope[{i}] {e!r}: {ex}")
    return errors


# ====================================================================== name resolution (CTF)
#
# Resolution never AUTHORIZES anything. It only restricts: a hostname target
# is usable at an execution boundary only when it resolves and EVERY address it
# resolves to is either recorded for it at session_start (the operator-verified
# association) or itself authorized by an IP/CIDR rule for the same port.

RESOLVER = None            # test hook: callable(host) -> list[str]
_RES_CACHE: dict = {}
_RES_TTL = 60.0


def resolve_host(host: str) -> list[str]:
    """Addresses `host` resolves to (system resolver incl. /etc/hosts), [] if
    it does not resolve. Cached briefly; IP literals return themselves."""
    import socket
    import time as _time
    h = norm_host(host)
    ip = as_ip(h)
    if ip is not None:
        return [str(ip)]
    if RESOLVER is not None:
        return sorted({str(as_ip(a) or a) for a in (RESOLVER(h) or [])})
    hit = _RES_CACHE.get(h)
    if hit and _time.monotonic() - hit[0] < _RES_TTL:
        return list(hit[1])
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
        addrs = sorted({str(as_ip(i[4][0]) or i[4][0]) for i in infos})
    except (socket.gaierror, UnicodeError, OSError):
        addrs = []
    _RES_CACHE[h] = (_time.monotonic(), addrs)
    return list(addrs)


def recorded_resolution(slug: Optional[str]) -> dict:
    """{hostname: [ips]} recorded for the engagement at session_start."""
    if not slug:
        return {}
    import session as sessionmod
    try:
        st = sessionmod._load_state(slug) or {}
    except (OSError, ValueError):
        return {}
    rr = st.get("scope_resolution") or {}
    return {norm_host(k): [str(x) for x in v] for k, v in rr.items() if isinstance(v, list)}


# ====================================================================== per-engagement storage


def _scope_dir(slug: str) -> Path:
    import session as sessionmod
    d = sessionmod.SESSIONS_DIR / slug / "scope"
    d.mkdir(parents=True, exist_ok=True)
    return d


def import_scope_file(path: str, engagement: Optional[str] = None) -> dict:
    """Validate, preserve (byte-for-byte + SHA-256) and normalize a scope file
    into ONE engagement. Raises ScopeError with all validation errors."""
    import session as sessionmod
    slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
    if not slug:
        raise ScopeError("no engagement: pass engagement= or start one first")
    src = Path(path).expanduser()
    raw = src.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    try:
        doc = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as e:
        raise ScopeError(f"scope file is not valid UTF-8 YAML: {e}")
    policy, warnings = parse_document(doc, source="file", sha256=sha)
    d = _scope_dir(slug)
    orig = d / f"original-{sha[:12]}{src.suffix or '.yaml'}"
    if not orig.exists():
        tmp = orig.with_suffix(orig.suffix + ".tmp")
        tmp.write_bytes(raw)
        tmp.replace(orig)
        os.chmod(orig, 0o444)
    norm = policy.to_normalized()
    norm.update({"engagement": slug, "original_path": str(orig), "source_path": str(src.resolve()),
                 "imported_at": _now(), "warnings": warnings})
    tmp = d / "normalized.json.tmp"
    tmp.write_text(json.dumps(norm, indent=1))
    tmp.replace(d / "normalized.json")
    with open(d / "history.ndjson", "a") as f:
        f.write(json.dumps({"ts": _now(), "sha256": sha, "source_path": str(src.resolve()),
                            "rules": len(policy.allow) + len(policy.deny)}) + "\n")
    _CACHE.pop(slug, None)
    return {"status": "ok", "engagement": slug, "sha256": sha, "original_path": str(orig),
            "normalized_path": str(d / "normalized.json"), "in_scope": [r.source for r in policy.allow],
            "out_of_scope": [r.source for r in policy.deny], "defaults": policy.defaults, "warnings": warnings}


_CACHE: dict = {}


def load_engagement_policy(slug: str) -> Optional[ScopePolicy]:
    """The engagement's file-based policy (None if it has none). The original
    file's SHA-256 is verified; tampering fails closed."""
    import session as sessionmod
    p = sessionmod.SESSIONS_DIR / slug / "scope" / "normalized.json"
    if not p.exists():
        return None
    key = (str(sessionmod.SESSIONS_DIR), slug)
    st = (p.stat().st_mtime_ns,)
    try:  # include the preserved original: any change to it forces re-verification
        orig_path = json.loads(p.read_text()).get("original_path", "")
        o = Path(orig_path).stat()
        st += (o.st_mtime_ns, o.st_size, o.st_ino)
    except (OSError, ValueError):
        st += ("missing",)
    hit = _CACHE.get(slug)
    if hit and hit[0] == key and hit[1] == st:
        return hit[2]
    try:
        d = json.loads(p.read_text())
        pol = ScopePolicy.from_normalized(d)
        orig = Path(d.get("original_path", ""))
        if not orig.exists() or hashlib.sha256(orig.read_bytes()).hexdigest() != d.get("sha256"):
            pol.integrity_error = ("scope integrity failure: the preserved original scope file is missing or "
                                   "was modified — re-import it explicitly (fail-closed)")
        if d.get("engagement") and d["engagement"] != slug:
            pol.integrity_error = "scope file belongs to another engagement (fail-closed)"
    except (ValueError, KeyError, OSError) as e:
        pol = ScopePolicy([], [], source="file")
        pol.integrity_error = f"scope file unreadable: {e} (fail-closed)"
    _CACHE[slug] = (key, st, pol)
    return pol


def active_policy(cfg=None) -> tuple[Optional[ScopePolicy], str]:
    """(policy, origin) for the process's pinned engagement. A file policy wins;
    otherwise the inline config scope — but only if it belongs to this
    engagement (or is static config), so scopes never leak across engagements."""
    import session as sessionmod
    from config import get_config
    cfg = cfg or get_config()
    slug = sessionmod.get_current_engagement()
    if slug:
        pol = load_engagement_policy(slug)
        if pol is not None:
            return pol, f"file:{slug}"
    owner = getattr(cfg, "scope_owner", None)
    strict = bool(getattr(cfg, "is_ctf", False))
    if cfg.scope and not (owner and owner != slug):
        return policy_from_list(cfg.scope, strict=strict), "inline"
    # CTF: the engagement's persisted effective scope (session_start pins the
    # supplied target, /32 or /128, into state.json). Without this a fresh
    # process (resume, CLI, auto-checkpoint) saw no scope at all: evidence was
    # labelled 'unscoped' and the checkpoint hash flipped to null, which
    # reported a false SCOPE CHANGED. Bug bounty never falls back to stored
    # state: its inline scope must be (re)applied explicitly (fail-closed).
    if slug and getattr(cfg, "is_ctf", False):
        saved = _engagement_state_scope(slug)
        if saved:
            return policy_from_list(saved, strict=True), "inline"
    if owner and owner != slug:
        return None, f"inline scope belongs to engagement {owner!r}, not {slug!r}"
    return None, "none"


def active_inline_entries(cfg=None) -> Optional[list]:
    """The inline entry list behind active_policy() (None for file scopes / no scope)."""
    import session as sessionmod
    from config import get_config
    cfg = cfg or get_config()
    slug = sessionmod.get_current_engagement()
    if slug and load_engagement_policy(slug) is not None:
        return None
    owner = getattr(cfg, "scope_owner", None)
    if cfg.scope and not (owner and owner != slug):
        return [str(e) for e in cfg.scope]
    if slug and getattr(cfg, "is_ctf", False):
        return _engagement_state_scope(slug) or None
    return None


def scope_identity(entries: list, strict: bool) -> dict:
    """Hash identity of an inline scope: v2 = the canonical ENTRY LIST (stable
    across engine versions); legacy = v1.0.0's normalized-rules hash, kept so a
    checkpoint written by v1.0.0 for the very same list is recognised."""
    canon = json.dumps({"schema": "pentest-mcp/inline-scope/v2", "strict": bool(strict),
                        "entries": sorted({str(e).strip() for e in entries})}, sort_keys=True,
                       separators=(",", ":"))
    legacy_pol = policy_from_list(entries, strict=False).to_normalized()
    legacy = json.dumps(legacy_pol, separators=(",", ":"), ensure_ascii=False, default=str)  # == v1.0.0
    return {"sha256": hashlib.sha256(canon.encode()).hexdigest(),
            "legacy_sha256": hashlib.sha256(legacy.encode()).hexdigest()}


def _engagement_state_scope(slug: str) -> list:
    """The effective scope persisted by session_start for `slug` ([] if none)."""
    import session as sessionmod
    try:
        st = sessionmod._load_state(slug) or {}
    except (OSError, ValueError):
        return []
    sc = st.get("scope") or []
    return [str(e) for e in sc] if isinstance(sc, list) else []


# ====================================================================== validation records & interfaces


def record_validation(slug: Optional[str], path: str, ok: bool, errors: list, warnings: list,
                      sha256: Optional[str] = None) -> None:
    """Persist a validation result into the engagement's scope history."""
    if not slug:
        return
    d = _scope_dir(slug)
    with open(d / "validations.ndjson", "a") as f:
        f.write(json.dumps({"ts": _now(), "path": str(path), "sha256": sha256, "ok": ok,
                            "errors": errors, "warnings": warnings}) + "\n")


def scope_validate(path: str, engagement: Optional[str] = None) -> dict:
    """Validate a scope file WITHOUT applying it. The result is recorded in the
    active (or given) engagement's scope history when one exists."""
    import session as sessionmod
    slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
    src = Path(path).expanduser()
    try:
        raw = src.read_bytes()
    except OSError as e:
        return {"status": "error", "valid": False, "errors": [f"cannot read {path}: {e}"]}
    sha = hashlib.sha256(raw).hexdigest()
    try:
        doc = yaml.safe_load(raw.decode("utf-8"))
        pol, warnings = parse_document(doc, sha256=sha)
    except ScopeError as e:
        record_validation(slug, path, False, e.errors, [], sha)
        return {"status": "ok", "valid": False, "sha256": sha, "errors": e.errors}
    except (UnicodeDecodeError, yaml.YAMLError) as e:
        record_validation(slug, path, False, [str(e)], [], sha)
        return {"status": "ok", "valid": False, "sha256": sha, "errors": [f"invalid YAML: {e}"]}
    record_validation(slug, path, True, [], warnings, sha)
    return {"status": "ok", "valid": True, "sha256": sha, "warnings": warnings, "program": pol.program,
            "in_scope_rules": len(pol.allow), "out_of_scope_rules": len(pol.deny),
            "preview": {"in_scope": [r.source for r in pol.allow][:50], "out_of_scope": [r.source for r in pol.deny][:50]},
            "note": "Not applied. Use session_start(..., scope_file=path) to bind it to an engagement."}


def scope_show(engagement: Optional[str] = None) -> dict:
    """Full normalized policy of the active engagement (rules, defaults,
    restrictions, provenance, integrity)."""
    import session as sessionmod
    from config import get_config
    slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
    cfg = get_config()
    if engagement:
        pol = load_engagement_policy(slug)
        origin = f"file:{slug}" if pol else "none"
    else:
        pol, origin = active_policy(cfg)
    out = {"status": "ok", "engagement": slug, "mode": cfg.mode, "origin": origin}
    if pol is None:
        out["policy"] = None
        out["note"] = ("no scope — bugbounty operations fail closed" if cfg.is_bugbounty
                       else "ctf mode: operator-trusted, no scope file")
        return out
    out["policy"] = pol.to_normalized()
    out["integrity_error"] = pol.integrity_error
    if slug:
        p = sessionmod.SESSIONS_DIR / slug / "scope" / "normalized.json"
        if p.exists():
            d = json.loads(p.read_text())
            out["provenance"] = {k: d.get(k) for k in ("sha256", "original_path", "source_path", "imported_at",
                                                     "warnings")}
            hist = sessionmod.SESSIONS_DIR / slug / "scope" / "history.ndjson"
            out["history"] = [json.loads(x) for x in hist.read_text().splitlines()][-10:] if hist.exists() else []
    return out


def scope_summary(engagement: Optional[str] = None) -> dict:
    """Compact scope overview (token-efficient)."""
    full = scope_show(engagement)
    pol = full.get("policy")
    if not pol:
        return {k: full[k] for k in ("status", "engagement", "mode", "origin")} | {"note": full.get("note")}
    def count(kind, rules):
        return sum(1 for r in rules if r["kind"] == kind)
    return {"status": "ok", "engagement": full["engagement"], "mode": full["mode"], "origin": full["origin"],
            "program": pol.get("program"), "sha256": pol.get("sha256"),
            "in_scope": {k: count(k, pol["in_scope"]) for k in ("host", "wildcard", "ip", "cidr", "url")},
            "out_of_scope": len(pol["out_of_scope"]),
            "restricted_targets": sum(1 for r in pol["in_scope"] if r.get("ports") or r.get("restrictions")
                                      or r.get("rate_limit") or r.get("schemes")),
            "defaults": pol.get("defaults"), "integrity_ok": not full.get("integrity_error"),
            "integrity_error": full.get("integrity_error")}


def scope_check(target: str, port: Optional[int] = None, method: Optional[str] = None,
                protocol: Optional[str] = None, resolve: bool = False) -> dict:
    """Explain the central decision for one target (what every tool will get).
    With resolve=True (CTF) the execution-boundary decision is shown, including
    the hostname -> address association check (one local name lookup)."""
    from config import get_config
    cfg = get_config()
    d = cfg.authorize(target, port, protocol, method) if resolve else cfg.scope_check(target, port, method, protocol)
    pol, origin = active_policy(cfg)
    return {"status": "ok", "target": target, "port": port, "protocol": protocol, "method": method,
            "mode": cfg.mode, "policy_origin": origin, "execution_check": bool(resolve), **d.to_dict()}
