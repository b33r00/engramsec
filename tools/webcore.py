"""Shared core for P6 web enumeration & attack-surface discovery.

Every P6 tool (web_dir_scan, vhost_enum, sitemap_build, endpoint_inventory,
http_repeat, http_diff, jwt_analyze, screenshot_capture) builds on the
primitives here, so policy lives in exactly one place:

  * scope_gate / cname_gate   — enforce scope before EVERY request (fail-closed
                                in bugbounty mode without scope); a hostname
                                that is a CNAME alias of an out-of-scope name is
                                refused (CNAME scope boundary). Discovered
                                hosts are never added to scope.
  * method_gate               — GET/HEAD/OPTIONS by default; any other method
                                needs explicit approval (approve_state_change).
  * LIMITER                   — centralized rate limiting + concurrency for
                                every native request (config.rate_limit /
                                config.threads); rate_flags() maps the same
                                policy onto external tools (ffuf/ferox/...).
  * fetch()                   — the single native HTTP client: no automatic
                                redirects; each hop is re-validated against the
                                CURRENT scope before it is requested. Fixed,
                                honest User-Agent; no WAF-evasion features.
  * normalize_url / template_path / discovery()
                              — the shared normalized JSON schema
                                (pentest-mcp/web-discovery/v1) all tools emit.
  * parsers                   — robots.txt, sitemap.xml, HTML links/forms,
                                JavaScript endpoint extraction.
  * sanitize_*                — redaction of credentials/tokens before anything
                                is returned, traced or put in a capsule. Raw
                                evidence stays verbatim and local (P4 rule).
  * finalize()                — the shared tail: inventory upsert, P4
                                observations (always CANDIDATE — scanner output
                                is never auto-verified), P5 trace via
                                trace.finalize_tool, run-cache bookkeeping.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import html as htmlmod
import ipaddress
import json
import posixpath
import re
import time
import uuid
from contextlib import asynccontextmanager
from html.parser import HTMLParser
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit

import httpx

import evidence
import inventory
import trace as tracemod
from config import get_config

USER_AGENT = "ctf-recon/0.6 (+authorized security testing)"
DISCOVERY_SCHEMA = "pentest-mcp/web-discovery/v1"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_BODY_STORE = 5 * 1024 * 1024      # full body kept in local evidence up to 5 MiB
MAX_REDIRECTS = 5

# ---- scope ----


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def host_of(url_or_host: str) -> Optional[str]:
    s = (url_or_host or "").strip()
    if not s:
        return None
    if "://" not in s:
        s = "http://" + s
    try:
        return (urlsplit(s).hostname or "").lower() or None
    except ValueError:
        return None


def scope_status(url_or_host: str) -> str:
    return get_config().scope_status(url_or_host)


def scope_gate(url_or_host: str, method: Optional[str] = None, tool: Optional[str] = None,
               port: Optional[int] = None, protocol: Optional[str] = None) -> Optional[str]:
    """Fail-closed scope check against the CURRENT engagement policy (config.
    scope_check -> scope.py): exclusions win, URL/path/port/scheme/method rules
    and per-target forbidden tools apply. Returns a denial reason or None."""
    cfg = get_config()
    d = cfg.authorize(url_or_host, port, protocol or "tcp", method)
    if not d.allowed:
        if d.status in ("excluded",) or "non-empty scope" in d.reason or "method" in d.reason \
                or "requires an engagement scope" in d.reason:
            return d.reason
        return f"target {url_or_host!r} is out of scope for {cfg.mode} mode. ({d.reason})"
    if tool and tool in ((d.restrictions or {}).get("forbid_tools") or []):
        return f"tool {tool!r} is forbidden for {url_or_host!r} by the scope file"
    return None


def scope_decision(url_or_host: str, port: Optional[int] = None):
    return get_config().scope_check(url_or_host, port)


# Test hook: an async callable host -> list[str] of CNAME targets. None = dig.
CNAME_RESOLVER = None
_CNAME_CACHE: dict[str, list[str]] = {}


async def _resolve_cname(host: str) -> list[str]:
    if CNAME_RESOLVER is not None:
        return list(await CNAME_RESOLVER(host))
    if host in _CNAME_CACHE:
        return _CNAME_CACHE[host]
    from tools import dns as dnsmod  # lazy: dns pulls in subprocess plumbing
    res = await dnsmod._dig_short(host, "CNAME", timeout=6)
    vals = [v.strip().rstrip(".").lower() for v in res.get("values", []) if v.strip()]
    _CNAME_CACHE[host] = vals
    return vals


async def cname_gate(url_or_host: str) -> Optional[str]:
    """CNAME scope boundary (bugbounty only): an in-scope hostname that is an
    alias (directly or via a chain) for an out-of-scope name is refused —
    traffic would really land on infrastructure outside the program."""
    cfg = get_config()
    if cfg.is_ctf:
        return None
    host = host_of(url_or_host)
    if not host or _is_ip(host) or host == "localhost":
        return None
    seen, current = set(), host
    for _ in range(5):
        targets = await _resolve_cname(current)
        if not targets:
            return None
        nxt = targets[0]
        if nxt in seen:
            return None
        seen.add(nxt)
        if not cfg.in_scope(nxt):
            return (f"CNAME scope boundary: {host!r} is an alias for {nxt!r}, which is "
                    "out of scope — not requested (CNAME targets are never auto-authorized).")
        current = nxt
    return None


async def full_gate(url: str, method: Optional[str] = None, tool: Optional[str] = None,
                    port: Optional[int] = None, protocol: Optional[str] = None) -> Optional[str]:
    return scope_gate(url, method, tool, port, protocol) or await cname_gate(url)


def parser_mismatch(url: str) -> Optional[str]:
    """Refuse URLs whose host the HTTP client would parse differently from the
    scope engine (userinfo / backslash / IDN confusion)."""
    import scope as scopemod
    try:
        ours = scopemod.parse_target(url).host
        theirs = scopemod.norm_host(httpx.URL(url).host)
    except Exception as e:  # noqa: BLE001
        return f"unparsable URL {url!r}: {e}"
    if ours != theirs:
        return f"URL host ambiguity ({ours!r} vs client {theirs!r}) — refused"
    return None


def method_gate(method: str, approve_state_change: bool) -> Optional[str]:
    m = (method or "GET").upper()
    if m in SAFE_METHODS or approve_state_change:
        return None
    return (f"method {m} can alter target state; explicit approval required "
            "(approve_state_change=True). Default methods are GET/HEAD/OPTIONS.")


# ---- centralized rate limiting & concurrency ----


def effective_threads(requested: Optional[int] = None) -> int:
    cap = max(1, int(get_config().threads or 1))
    if requested:
        return max(1, min(int(requested), cap))
    return cap


def rate_flags(tool: str, threads: int, rate: Optional[float] = "config") -> list[str]:
    """Map a rate (the LEASED share of the engagement budget — see
    ratelimit.py) onto an external tool's own flags. `rate` defaults to the
    configured budget for callers that only want the flag shape."""
    if rate == "config":
        rate = get_config().rate_limit
    if rate:
        import ratelimit
        rate = ratelimit.paced(rate)
    r = max(1, int(rate)) if rate else None   # floor of the paced share: never above the lease
    out: list[str] = []
    if tool == "ffuf":
        out += ["-t", str(threads)]
        if r:
            out += ["-rate", str(r)]
    elif tool == "feroxbuster":
        out += ["-t", str(threads)]
        if r:  # ferox's --rate-limit is PER DIRECTORY; one concurrent dir keeps it global
            out += ["--rate-limit", str(r), "--scan-limit", "1"]
    elif tool == "gobuster":
        if r:  # gobuster only has per-thread delay: 1 thread @ 1/rate
            out += ["-t", "1", "--delay", f"{int(1000 / r)}ms"]
        else:
            out += ["-t", str(threads)]
    elif tool == "dirsearch":
        out += ["-t", str(threads)]
        if r:
            out += ["--max-rate", str(r)]
    elif tool == "katana":
        out += ["-c", str(threads)]
        if r:
            out += ["-rl", str(r)]
    elif tool == "wfuzz":  # wfuzz only has a per-thread delay: 1 thread @ 1/rate
        if r:
            out += ["-t", "1", "-s", f"{1.0 / r:.3f}"]
        else:
            out += ["-t", str(threads)]
    return out


def target_limits(target: Optional[str]) -> tuple[Optional[float], Optional[int]]:
    """Per-target (rate_limit, max_concurrency) from the scope policy."""
    if not target:
        return None, None
    try:
        d = get_config().scope_check(target)
    except Exception:  # noqa: BLE001
        return None, None
    return d.rate_limit, d.max_concurrency


@asynccontextmanager
async def external_rate(tool: str, timeout: float = 600.0, target: Optional[str] = None):
    """Lease a share of the engagement-wide rate budget for one external
    scanner run (cross-process), capped by the target's own scope rate limit.
    Yields the granted integer rate (None = no limit configured). Raises
    ratelimit.RateBudgetBusy if nothing frees up."""
    import ratelimit
    cap, _ = target_limits(target)
    if ratelimit.budget() is not None and ratelimit.budget() < 1:
        raise ratelimit.RateBudgetBusy("rate_limit < 1 req/s cannot be expressed by external "
                                       "scanners; use the native tools instead")
    await LIMITER.release_native()   # our own idle native lease must not block us
    lease = await ratelimit.acquire(tool, kind="external", min_rate=1.0, ttl=timeout + 120,
                                    wait_timeout=timeout, want=cap)
    try:
        rate = lease.rate if lease.rate else None
        if cap:
            rate = min(rate, cap) if rate else cap
        yield (max(1, int(rate)) if rate else None)
    finally:
        lease.release()


class _Limiter:
    """Per-process token bucket + concurrency cap (config.threads) for every
    native request. Its rate is a NATIVE LEASE on the engagement-wide budget
    (ratelimit.py), so native traffic and external scanners in any process
    never exceed config.rate_limit combined. The lease is released when the
    process goes idle. Re-binds per event loop (CLI: one asyncio.run/command)."""

    NATIVE_TTL = 30.0
    IDLE_RELEASE_S = 0.3

    def __init__(self):
        self._loop = None
        self._sem = None
        self._sem_size = None
        self._lock = None
        self._next = 0.0
        self._lease = None
        self._lease_refreshed = 0.0
        self._release_handle = None
        self._hosts: dict = {}
        self.requests = 0
        self.throttled = 0
        self.max_inflight = 0
        self._inflight = 0

    def _ensure(self):
        loop = asyncio.get_running_loop()
        size = effective_threads()
        if self._loop is not loop or self._sem_size != size:
            if self._loop is not loop and self._lease is not None:
                self._lease.release()   # lease from a finished event loop
                self._lease = None
            self._loop = loop
            self._sem = asyncio.Semaphore(size)
            self._sem_size = size
            self._lock = asyncio.Lock()

    def reset_stats(self):
        self.requests = self.throttled = self.max_inflight = 0
        self._next = 0.0

    async def _native_rate(self) -> Optional[float]:
        import ratelimit
        if ratelimit.budget() is None:
            return None
        if self._release_handle is not None:
            self._release_handle.cancel()
            self._release_handle = None
        now = time.monotonic()
        if self._lease is not None and not self._lease.released:
            if now - self._lease_refreshed > self.NATIVE_TTL / 3:
                self._lease.refresh(self.NATIVE_TTL)
                self._lease_refreshed = now
            return ratelimit.paced(self._lease.rate)
        self._lease = await ratelimit.acquire("native", kind="native", min_rate=min(1.0, ratelimit.budget()),
                                              ttl=self.NATIVE_TTL, wait_timeout=900)
        self._lease_refreshed = now
        self._next = max(self._next, now)
        return ratelimit.paced(self._lease.rate)

    def _schedule_release(self):
        if self._lease is None or self._inflight:
            return
        loop = asyncio.get_running_loop()
        if self._release_handle is not None:
            self._release_handle.cancel()
        self._release_handle = loop.call_later(self.IDLE_RELEASE_S, self._release_if_idle)

    def _release_if_idle(self):
        self._release_handle = None
        if self._inflight == 0 and self._lease is not None:
            self._lease.release()
            self._lease = None

    async def release_native(self):
        """Drop this process's native lease now if no request is in flight
        (called before an in-process external scanner leases the budget)."""
        if self._release_handle is not None:
            self._release_handle.cancel()
            self._release_handle = None
        if self._inflight == 0 and self._lease is not None:
            self._lease.release()
            self._lease = None

    @asynccontextmanager
    async def slot(self, host: Optional[str] = None):
        self._ensure()
        rate_cap, conc = target_limits(host) if host else (None, None)
        hstate = None
        if host and (rate_cap or conc):
            key = (id(self._loop), scope_host(host))
            hstate = self._hosts.get(key)
            if hstate is None:
                hstate = self._hosts[key] = {"sem": asyncio.Semaphore(conc or 10 ** 6), "lock": asyncio.Lock(),
                                             "next": 0.0}
        if hstate is not None:
            await hstate["sem"].acquire()
            if rate_cap:
                async with hstate["lock"]:
                    now = time.monotonic()
                    wait = hstate["next"] - now
                    if wait > 0:
                        self.throttled += 1
                        await asyncio.sleep(wait)
                    import ratelimit
                    hstate["next"] = max(now, hstate["next"]) + 1.0 / float(ratelimit.paced(rate_cap))
        try:
            async with self._slot_global():
                yield
        finally:
            if hstate is not None:
                hstate["sem"].release()

    @asynccontextmanager
    async def _slot_global(self):
        async with self._sem:
            async with self._lock:
                rate = await self._native_rate()
                if rate:
                    now = time.monotonic()
                    wait = self._next - now
                    if wait > 0:
                        self.throttled += 1
                        await asyncio.sleep(wait)
                    self._next = max(now, self._next) + 1.0 / float(rate)
            self.requests += 1
            self._inflight += 1
            self.max_inflight = max(self.max_inflight, self._inflight)
            try:
                yield
            finally:
                self._inflight -= 1
                if self._inflight == 0:
                    self._schedule_release()


def scope_host(target: str) -> str:
    try:
        import scope as scopemod
        return scopemod.parse_target(target).host
    except Exception:  # noqa: BLE001
        return str(target)


LIMITER = _Limiter()


# ---- sanitization ----

_SENSITIVE_WORDS = (r"pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|session|"
                    r"sessid|jwt|bearer|credential|private[_-]?key|signature|sig|otp|code_verifier|"
                    r"client_secret|cookie|csrf|xsrf")
_SENSITIVE_NAME_RE = re.compile(r"(?i)(" + _SENSITIVE_WORDS + r")")
# key=value / key: value pairs embedded in free text (echoed requests, logs, bodies)
_KV_SECRET_RE = re.compile(r"(?i)(\b[\w.-]*(?:" + _SENSITIVE_WORDS + r")[\w.-]*)(\"?\s*[=:]\s*\"?)"
                           r"(?!<redacted>)([^&\s\"';,}]+)")


def redact_text(text: str) -> str:
    """Free-text redaction: shared token/JWT/bearer rules (evidence.py) plus
    sensitive key=value / key: value pairs."""
    if not text:
        return text
    return _KV_SECRET_RE.sub(r"\1\2<redacted>", evidence.sanitize_text(text))
_SENSITIVE_HEADER_RE = re.compile(r"(?i)(authorization|cookie|token|secret|api[-_]?key|session|auth|csrf|xsrf)")


def is_sensitive_name(name: str) -> bool:
    return bool(_SENSITIVE_NAME_RE.search(name or ""))


def sanitize_headers(headers) -> dict:
    out = {}
    for k, v in dict(headers or {}).items():
        if k.lower() in evidence._SENSITIVE_HEADERS or _SENSITIVE_HEADER_RE.search(k):
            out[k] = "<redacted>"
        else:
            out[k] = redact_text(str(v))
    return out


def sanitize_url(url: str) -> str:
    try:
        p = urlsplit(url)
    except ValueError:
        return evidence.sanitize_text(url)
    netloc = p.netloc
    if "@" in netloc:  # userinfo credentials
        netloc = "<redacted>@" + netloc.split("@", 1)[1]
    q = [(k, "<redacted>" if is_sensitive_name(k) else v)
         for k, v in parse_qsl(p.query, keep_blank_values=True)]
    return evidence.sanitize_text(urlunsplit((p.scheme, netloc, p.path, urlencode(q, safe="<>"), "")))


def sanitize_body(body: str, content_type: str = "") -> str:
    if not body:
        return body
    text = evidence.sanitize_text(body)
    ct = (content_type or "").lower()
    if "json" in ct or text.lstrip().startswith(("{", "[")):
        try:
            obj = json.loads(text)
            return json.dumps(_redact_obj(obj))
        except ValueError:
            pass
    if "x-www-form-urlencoded" in ct or (re.fullmatch(r"[^\s=&]+=[^\s&]*(&[^\s=&]+=[^\s&]*)*", text.strip())):
        pairs = parse_qsl(text, keep_blank_values=True)
        if pairs:
            return urlencode([(k, "<redacted>" if is_sensitive_name(k) else v) for k, v in pairs], safe="<>")
    return redact_text(text)


def _redact_obj(obj):
    if isinstance(obj, dict):
        return {k: ("<redacted>" if is_sensitive_name(str(k)) and not isinstance(v, (dict, list)) else _redact_obj(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_obj(v) for v in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


def sanitize_request(req: dict) -> dict:
    return {"method": req.get("method"), "url": sanitize_url(req.get("url", "")),
            "headers": sanitize_headers(req.get("headers")),
            "body": sanitize_body(req.get("body") or "", (req.get("headers") or {}).get("Content-Type", ""))}


# ---- URL normalization & the shared discovery schema ----

_DEFAULT_PORT = {"http": 80, "https": 443}
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_TOKENISH_RE = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_-]{24,}$")
_PLACEHOLDER_RE = re.compile(r"^\{([A-Za-z_][A-Za-z0-9_]*)\}$")
_STATIC_EXT = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf",
               ".eot", ".otf", ".mp4", ".mp3", ".webp", ".bmp", ".pdf", ".zip", ".gz", ".tar", ".map"}


def normalize_url(url: str, base: Optional[str] = None) -> Optional[str]:
    """Canonical form: http(s) only, lowercase scheme/host, default port dropped,
    dot-segments resolved, duplicate slashes collapsed, query params sorted,
    fragment dropped. Returns None for non-web / unparsable references."""
    if not url:
        return None
    url = htmlmod.unescape(url.strip())
    url = re.sub(r"\$\{\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\}", lambda m: "{" + m.group(1).split(".")[-1] + "}", url)
    if url.startswith(("javascript:", "mailto:", "tel:", "data:", "#", "about:", "blob:")):
        return None
    if base:
        url = urljoin(base, url)
    elif url.startswith("//"):
        url = "http:" + url
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError:
        return None
    scheme = (p.scheme or "").lower()
    if scheme not in _DEFAULT_PORT or not p.hostname:
        return None
    host = p.hostname.lower().rstrip(".")
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port in (None, _DEFAULT_PORT[scheme]) else f"{host}:{port}"
    path = re.sub(r"/{2,}", "/", p.path or "/")
    trailing = path.endswith("/")
    path = posixpath.normpath(path)
    if not path.startswith("/"):
        path = "/" + path
    if trailing and path != "/":
        path += "/"
    path = quote(unquote(path), safe="/:@!$&'()*+,;=~{}%-._")
    q = sorted(parse_qsl(p.query, keep_blank_values=True))
    return urlunsplit((scheme, netloc, path, urlencode(q, safe="{}/:,"), ""))


def template_path(path: str) -> tuple[str, list[str]]:
    """Collapse variable path segments into named placeholders:
    /users/123/orders/<uuid> -> /users/{users_id}/orders/{orders_uuid}."""
    segs = path.split("/")
    out, params, prev = [], [], "p"
    for i, seg in enumerate(segs):
        name = None
        m = _PLACEHOLDER_RE.match(seg)
        if m:
            name = m.group(1)
            out.append("{" + name + "}")
        elif seg.isdigit():
            name = f"{prev}_id"
        elif _UUID_RE.match(seg):
            name = f"{prev}_uuid"
        elif _HEX_RE.match(seg):
            name = f"{prev}_hash"
        elif _TOKENISH_RE.match(seg) and "." not in seg:
            name = f"{prev}_token"
        if name and not m:
            out.append("{" + name + "}")
        elif not name:
            out.append(seg)
        if name:
            params.append(name)
        elif seg:
            prev = re.sub(r"[^A-Za-z0-9_]", "_", seg)[:24] or "p"
    return "/".join(out) or "/", params


def guess_kind(path: str) -> str:
    if path.endswith("/"):
        return "directory"
    ext = Path(path).suffix.lower()
    if ext in (".js", ".mjs"):
        return "script"
    if ext in _STATIC_EXT:
        return "static"
    if ext:
        return "file"
    return "endpoint"


def discovery(url: str, *, source: str, tool: str, method: str = "GET", base: Optional[str] = None,
              status: Optional[int] = None, content_length: Optional[int] = None,
              content_type: Optional[str] = None, words: Optional[int] = None, lines: Optional[int] = None,
              redirect_location: Optional[str] = None, kind: Optional[str] = None,
              evidence_ref: Optional[str] = None, found_on: Optional[str] = None,
              form_params: Optional[dict] = None) -> Optional[dict]:
    """Build one record of the shared normalized discovery schema."""
    n = normalize_url(url, base)
    if not n:
        return None
    p = urlsplit(n)
    scheme = p.scheme
    port = p.port or _DEFAULT_PORT[scheme]
    origin = f"{scheme}://{p.netloc}"
    tmpl, path_params = template_path(p.path or "/")
    qp = {}
    for k, v in parse_qsl(p.query, keep_blank_values=True):
        qp.setdefault(k, "<redacted>" if is_sensitive_name(k) else v[:100])
    redir_abs = urljoin(n, redirect_location) if redirect_location else None
    ct = (content_type or "").split(";")[0].strip().lower() or None
    return {
        "schema": DISCOVERY_SCHEMA,
        "url": sanitize_url(url if "://" in url else n),
        "normalized_url": sanitize_url(n),
        "method": (method or "GET").upper(),
        "origin": origin, "scheme": scheme, "host": p.hostname, "port": port,
        "path": p.path or "/", "path_template": tmpl,
        "query_params": qp, "path_params": path_params,
        "form_params": {k: ("<redacted>" if is_sensitive_name(k) else (v or "")[:100])
                        for k, v in (form_params or {}).items()},
        "status": status, "content_length": content_length, "content_type": ct,
        "words": words, "lines": lines,
        "redirect_location": sanitize_url(redir_abs) if redir_abs else None,
        "redirect_scope_status": scope_status(redir_abs) if redir_abs else None,
        "kind": kind or guess_kind(p.path or "/"),
        "source": source, "tool": tool,
        "scope_status": scope_status(n),
        "evidence_ref": evidence_ref,
        "found_on": sanitize_url(found_on) if found_on else None,
    }


_MERGE_FIELDS = ("status", "content_length", "content_type", "words", "lines", "redirect_location",
                 "redirect_scope_status", "evidence_ref", "found_on")


def dedup_discoveries(items: list) -> list[dict]:
    """Deduplicate by (method, normalized_url, source); when the same discovery
    appears twice (e.g. a crawled link and later its fetched response), merge so
    the richer record's status/length/type/evidence win."""
    index: dict = {}
    out: list[dict] = []
    for d in items:
        if not d:
            continue
        key = (d["method"], d["normalized_url"], d["source"])
        prev = index.get(key)
        if prev is None:
            index[key] = d
            out.append(d)
            continue
        for f in _MERGE_FIELDS:
            if prev.get(f) is None and d.get(f) is not None:
                prev[f] = d[f]
        if prev.get("kind") in ("endpoint", None) and d.get("kind") not in ("endpoint", None):
            prev["kind"] = d["kind"]
        for f in ("form_params", "query_params"):
            for k, v in (d.get(f) or {}).items():
                prev[f].setdefault(k, v)
    return out


def group_endpoints(items: list[dict]) -> list[dict]:
    """Collapse discoveries into unique endpoints (method + origin + template),
    combining sources — the compact view returned to the caller."""
    groups: dict = {}
    for d in items:
        key = (d["method"], d["origin"], d["path_template"])
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"method": d["method"], "url": d["normalized_url"],
                               "template": d["origin"] + d["path_template"], "status": d.get("status"),
                               "kind": d.get("kind"), "sources": [], "params": set()}
        if g["status"] is None and d.get("status") is not None:
            g["status"] = d["status"]
        src = d["source"].split(":")[0]
        if src not in g["sources"]:
            g["sources"].append(src)
        g["params"] |= set(d["query_params"]) | set(d["form_params"]) | set(d["path_params"])
    rows = []
    for g in groups.values():
        g["params"] = sorted(g["params"])
        rows.append(g)
    return rows


# ---- fingerprints ----

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def page_title(text: str) -> Optional[str]:
    m = _TITLE_RE.search(text or "")
    return re.sub(r"\s+", " ", htmlmod.unescape(m.group(1))).strip()[:120] if m else None


def fingerprint(status: int, headers: dict, body: bytes, strip: Optional[list[str]] = None) -> dict:
    """Response fingerprint used for comparison/dedup. `strip` removes
    reflected values (e.g. the probed Host name) before the normalized hash."""
    text = body.decode("utf-8", errors="replace")
    norm = text
    for s in strip or []:
        if s:
            norm = re.sub(re.escape(s), "§", norm, flags=re.I)
    norm = re.sub(r"\d+", "0", norm)
    norm = re.sub(r"\s+", " ", norm)
    h = {k.lower(): v for k, v in (headers or {}).items()}
    return {
        "status": status,
        "length": len(body),
        "words": len(text.split()),
        "lines": text.count("\n") + 1 if text else 0,
        "title": page_title(text),
        "body_sha256": hashlib.sha256(body).hexdigest()[:16],
        "norm_sha256": hashlib.sha256(norm.encode()).hexdigest()[:16],
        "location": h.get("location"),
        "content_type": (h.get("content-type") or "").split(";")[0].strip() or None,
        "server": h.get("server"),
    }


def same_response(a: dict, b: dict, tolerance: float = 0.03) -> bool:
    if a.get("status") != b.get("status"):
        return False
    if a.get("norm_sha256") == b.get("norm_sha256"):
        return True
    if (a.get("location") or "") != (b.get("location") or ""):
        return False
    la, lb = a.get("length", 0), b.get("length", 0)
    if a.get("title") == b.get("title") and max(la, lb) and abs(la - lb) / max(la, lb) <= tolerance \
            and abs(a.get("words", 0) - b.get("words", 0)) <= 2:
        return True
    return False


# ---- the single native HTTP client ----


def _store_http_evidence(tool: str, req: dict, resp: Optional[dict], extra: Optional[dict] = None,
                         engagement: Optional[str] = None) -> Optional[dict]:
    try:
        payload = {"request": req, "response": resp}
        if extra:
            payload.update(extra)
        return evidence.store_evidence("http", tool, req.get("url", ""), payload, engagement)
    except evidence.EvidenceError:
        return None


async def fetch(url: str, method: str = "GET", headers: Optional[dict] = None, body: Optional[str] = None,
                follow_redirects: bool = True, max_redirects: int = MAX_REDIRECTS, timeout: float = 15.0,
                host_header: Optional[str] = None, approve_state_change: bool = False,
                store: bool = True, tool: str = "web", strip: Optional[list[str]] = None,
                engagement: Optional[str] = None, extra_meta: Optional[dict] = None) -> dict:
    """Policy-enforced request. Every hop: method gate, scope gate (CURRENT
    config), CNAME boundary, rate limiter. Redirects are followed manually and a
    hop leaving scope is NOT requested (redirect_blocked). The raw exchange is
    stored as immutable 'http' evidence (verbatim, local); the return value only
    carries sanitized request data and a bounded body preview."""
    method = (method or "GET").upper()
    reason = method_gate(method, approve_state_change)
    if reason:
        return {"status": "denied", "url": sanitize_url(url), "denied_reason": reason, "policy": "method"}
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    hdrs.update(headers or {})
    if host_header:
        hdrs["Host"] = host_header

    chain: list[dict] = []
    current = url
    cur_method, cur_body = method, body
    last = None
    for hop in range(max_redirects + 1):
        reason = parser_mismatch(current) or await full_gate(current, cur_method, tool)
        if reason:
            if hop == 0:
                return {"status": "denied", "url": sanitize_url(url), "denied_reason": reason, "policy": "scope"}
            chain[-1]["blocked"] = True
            chain[-1]["blocked_reason"] = reason
            last["redirect_blocked"] = {"location": sanitize_url(current), "reason": reason,
                                        "scope_status": scope_status(current)}
            break
        req = {"method": cur_method, "url": current, "headers": dict(hdrs), "body": cur_body}
        ext = {}
        if host_header and current.startswith("https"):
            ext["sni_hostname"] = host_header
        started = time.monotonic()
        try:
            async with LIMITER.slot(current):
                async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=timeout) as c:
                    r = await c.request(cur_method, current, headers=hdrs, content=cur_body,
                                        extensions=ext or None)
                    raw = r.content
        except (httpx.HTTPError, OSError, ValueError) as e:
            err = f"{type(e).__name__}: {str(e)[:200]}"
            ev = _store_http_evidence(tool, req, None, {"error": err}, engagement) if store else None
            return {"status": "error", "url": sanitize_url(url), "error": err,
                    "redirect_chain": chain, "evidence_id": ev and ev["evidence_id"]}
        elapsed = round(time.monotonic() - started, 3)
        resp_headers = dict(r.headers)
        stored_body = raw[:MAX_BODY_STORE]
        is_text = _looks_text(resp_headers.get("content-type", ""), stored_body)
        resp = {"status": r.status_code, "http_version": r.http_version, "headers": resp_headers,
                "body": stored_body.decode("utf-8", errors="replace") if is_text else None,
                "body_b64": None if is_text else base64.b64encode(stored_body).decode(),
                "body_sha256": hashlib.sha256(raw).hexdigest(), "body_length": len(raw),
                "body_truncated": len(raw) > MAX_BODY_STORE}
        ev = _store_http_evidence(tool, req, resp, extra_meta, engagement) if store else None
        fp = fingerprint(r.status_code, resp_headers, raw, strip=strip)
        exchange = None if store else {"tool": tool, "request": req, "response": resp, "meta": extra_meta}
        last = {"status": "ok", "url": sanitize_url(url), "final_url": sanitize_url(current),
                "request": sanitize_request(req), "status_code": r.status_code,
                "headers": sanitize_headers(resp_headers), "fingerprint": fp,
                "body_text": raw.decode("utf-8", errors="replace") if is_text else "",
                "body_bytes": raw, "elapsed_s": elapsed,
                "evidence_id": ev and ev["evidence_id"], "redirect_chain": chain}
        if exchange:
            last["_exchange"] = exchange
        loc = r.headers.get("location")
        if not (follow_redirects and loc and 300 <= r.status_code < 400):
            break
        nxt = urljoin(current, loc)
        chain.append({"from": sanitize_url(current), "status": r.status_code, "location": sanitize_url(nxt),
                      "scope_status": scope_status(nxt), "evidence_id": ev and ev["evidence_id"]})
        if r.status_code == 303 or (r.status_code in (301, 302) and cur_method == "POST"):
            cur_method, cur_body = "GET", None
        if urlsplit(nxt).hostname != urlsplit(current).hostname:
            hdrs.pop("Host", None)  # never carry a forced vhost to another host
            hdrs = {k: v for k, v in hdrs.items()
                    if k.lower() not in ("authorization", "cookie", "proxy-authorization")}
        current = nxt
    else:
        last["redirect_limit_reached"] = True
    last["redirect_chain"] = chain
    return last


def _looks_text(content_type: str, body: bytes) -> bool:
    ct = (content_type or "").lower()
    if any(t in ct for t in ("text", "json", "xml", "javascript", "html", "x-www-form-urlencoded")):
        return True
    if not body:
        return True
    sample = body[:2048]
    return b"\x00" not in sample


def store_exchange(r: dict, engagement: Optional[str] = None) -> Optional[str]:
    """Persist a fetch(store=False) exchange on demand (e.g. only the vhost
    probes that matched), so mass probing doesn't flood the evidence store."""
    ex = r.pop("_exchange", None)
    if r.get("evidence_id") or not ex:
        return r.get("evidence_id")
    ev = _store_http_evidence(ex["tool"], ex["request"], ex["response"], ex.get("meta"), engagement)
    r["evidence_id"] = ev and ev["evidence_id"]
    return r["evidence_id"]


def public_response(r: dict, preview: int = 600) -> dict:
    """Token-efficient view of a fetch() result (no raw bytes, bounded body)."""
    if r.get("status") != "ok":
        return {k: v for k, v in r.items() if k not in ("body_bytes", "_exchange")}
    return {"status": "ok", "url": r["url"], "final_url": r["final_url"], "status_code": r["status_code"],
            "fingerprint": r["fingerprint"], "headers": r["headers"],
            "body_preview": sanitize_body(r.get("body_text", "")[:200_000],
                                          r["fingerprint"].get("content_type") or "")[:preview],
            "redirect_chain": r.get("redirect_chain", []),
            "redirect_blocked": r.get("redirect_blocked"), "elapsed_s": r.get("elapsed_s"),
            "evidence_id": r.get("evidence_id")}


# ---- parsers ----


def parse_robots(text: str) -> dict:
    out = {"disallow": [], "allow": [], "sitemaps": []}
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key, val = key.strip().lower(), val.strip()
        if not val:
            continue
        if key == "sitemap":
            out["sitemaps"].append(val)
        elif key in ("disallow", "allow"):
            val = val.split("*", 1)[0].rstrip("$") or "/"
            if val not in out[key]:
                out[key].append(val)
    return out


_LOC_RE = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.I | re.S)


def parse_sitemap(text: str) -> dict:
    locs = [htmlmod.unescape(m.group(1).strip()) for m in _LOC_RE.finditer(text or "")]
    is_index = bool(re.search(r"<sitemapindex", text or "", re.I))
    return {"is_index": is_index, "locs": [] if is_index else locs, "sitemaps": locs if is_index else []}


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.scripts, self.forms, self.inline_js = [], [], [], []
        self.base = None
        self._form = None
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = a["href"]
        elif tag in ("a", "link", "area") and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("iframe", "frame", "embed") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
            else:
                self._in_script = True
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(),
                          "inputs": {}}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea", "button") and self._form is not None and a.get("name"):
            self._form["inputs"][a["name"]] = a.get("value", "")
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", a.get("content", ""), re.I)
            if m:
                self.links.append(m.group(1))

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script and data.strip():
            self.inline_js.append(data)


def extract_links(html_text: str) -> dict:
    p = _LinkParser()
    try:
        p.feed(html_text or "")
    except Exception:  # noqa: BLE001 - malformed HTML must not abort a crawl
        pass
    return {"links": p.links, "scripts": p.scripts, "forms": p.forms, "base": p.base,
            "inline_js": p.inline_js}


# LinkFinder-style extraction of quoted endpoint-like strings from JavaScript.
_JS_ENDPOINT_RE = re.compile(r"""
  (?:"|'|`)
  (
    (?:[a-zA-Z]{1,10}://|//)[^"'`/\s]{1,}\.[a-zA-Z]{2,}[^"'`\s]{0,}
    |
    (?:/|\.\./|\./)[^"'`><,;|\s*()%$^\\\[\]][^"'`><,;|()\s]{1,}
    |
    [a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/.{}$]{1,}\.(?:[a-zA-Z]{1,4}|action)(?:[?#][^"'`\s]{0,}|)
    |
    [a-zA-Z0-9_\-]{1,}/[a-zA-Z0-9_\-/{}$]{3,}(?:[?#][^"'`\s]{0,}|)
    |
    [a-zA-Z0-9_\-]{1,}\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)(?:[?#][^"'`\s]{0,}|)
  )
  (?:"|'|`)
""", re.X)
_MIME_RE = re.compile(r"^(application|text|image|audio|video|font|multipart|model)/[\w.+-]+$", re.I)
_DATEISH_RE = re.compile(r"^[MDYHms/\-.: ]+$")


def extract_js_endpoints(js: str) -> list[str]:
    found = []
    for m in _JS_ENDPOINT_RE.finditer(js or ""):
        s = m.group(1)
        if len(s) > 300 or _MIME_RE.match(s) or _DATEISH_RE.match(s):
            continue
        if s.startswith(("./", "../")) is False and s.count("/") == 1 and s.endswith("/"):
            continue
        if re.match(r"^[a-z]+/[a-z]+$", s) and not s.startswith(("api", "v1", "v2")):
            continue  # e.g. 'text/plain'-like or 'module/name' noise
        if s not in found:
            found.append(s)
    return found


def resolve_js_reference(ref: str, js_url: str) -> Optional[str]:
    """Resolve a JS-extracted reference. Root-relative-looking bare paths
    ('api/v2/x') are resolved against the site root, others against the file."""
    if ref.startswith(("http://", "https://", "//", "/", "./", "../")):
        return normalize_url(ref, js_url)
    return normalize_url("/" + ref, js_url)


# ---- evidence helpers ----


def store_json(kind: str, tool: str, target: str, payload: dict,
               engagement: Optional[str] = None) -> Optional[str]:
    try:
        return evidence.store_evidence(kind, tool, target, payload, engagement)["evidence_id"]
    except evidence.EvidenceError:
        return None


def store_file(path: str, kind: str, tool: str, target: str, meta: Optional[dict] = None,
               engagement: Optional[str] = None) -> Optional[str]:
    try:
        if not Path(path).exists() or Path(path).stat().st_size == 0:
            return None
        return evidence.store_evidence_file(path, kind, tool, target, meta=meta,
                                            engagement=engagement)["evidence_id"]
    except evidence.EvidenceError:
        return None


def scratch_dir() -> Path:
    d = (get_config().output_dir / "web-tmp" / uuid.uuid4().hex[:10]).resolve()
    d.mkdir(parents=True, exist_ok=True)
    return d


# ---- observations (P4) ----


def observe(title: str, target: str, tool: str, evidence_ids: list, dedup_key: str,
            endpoint_ids: Optional[list] = None, lead_priority: str = "low", severity: str = "unknown",
            notes: str = "", engagement: Optional[str] = None) -> Optional[str]:
    """Create or merge a CANDIDATE observation and link it to endpoints in both
    directions. Never marks anything verified."""
    try:
        f = evidence.add_finding(title, target, tool=tool, severity=severity, lead_priority=lead_priority,
                                 verification_status="candidate", dedup_key=dedup_key,
                                 evidence_ids=[e for e in evidence_ids if e], notes=notes,
                                 engagement=engagement, trace_op=False)
    except evidence.EvidenceError:
        return None
    fid = f["finding_id"]
    for eid in endpoint_ids or []:
        evidence.link_endpoint(fid, eid, engagement)
    if endpoint_ids:
        inventory.link(endpoint_ids, observation_id=fid, engagement=engagement)
    return fid


# ---- the shared tail ----


def finalize(tool: str, target: str, args: dict, out: dict, *, evidence_refs: Optional[list] = None,
             discoveries: Optional[list] = None, observations: Optional[list] = None,
             observe_flag: bool = True, attach_to: Optional[str] = None,
             parent_run_id: Optional[str] = None, cache_key: Optional[str] = None,
             service_origins: Optional[list] = None, engagement: Optional[str] = None) -> dict:
    """P6 tail shared by every web tool:
      1. inventory upsert (dedup by stable ids; out-of-scope -> external_refs)
      2. P4 observations — always 'candidate', merged by stable dedup keys.
         `observations` items: {title, dedup_key, evidence_ids?, endpoint_urls?,
         lead_priority?, notes?}. endpoint_urls are matched to inventory ids.
      3. attach_to: the raw artifacts are attached to an existing finding
      4. ONE P5 trace event (trace.finalize_tool) referencing all artifacts
      5. run id linked back onto endpoints/services; run cache updated."""
    evidence_refs = [e for e in (evidence_refs or []) if e]
    target = sanitize_url(target) if "://" in (target or "") else redact_text(target or "")
    inv = None
    if discoveries:
        inv = inventory.upsert_discoveries([d for d in discoveries if d], tool, evidence_refs=[],
                                           engagement=engagement)
    fids: list[str] = []
    ok = out.get("status") not in ("denied", "unavailable", "no_wordlist", "error")
    if ok and observe_flag and observations:
        url_to_ep = {}
        for d in discoveries or []:
            if d and d.get("scope_status") != "out_of_scope":
                url_to_ep[d["normalized_url"]] = inventory.endpoint_id(
                    d["method"], d["origin"], d["path_template"])
        for ob in observations:
            eps = [url_to_ep[u] for u in ob.get("endpoint_urls", []) if u in url_to_ep]
            eps += ob.get("endpoint_ids", [])
            fid = observe(ob["title"], ob.get("target", target), tool,
                          ob.get("evidence_ids") or evidence_refs, ob["dedup_key"],
                          endpoint_ids=eps, lead_priority=ob.get("lead_priority", "low"),
                          severity=ob.get("severity", "unknown"), notes=ob.get("notes", ""),
                          engagement=engagement)
            if fid and fid not in fids:
                fids.append(fid)
    if ok and attach_to and evidence_refs:
        try:
            evidence.update_finding(attach_to, add_evidence_ids=evidence_refs,
                                    engagement=engagement, trace_op=False)
            fids.append(attach_to)
        except evidence.EvidenceError as e:
            out["attach_error"] = str(e)

    tracemod.finalize_tool(tool, target, args, out, parent_run_id=parent_run_id,
                           engagement=engagement, extra_evidence_refs=evidence_refs,
                           extra_finding_refs=fids)
    run_id = out.get("run_id")
    if run_id and inv and inv.get("endpoint_ids"):
        inventory.link(inv["endpoint_ids"], run_id=run_id, engagement=engagement)
    if run_id and service_origins:
        inventory.link_services(service_origins, run_id, engagement=engagement)

    if inv is not None:
        out["inventory"] = {k: inv[k] for k in ("new_endpoints", "updated_endpoints", "new_external_refs")}
        out["inventory"]["path"] = inventory.inventory_path(engagement)
    if evidence_refs:
        out["evidence_refs"] = evidence_refs
    if fids:
        out["observation_ids"] = fids
    import scan_cache
    if ok and cache_key and run_id and scan_cache.is_complete(out):
        inventory.cache_put(cache_key, {"tool": tool, "target": target, "run_id": run_id,
                                        "evidence_refs": evidence_refs,
                                        "summary": {k: v for k, v in out.items()
                                                    if k not in ("result", "run_id", "output_flags")}},
                            engagement=engagement)
    return out


def cached_result(tool: str, target: str, key: str, args: dict,
                  parent_run_id: Optional[str] = None) -> Optional[dict]:
    """'Search existing artifacts before repeating scans': return the stored
    summary of an identical earlier run (same tool/target/args) instead of
    re-scanning. Recorded as a trace op so the history stays complete."""
    hit = inventory.cache_get(key, tool=tool)  # shared scan_cache (Step 4): scope/version/evidence revalidated
    if not hit:
        return None
    import scan_cache
    return scan_cache.hit_response(hit, tool, target, parent_run_id)


def denied(tool: str, target: str, args: dict, reason: str, parent_run_id: Optional[str] = None,
           extra: Optional[dict] = None) -> dict:
    out = {"status": "denied", "target": sanitize_url(target), "reason": reason,
           "result": {"denied": True, "denied_reason": reason}}
    if extra:
        out.update(extra)
    return finalize(tool, target, args, out, parent_run_id=parent_run_id)


def native_result(ok: bool, error: Optional[str] = None, requests: int = 0) -> dict:
    """run_command-shaped marker for native (in-process) tools so P5 status
    derivation (ran/failed) works uniformly."""
    return {"engine": "native", "returncode": 0 if ok else 1, "stderr": error or "",
            "requests": requests}
