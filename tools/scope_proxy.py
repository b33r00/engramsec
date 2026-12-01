"""Scope-enforcing local forward proxy (P6 close-out).

Headless browsers (screenshot_capture) and crawlers (katana) make requests we
cannot pre-validate: subresources, iframes, redirects, fetch/XHR, JavaScript
navigation, meta refresh, WebSocket upgrades. Instead of trusting the tool, all
of its traffic is forced through this proxy, which applies the SAME gate as the
native client (webcore.full_gate: scope + CNAME boundary, current config) to
EVERY request and blocks anything out of scope with a 403 — the out-of-scope
host never receives a packet.

  * plain HTTP  (absolute-form "GET http://host/path"): gated per request,
    forwarded with Connection: close, response relayed verbatim.
  * HTTPS / WSS (CONNECT host:port): gated per tunnel (the host is what scope is
    about); TLS stays end-to-end, so per-path visibility ends there.
  * origin-form requests (someone talking to the proxy as a server) -> 400.

Rate limiting: in "native" mode each forwarded request/tunnel takes a slot from
webcore.LIMITER (which holds a lease on the engagement-wide budget). In "none"
mode the client tool holds its own external lease (katana) and the proxy does
not double-count.

Every decision is logged (method, target, decision, reason) so the caller can
store the log as evidence and verify the tool actually used the proxy
(fail-closed bypass detection).
"""
from __future__ import annotations

import asyncio
import re
import time
from typing import Optional
from urllib.parse import urlsplit

from tools import webcore

# browser infrastructure (updates/telemetry/safe-browsing) — blocked like
# everything else, but reported separately from what the PAGE tried to load
_BROWSER_INTERNAL = re.compile(r"(^|\.)(mozilla\.(com|org|net)|firefox\.com|googleapis\.com|gvt1\.com|"
                               r"gstatic\.com|google\.com|brave\.com|bravesoftware\.com|"
                               r"digicert\.com|chromium\.org)$")
_HOP = {b"proxy-connection", b"connection", b"keep-alive", b"proxy-authorization"}
MAX_HEAD = 64 * 1024


class ScopeProxy:
    def __init__(self, tool: str = "scope_proxy", rate_mode: str = "native", connect_timeout: float = 15.0):
        self.tool = tool
        self.rate_mode = rate_mode
        self.connect_timeout = connect_timeout
        self.log: list[dict] = []
        self.server = None
        self.port: Optional[int] = None
        self._tasks: set = set()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def __aenter__(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0, limit=MAX_HEAD)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        self.server.close()
        for t in list(self._tasks):
            t.cancel()
        try:
            await asyncio.wait_for(self.server.wait_closed(), 3)
        except (asyncio.TimeoutError, Exception):  # noqa: BLE001
            pass

    # ---- summaries ----

    def summary(self, sample: int = 10) -> dict:
        allowed = [e for e in self.log if e["decision"] == "allowed"]
        blocked_all = [e for e in self.log if e["decision"] == "blocked"]
        internal = [e for e in blocked_all if _BROWSER_INTERNAL.search(e.get("host") or "")]
        blocked = [e for e in blocked_all if e not in internal]
        return {"requests": len(self.log), "allowed": len(allowed), "blocked": len(blocked),
                "blocked_browser_internal": len(internal),
                "errors": sum(1 for e in self.log if e["decision"] == "error"),
                "blocked_sample": [{"target": e["target"], "reason": e["reason"]} for e in blocked[:sample]],
                "hosts_allowed": sorted({e["host"] for e in allowed if e.get("host")})}

    def saw_host(self, host: str) -> bool:
        host = (host or "").lower()
        return any(e["decision"] == "allowed" and e.get("host") == host for e in self.log)

    # ---- request handling ----

    def _record(self, method, target, host, decision, reason=None):
        self.log.append({"ts": time.time(), "method": method, "target": webcore.sanitize_url(target)
                         if "://" in target else target, "host": host, "decision": decision,
                         "reason": reason})

    async def _reply(self, writer, code: int, msg: str):
        body = msg.encode()
        writer.write(f"HTTP/1.1 {code} {'Forbidden' if code == 403 else 'Error'}\r\n"
                     f"Content-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
                     f"X-Scope-Proxy: {self.tool}\r\nConnection: close\r\n\r\n".encode() + body)
        try:
            await writer.drain()
        finally:
            writer.close()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        task = asyncio.current_task()
        self._tasks.add(task)
        try:
            await self._serve(reader, writer)
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                asyncio.TimeoutError, asyncio.CancelledError):
            writer.close()
        except Exception as e:  # noqa: BLE001 - one bad request must not kill the proxy
            self._record("?", "?", None, "error", f"{type(e).__name__}: {e}")
            writer.close()
        finally:
            self._tasks.discard(task)

    async def _serve(self, reader, writer):
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
        lines = head.split(b"\r\n")
        try:
            method, target, version = lines[0].decode("latin-1").split(" ", 2)
        except ValueError:
            return await self._reply(writer, 400, "malformed request line")
        method = method.upper()

        if method == "CONNECT":
            hostport = target
            host, _, port = hostport.rpartition(":")
            host = host.strip("[]").lower()
            port = int(port or 443)
            gate_url = f"https://{host}:{port}/"
        else:
            if "://" not in target:
                return await self._reply(writer, 400, "proxy expects absolute-form requests")
            p = urlsplit(target)
            if p.scheme not in ("http", "ws"):
                return await self._reply(writer, 400, f"unsupported scheme {p.scheme}")
            host = (p.hostname or "").lower()
            port = p.port or 80
            gate_url = target if p.scheme == "http" else "http://" + target.split("://", 1)[1]

        reason = await webcore.full_gate(gate_url, None if method == "CONNECT" else method, self.tool)
        if not reason and method == "CONNECT":
            d = webcore.scope_decision(gate_url)
            if d.path_restricted and d.status != "unscoped":
                reason = (f"{host} has path-level scope rules; they cannot be enforced inside a TLS "
                          "tunnel, so CONNECT is refused (fail-closed)")
        if reason:
            self._record(method, target, host, "blocked", reason)
            return await self._reply(writer, 403, f"blocked by scope proxy: {reason}")

        async def _open():
            return await asyncio.wait_for(asyncio.open_connection(host, port), self.connect_timeout)

        try:
            if self.rate_mode == "native":
                async with webcore.LIMITER.slot():
                    up_r, up_w = await _open()
            else:
                up_r, up_w = await _open()
        except (OSError, asyncio.TimeoutError) as e:
            self._record(method, target, host, "error", f"upstream: {type(e).__name__}")
            return await self._reply(writer, 502, f"upstream connection failed: {type(e).__name__}")
        self._record(method, target, host, "allowed")

        if method == "CONNECT":
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
        else:
            p = urlsplit(target)
            path = (p.path or "/") + (f"?{p.query}" if p.query else "")
            out = [f"{method} {path} {version}".encode("latin-1")]
            for ln in lines[1:]:
                if not ln:
                    continue
                name = ln.split(b":", 1)[0].strip().lower()
                if name in _HOP:
                    continue
                out.append(ln)
            upgrade = any(ln.lower().startswith(b"upgrade:") for ln in lines[1:])
            out.append(b"Connection: upgrade" if upgrade else b"Connection: close")
            up_w.write(b"\r\n".join(out) + b"\r\n\r\n")
            await up_w.drain()
            if not upgrade:
                # One request per client connection: tell the client so it never reuses this
                # connection (otherwise a keep-alive client races our close and its next request
                # is lost with "server disconnected without a response").
                await self._relay_head_with_close(up_r, writer)
        await self._pipe(reader, writer, up_r, up_w)

    @staticmethod
    async def _relay_head_with_close(up_r, c_w) -> None:
        try:
            head = await asyncio.wait_for(up_r.readuntil(b"\r\n\r\n"), 60)
        except asyncio.LimitOverrunError:
            return  # oversized head: leave it to the raw pipe untouched
        except asyncio.IncompleteReadError as e:
            if e.partial:
                c_w.write(e.partial)
            return
        lines = head[:-4].split(b"\r\n")
        if b" 101 " in lines[0][:16]:  # protocol switch: keep upstream headers as-is
            c_w.write(head)
            return
        keep = [ln for ln in lines[1:] if ln.split(b":", 1)[0].strip().lower()
                not in (b"connection", b"keep-alive", b"proxy-connection")]
        c_w.write(b"\r\n".join([lines[0]] + keep + [b"Connection: close"]) + b"\r\n\r\n")
        await c_w.drain()

    @staticmethod
    async def _pipe(c_r, c_w, u_r, u_w):
        async def copy(src, dst):
            try:
                while True:
                    chunk = await src.read(65536)
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()
            except (ConnectionError, asyncio.CancelledError):
                pass
            finally:
                try:
                    dst.close()
                except Exception:  # noqa: BLE001
                    pass
        t1 = asyncio.create_task(copy(c_r, u_w))
        t2 = asyncio.create_task(copy(u_r, c_w))
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        if t2 in done:           # upstream finished the response -> stop
            t1.cancel()
        else:                    # client closed -> let upstream drain briefly
            try:
                await asyncio.wait_for(t2, 10)
            except asyncio.TimeoutError:
                t2.cancel()


# ---- browser configuration that forces EVERY request through the proxy ----


def firefox_prefs(proxy_port: int) -> str:
    """user.js for a throwaway Firefox profile: all schemes via the proxy,
    loopback included (no implicit localhost bypass), no DNS prefetch /
    speculative connects / DoH / HTTP3 / WebRTC, and no background services
    (updates, telemetry, safe browsing) that would phone home."""
    prefs = {
        "network.proxy.type": 1,
        "network.proxy.http": "127.0.0.1", "network.proxy.http_port": proxy_port,
        "network.proxy.ssl": "127.0.0.1", "network.proxy.ssl_port": proxy_port,
        "network.proxy.share_proxy_settings": True,
        "network.proxy.no_proxies_on": "",
        "network.proxy.allow_hijacking_localhost": True,
        "network.proxy.socks_remote_dns": True,
        "network.proxy.failover_direct": False,
        "network.dns.disablePrefetch": True,
        "network.dns.disablePrefetchFromHTTPS": True,
        "network.prefetch-next": False,
        "network.predictor.enabled": False,
        "network.http.speculative-parallel-limit": 0,
        "network.trr.mode": 5,
        "network.http.http3.enable": False,
        "media.peerconnection.enabled": False,
        "network.captive-portal-service.enabled": False,
        "network.connectivity-service.enabled": False,
        "dom.serviceWorkers.enabled": False,
        "browser.safebrowsing.malware.enabled": False,
        "browser.safebrowsing.phishing.enabled": False,
        "browser.safebrowsing.downloads.enabled": False,
        "browser.safebrowsing.downloads.remote.enabled": False,
        "app.update.enabled": False, "app.update.auto": False,
        "app.normandy.enabled": False,
        "extensions.update.enabled": False,
        "extensions.getAddons.cache.enabled": False,
        "browser.search.update": False,
        "toolkit.telemetry.enabled": False,
        "toolkit.telemetry.unified": False,
        "datareporting.healthreport.uploadEnabled": False,
        "datareporting.policy.dataSubmissionEnabled": False,
        "browser.ping-centre.telemetry": False,
        "browser.newtabpage.activity-stream.feeds.telemetry": False,
        "network.cookie.cookieBehavior": 1,
        "browser.startup.homepage_override.mstone": "ignore",
        "browser.shell.checkDefaultBrowser": False,
        "security.OCSP.enabled": 0,
        "security.remote_settings.crlite_filters.enabled": False,
        "services.settings.server": "http://127.0.0.1:9/",
        "geo.enabled": False,
        "geo.provider.network.url": "",
        "extensions.blocklist.enabled": False,
        "extensions.systemAddon.update.enabled": False,
        "extensions.getAddons.discovery.api_url": "",
        "browser.region.network.url": "",
        "browser.region.update.enabled": False,
        "messaging-system.rsexperimentloader.enabled": False,
        "browser.discovery.enabled": False,
    }

    def fmt(v):
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, int):
            return str(v)
        return '"' + str(v) + '"'
    return "".join(f'user_pref("{k}", {fmt(v)});\n' for k, v in prefs.items())


def chromium_args(proxy_port: int) -> list[str]:
    """Chromium flags: everything via the proxy (loopback bypass removed with
    '<-loopback>'), any direct DNS resolution forced to fail, QUIC and
    non-proxied WebRTC UDP disabled, background networking off."""
    return [
        f"--proxy-server=http://127.0.0.1:{proxy_port}",
        "--proxy-bypass-list=<-loopback>",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-domain-reliability",
        "--disable-sync",
        "--no-pings",
        "--disable-features=OptimizationHints,MediaRouter,AutofillServerCommunication,NetworkPrediction",
        "--dns-prefetch-disable",
    ]
