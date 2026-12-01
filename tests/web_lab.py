"""Controlled local web application for P6 tests (no internet, no third party).

A threaded stdlib HTTP server on 127.0.0.1:<random port> exposing:
  /                     HTML: links, a login form, external (off-scope) link, script src
  /robots.txt           Disallow /admin, /secret-backup/ ; Sitemap: /sitemap.xml
  /sitemap.xml          sitemap index -> /sitemap-pages.xml
  /sitemap-pages.xml    in-scope locs (incl. /products?id=1, /products/42) + an off-scope loc
  /static/app.js        JS with API endpoints (fetch/axios/template literal) + off-scope URL
  /admin, /admin/       admin panel ; /backup.zip, /config.php.bak ; /.git/HEAD
  /api/v1/users/123     JSON
  /redirect-out         302 -> http://offscope.invalid/landing   (redirect scope violation)
  /redirect-in          302 -> /admin/
  /echo                 echoes method / headers / body (JSON)
  /set-token            sets a JWT cookie, returns JSON with a token
  everything else       404 with a constant body
Host-header virtual hosts: dev.lab.test, admin.lab.test (distinct content);
any other Host gets the default site.
Every request is logged in LAB.log (method, path, host, monotonic ts).
"""
from __future__ import annotations

import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

JWT_NONE = ("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0."
            "eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.")

INDEX = """<!doctype html><html><head><title>Lab Shop</title>
<script src="/static/app.js"></script></head><body>
<a href="/products?id=1&amp;sort=asc">products</a>
<a href="/about">about</a>
<a href="/redirect-out">moved</a>
<a href="/products/42">product 42</a>
<a href="http://offscope.invalid/partner">partner</a>
<a href="mailto:x@y.z">mail</a>
<form action="/login" method="post"><input name="username"><input type="password" name="password">
<input type="hidden" name="csrf_token" value="abc123"></form>
<script>var api = "/api/v2/orders?status=open";</script>
</body></html>"""

APP_JS = """
const base = "/api/v1";
fetch("/api/v1/users/123").then(r => r.json());
axios.get('/api/v2/orders?status=open');
const u = `/api/v1/users/${userId}/profile`;
$.post("/api/v1/login", {});
loadScript("https://cdn.offscope.invalid/lib.js");
var t = "text/html"; var d = "MM/DD/YYYY";
"""

ROBOTS = "User-agent: *\nDisallow: /admin\nDisallow: /secret-backup/\nAllow: /public\nSitemap: /sitemap.xml\n"
SITEMAP_INDEX = ("<?xml version='1.0'?><sitemapindex><sitemap><loc>{base}/sitemap-pages.xml</loc>"
                 "</sitemap></sitemapindex>")
SITEMAP_PAGES = ("<?xml version='1.0'?><urlset>"
                 "<url><loc>{base}/products?id=1</loc></url>"
                 "<url><loc>{base}/products/42</loc></url>"
                 "<url><loc>{base}/about</loc></url>"
                 "<url><loc>http://offscope.invalid/sitemap-entry</loc></url></urlset>")
NOT_FOUND = b"<html><head><title>404</title></head><body>Not Found</body></html>"


class _Lab:
    def __init__(self):
        self.log: list[dict] = []
        self.off_log: list[dict] = []
        self.off_server = None
        self.off_base = None
        self.lock = threading.Lock()
        self.server = None
        self.port = None

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def clear(self):
        with self.lock:
            self.log.clear()
            self.off_log.clear()


LAB = _Lab()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # silence
        pass

    def _send(self, code, body, ctype="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _route(self):
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode(errors="replace") if length else ""
        with LAB.lock:
            LAB.log.append({"method": self.command, "path": self.path, "host": host,
                            "ts": time.monotonic(), "headers": dict(self.headers)})
        path = self.path.split("?")[0]
        base = LAB.base

        if host == "dev.lab.test":
            return self._send(200, f"<html><head><title>Dev Portal</title></head><body>dev build for {host}"
                                   "<a href='/debug'>debug</a></body></html>")
        if re.match(r"^p\d+\.wild\.test$", host):  # parked catch-all family (identical pages)
            return self._send(200, f"<html><head><title>Parked</title></head><body>parked {host}</body></html>")
        if host == "admin.lab.test":
            return self._send(401, "<html><head><title>Admin Login</title></head><body>auth required</body></html>")

        if path == "/":
            return self._send(200, INDEX)
        if path == "/robots.txt":
            return self._send(200, ROBOTS, "text/plain")
        if path == "/sitemap.xml":
            return self._send(200, SITEMAP_INDEX.format(base=base), "application/xml")
        if path == "/sitemap-pages.xml":
            return self._send(200, SITEMAP_PAGES.format(base=base), "application/xml")
        if path == "/static/app.js":
            return self._send(200, APP_JS, "application/javascript")
        if path == "/admin":
            return self._send(301, "", headers={"Location": "/admin/"})
        if path == "/admin/":
            return self._send(200, "<html><head><title>Admin</title></head><body>admin panel</body></html>")
        if path == "/backup.zip":
            return self._send(200, b"PK\x03\x04fakezip" + b"\x00" * 32, "application/zip")
        if path == "/config.php.bak":
            return self._send(200, "<?php $db_pass='x'; ?>", "text/plain")
        if path == "/.git/HEAD":
            return self._send(200, "ref: refs/heads/main\n", "text/plain")
        if path in ("/products", "/about", "/products/42", "/public"):
            return self._send(200, f"<html><head><title>{path}</title></head><body>{path} page "
                                   f"<a href='/products/43'>next</a></body></html>")
        if path.startswith("/api/v1/users/"):
            return self._send(200, json.dumps({"id": 123, "name": "alice"}), "application/json")
        if path == "/redirect-out":
            return self._send(302, "", headers={"Location": "http://offscope.invalid/landing"})
        if path == "/redirect-in":
            return self._send(302, "", headers={"Location": "/admin/"})
        if path == "/echo":
            return self._send(200, json.dumps({"method": self.command, "headers": dict(self.headers),
                                               "body": body, "query": self.path.partition("?")[2]}),
                              "application/json")
        if path == "/embed":  # every kind of subresource pointing at the OFF-SCOPE server
            off = LAB.off_base
            return self._send(200, f"""<!doctype html><html><head><title>Embed</title>
<link rel="stylesheet" href="{off}/style.css"><script src="{off}/evil.js"></script></head><body>
<h1>embed test</h1><img src="{off}/pixel.png"><img src="/static/app.js">
<iframe src="{off}/frame"></iframe>
<script>fetch("{off}/xhr").catch(()=>{{}}); var x=new XMLHttpRequest();
try{{x.open("GET","{off}/xhr2");x.send();}}catch(e){{}}</script></body></html>""")
        if path == "/nav-js":  # JavaScript + meta-refresh navigation off scope
            off = LAB.off_base
            return self._send(200, f"""<html><head><title>Nav</title>
<meta http-equiv="refresh" content="0;url={off}/meta"></head>
<body>nav<script>location.href="{off}/jsnav";</script></body></html>""")
        if path == "/set-token":
            return self._send(200, json.dumps({"token": JWT_NONE}), "application/json",
                              headers={"Set-Cookie": f"session={JWT_NONE}; HttpOnly"})
        return self._send(404, NOT_FOUND)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _route


class OffHandler(BaseHTTPRequestHandler):
    """The OUT-OF-SCOPE server (127.0.0.2). Any request reaching it is a scope
    violation; tests assert OFF_LOG stays empty."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _any(self):
        with LAB.lock:
            LAB.off_log.append({"method": self.command, "path": self.path, "ts": time.monotonic()})
        body = b"off-scope content"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do_OPTIONS = _any


def start() -> _Lab:
    if LAB.server is None:
        LAB.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        LAB.port = LAB.server.server_address[1]
        threading.Thread(target=LAB.server.serve_forever, daemon=True).start()
        try:
            LAB.off_server = ThreadingHTTPServer(("127.0.0.2", 0), OffHandler)
            LAB.off_base = f"http://127.0.0.2:{LAB.off_server.server_address[1]}"
            threading.Thread(target=LAB.off_server.serve_forever, daemon=True).start()
        except OSError:  # no 127.0.0.2 loopback alias on this OS
            LAB.off_server, LAB.off_base = None, "http://offscope.invalid"
    return LAB


def stop() -> None:
    if LAB.server is not None:
        LAB.server.shutdown()
        LAB.server.server_close()
        LAB.server = None
    if getattr(LAB, "off_server", None) is not None:
        LAB.off_server.shutdown()
        LAB.off_server.server_close()
        LAB.off_server = None


if __name__ == "__main__":
    lab = start()
    print(f"web lab on {lab.base} (Ctrl+C to stop)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop()
