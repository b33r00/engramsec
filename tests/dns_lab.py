"""A controlled local DNS lab for AXFR testing, backed by bind9 (named).

Spins up an authoritative server on 127.0.0.1:<port> that allows zone transfer
of a small fixture zone, so dns_zone_transfer can be exercised end-to-end
against real DNS wire traffic — no internet, no third-party server.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ZONE = "example.lab"

NAMED_CONF = """\
options {{
    directory "{d}";
    pid-file "{d}/named.pid";
    listen-on port {port} {{ 127.0.0.1; }};
    listen-on-v6 {{ none; }};
    allow-query {{ any; }};
    allow-transfer {{ any; }};
    recursion no;
    dnssec-validation no;
}};
controls {{ }};
zone "{zone}" {{ type master; file "{d}/{zone}.zone"; }};
"""

ZONE_FILE = """\
$TTL 300
@   IN  SOA ns1.example.lab. admin.example.lab. ( 2024010101 3600 600 86400 300 )
@       IN  NS      ns1.example.lab.
ns1     IN  A       127.0.0.1
@       IN  A       10.0.0.1
www     IN  A       10.0.0.2
admin   IN  A       10.0.0.3
dev     IN  CNAME   www.example.lab.
ext     IN  CNAME   target.evil-out-of-scope.com.
"""


class DnsLab:
    def __init__(self, port: int = 5354):
        self.port = port
        self.proc: subprocess.Popen | None = None
        self.dir: str | None = None

    def available(self) -> bool:
        return shutil.which("named") is not None and shutil.which("dig") is not None

    def __enter__(self) -> "DnsLab":
        self.dir = tempfile.mkdtemp(prefix="dnslab-")
        d = Path(self.dir)
        (d / "named.conf").write_text(NAMED_CONF.format(d=self.dir, port=self.port, zone=ZONE))
        (d / f"{ZONE}.zone").write_text(ZONE_FILE)
        self.proc = subprocess.Popen(
            ["named", "-c", str(d / "named.conf"), "-f"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        # wait until the zone answers (serial query), up to ~4s
        for _ in range(20):
            time.sleep(0.2)
            try:
                r = subprocess.run(
                    ["dig", "+short", f"@127.0.0.1", "-p", str(self.port), "SOA", ZONE],
                    capture_output=True, text=True, timeout=3,
                )
                if r.stdout.strip():
                    break
            except subprocess.SubprocessError:
                pass
        return self

    def ready(self) -> bool:
        try:
            r = subprocess.run(
                ["dig", "+short", "@127.0.0.1", "-p", str(self.port), "SOA", ZONE],
                capture_output=True, text=True, timeout=3,
            )
            return bool(r.stdout.strip())
        except subprocess.SubprocessError:
            return False

    def __exit__(self, *exc) -> None:
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)
