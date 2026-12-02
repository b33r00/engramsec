#!/usr/bin/env python3
"""V2 Phase 4 — unified adapter contract + ProjectDiscovery adapters (no pytest).

Every external binary is a FAKE placed first on PATH (records its argv and the
list file it was given, emits fixture JSONL). No real scanner runs and nothing
leaves 127.0.0.1. Covers per-target scope authorization before list files,
gates (approval / config / unsupported), binary identity (Python-httpx impostor
refused), missing binaries, rate flags from the lease, scope proxy for URL tools,
discovered assets never authorized, redaction, evidence/trace, cache identity
(pinned nuclei templates), and ingestion into the existing stores.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import adapters  # noqa: E402
import session as sessionmod  # noqa: E402
import trace as tracemod  # noqa: E402
from config import get_config, load_config, set_config  # noqa: E402

PASS, FAIL, SKIP = [], [], []
SECRET = "sk-live-ZXQ1234567890SECRETTOKEN"


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def run(c):
    return asyncio.run(c)


FAKE = r'''#!{py}
import json, os, sys
name = os.path.basename(sys.argv[0])
argv = sys.argv[1:]
log = os.environ["FAKE_LOG"]
if "-version" in argv or "-V" in argv:
    if os.environ.get("FAKE_IMPOSTOR") == name:
        print("httpx 0.27.0 (python http client)")
    else:
        sys.stderr.write("[INF] Current %s version v9.9.9 (projectdiscovery.io)\n" % name)
    sys.exit(0)
def opt(*names):
    for n in names:
        if n in argv:
            return argv[argv.index(n) + 1]
lst = opt("-l", "-list", "-dL")
items = open(lst).read().split() if lst else []
with open(log, "a") as fh:
    fh.write(json.dumps({{"bin": name, "argv": argv, "list": items}}) + "\n")
out = opt("-o")
recs = []
secret = os.environ.get("FAKE_SECRET", "")
if name == "subfinder":
    for d in items:
        recs += [{{"host": "a." + d, "input": d, "source": "crtsh"}}, {{"host": "evil.notinscope.test", "input": d}}]
elif name == "dnsx":
    for h in items:
        recs.append({{"host": h, "a": ["127.0.0.1", "10.66.66.66"], "cname": ["cdn.thirdparty.test."]}})
elif name == "naabu":
    for h in items:
        recs.append({{"host": h, "ip": "127.0.0.1", "port": 8089, "protocol": "tcp"}})
elif name == "httpx":
    for u in items:
        recs.append({{"url": u, "status_code": 302, "title": "t " + secret, "tech": ["Nginx"],
                      "location": "https://login.thirdparty.test/sso", "host": "127.0.0.1"}})
elif name == "katana":
    for u in items:
        recs.append({{"request": {{"endpoint": u.rstrip("/") + "/about", "method": "GET"}},
                      "response": {{"status_code": 200}}}})
elif name == "nuclei":
    for u in items:
        recs.append({{"template-id": "tech-detect", "info": {{"name": "Tech detect", "severity": "info"}},
                      "matched-at": u, "host": u, "type": "http"}})
elif name == "interactsh-client":
    import stat as _st, time as _t
    cfg = opt("-config")
    probe = {{"bin": "interactsh-probe", "config": cfg,
              "token_in_argv": bool(secret) and any(secret in a for a in argv),
              "token_in_cmdline": bool(secret) and secret in open("/proc/self/cmdline").read(),
              "token_in_environ": bool(secret) and secret in open("/proc/self/environ", errors="replace").read()
                                   .replace("FAKE_SECRET=" + secret, "")}}
    if cfg:
        m = os.stat(cfg).st_mode
        probe.update(cfg_mode=oct(_st.S_IMODE(m)), dir_mode=oct(_st.S_IMODE(os.stat(os.path.dirname(cfg)).st_mode)),
                     cfg_has_token=("token: " in open(cfg).read() and secret in open(cfg).read()))
    with open(log, "a") as fh:
        fh.write(json.dumps(probe) + "\n")
    if os.environ.get("FAKE_ISH_SLEEP"):
        _t.sleep(float(os.environ["FAKE_ISH_SLEEP"]))
    if os.environ.get("FAKE_ISH_FAIL"):
        sys.stderr.write("fatal: could not connect, token=" + secret + "\n")
        sys.exit(1)
    open(opt("-psf"), "w").write("abc123.oob.lab.test\n")
    recs.append({{"protocol": "dns", "unique-id": "abc123", "full-id": "abc123", "remote-address": "127.0.0.1"}})
if out:
    with open(out, "w") as fh:
        for r in recs:
            fh.write(json.dumps(r) + "\n")
'''


class lab:
    def __init__(self, mode="ctf", scope=None, target="127.0.0.1"):
        self.mode, self.scope, self.target = mode, scope or ["127.0.0.1", "localhost"], target

    def __enter__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v2ad-"))
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for b in ("subfinder", "dnsx", "naabu", "httpx", "katana", "nuclei", "interactsh-client", "ffuf"):
            p = self.bin / b
            p.write_text(FAKE.format(py=sys.executable))
            p.chmod(p.stat().st_mode | stat.S_IXUSR)
        self.log = self.tmp / "calls.jsonl"
        self._env = {k: os.environ.get(k) for k in ("PATH", "FAKE_LOG", "FAKE_IMPOSTOR", "FAKE_SECRET",
                                                     "PENTEST_MCP_INTERACTSH_SERVER", "PENTEST_MCP_INTERACTSH_TOKEN",
                                                     "PENTEST_MCP_BIN_DNSX", "PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS",
                                                     "PENTEST_MCP_INTERACTSH_TOKEN_FILE", "FAKE_ISH_SLEEP",
                                                     "FAKE_ISH_FAIL")}
        os.environ["PATH"] = f"{self.bin}:{os.environ['PATH']}"
        os.environ["FAKE_LOG"] = str(self.log)
        for k in ("FAKE_IMPOSTOR", "PENTEST_MCP_INTERACTSH_SERVER", "PENTEST_MCP_INTERACTSH_TOKEN",
                  "PENTEST_MCP_BIN_DNSX", "PENTEST_MCP_INTERACTSH_TOKEN_FILE", "FAKE_ISH_SLEEP", "FAKE_ISH_FAIL"):
            os.environ.pop(k, None)
        os.environ["PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS"] = str(self.tmp)  # V2.1 trusted template root
        os.environ["FAKE_SECRET"] = SECRET
        adapters._IDENTITY_CACHE.clear()
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = self.tmp / "sessions"
        sessionmod.SESSIONS_DIR.mkdir()
        sessionmod.CURRENT_POINTER = sessionmod.SESSIONS_DIR / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode=self.mode, output_dir=str(self.tmp / "out")))
        self.start = sessionmod.session_start("adlab", self.target, scope=self.scope)
        import redaction
        redaction.register_secret(SECRET)
        return self

    def calls(self, b=None):
        if not self.log.exists():
            return []
        cs = [json.loads(x) for x in self.log.read_text().splitlines()]
        return [c for c in cs if b is None or c["bin"] == b]

    def __exit__(self, *exc):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        adapters._IDENTITY_CACHE.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def test_status_identity():
    print("\n[1 status + binary identity]")
    with lab() as L:
        st = run(adapters.status())["adapters"]
        check("8 adapters registered", set(st) == {"subfinder", "dnsx", "naabu", "httpx", "katana", "nuclei",
                                                  "interactsh", "ffuf"}, str(sorted(st)))
        check("fake PD binaries identify", all(st[n]["identity_ok"] for n in ("dnsx", "httpx", "nuclei")))
        check("interactsh reports missing config", "PENTEST_MCP_INTERACTSH_SERVER" in st["interactsh"]["config"])
        check("status probe executes no scan", L.calls() == [])
        os.environ["FAKE_IMPOSTOR"] = "httpx"
        adapters._IDENTITY_CACHE.clear()
        r = run(adapters.run("httpx", ["http://127.0.0.1:9/"]))
        check("Python httpx impostor refused", r["status"] == "unavailable" and "does not identify" in r["reason"],
              str(r)[:300])
        check("impostor never executed for a scan", L.calls("httpx") == [])
        os.environ.pop("FAKE_IMPOSTOR")
        adapters._IDENTITY_CACHE.clear()
        os.environ["PENTEST_MCP_BIN_DNSX"] = str(L.tmp / "nope")
        r = run(adapters.run("dnsx", ["localhost"]))
        check("missing binary -> missing_dependency, nothing installed", r["status"] == "missing_dependency",
              str(r)[:200])
        os.environ.pop("PENTEST_MCP_BIN_DNSX")


def test_scope_and_gates():
    print("\n[2 per-target scope before list files; gates]")
    with lab() as L:
        r = run(adapters.run("subfinder", ["localhost"]))
        check("third-party passive query needs approval", r["status"] == "approval_required"
              and r["gate"] == "gate.third_party_query" and r["executed"] is False)
        check("nothing executed without approval", L.calls() == [])
        r = run(adapters.run("subfinder", ["localhost", "notinscope.test"], approve=True))
        check("subfinder ran", r["status"] == "ran", str(r)[:300])
        c = L.calls("subfinder")[-1]
        check("list file contains ONLY authorized targets", c["list"] == ["localhost"], str(c["list"]))
        check("out-of-scope input reported", [d["target"] for d in r["targets"]["denied"]] == ["notinscope.test"])
        na = {x["value"] for x in r["discovered"]["not_authorized"]}
        check("discovered out-of-scope host not authorized", "evil.notinscope.test" in na, str(r["discovered"]))
        check("discovery never widens scope", not get_config().scope_check("evil.notinscope.test").allowed)
        check("-duc (no update check) always passed", "-duc" in c["argv"])
        r = run(adapters.run("dnsx", ["notinscope.test"]))
        check("no authorized target -> denied (fail closed)", r["status"] == "denied")
        check("denied run never executed", not L.calls("dnsx"))
        ev = [e for e in tracemod.list_events() if e.get("tool") == "adapter_run" and e.get("status") == "denied"]
        check("denial traced", bool(ev))
        r = run(adapters.run("dnsx", ["localhost"], options={"x": 1}))
        check("unknown option rejected", r["status"] == "error")
        r = run(adapters.run("naabu", [f"10.0.0.{i}" for i in range(300)]))
        check("max targets enforced", r["status"] == "error")
        r = run(adapters.run("httpx", ["127.0.0.1"]))
        check("URL adapter rejects bare host", r["status"] == "denied" and "URL" in r["denied_targets"][0]["reason"])


def test_dnsx_naabu():
    print("\n[3 dnsx + naabu]")
    with lab() as L:
        r = run(adapters.run("dnsx", ["localhost"]))
        check("dnsx ran", r["status"] == "ran", str(r)[:200])
        na = {x["value"] for x in r["discovered"]["not_authorized"]}
        check("CNAME target not authorized", "cdn.thirdparty.test" in na, str(na))
        check("resolved out-of-scope IP not authorized", "10.66.66.66" in na)
        sv = get_config()
        set_config(sv.with_overrides(rate_limit=7))
        r = run(adapters.run("naabu", ["127.0.0.1"]))
        c = L.calls("naabu")[-1]["argv"]
        check("naabu connect scan, top-100 default", "-scan-type" in c and c[c.index("-scan-type") + 1] == "c"
              and "-top-ports" in c)
        check("rate flag comes from the lease", "-rate" in c and int(c[c.index("-rate") + 1]) <= 7, str(c))
        import service_inventory as si
        svc = si.query(limit=50, full=True).get("services", [])
        check("open port ingested into existing service inventory", any(s["port"] == 8089 for s in svc),
              str(svc)[:200])
        set_config(sv)


def test_web_adapters():
    print("\n[4 httpx + katana via scope proxy]")
    with lab() as L:
        u = "http://127.0.0.1:9/"
        r = run(adapters.run("httpx", [u]))
        check("httpx ran", r["status"] == "ran", str(r)[:300])
        c = L.calls("httpx")[-1]["argv"]
        check("httpx never follows redirects", "-fr" not in c and "-follow-redirects" not in c)
        check("URL tools go through the scope proxy", "-proxy" in c)
        na = {x["value"] for x in r["discovered"]["not_authorized"]}
        check("redirect target not authorized", "https://login.thirdparty.test/sso" in na, str(na))
        blob = json.dumps(r)
        check("registered secret redacted in records", SECRET not in blob)
        trace_txt = (sessionmod.engagement_dir(None) / "trace.ndjson").read_text()
        check("secret absent from trace", SECRET not in trace_txt)
        import inventory
        eps = inventory.query(limit=50, full=True).get("endpoints", [])
        check("in-scope URL in existing endpoint inventory", any("127.0.0.1" in e["url_template"] for e in eps))
        r = run(adapters.run("katana", [u], options={"depth": 9}))
        check("katana depth validated", r["status"] == "error")
        r = run(adapters.run("katana", [u], options={"depth": 2}))
        check("katana ran", r["status"] == "ran" and r["count"] == 1, str(r)[:200])
        check("katana -fs fqdn + proxy", {"-fs", "-proxy"} <= set(L.calls("katana")[-1]["argv"]))


def test_nuclei():
    print("\n[5 nuclei: approval, pinned explicit templates, candidates, cache identity]")
    with lab() as L:
        tdir = L.tmp / "templates"
        (tdir / "http").mkdir(parents=True)
        good = tdir / "http" / "tech-detect.yaml"
        good.write_text("id: tech-detect\ninfo:\n  name: Tech detect\n  severity: info\n  tags: tech\nhttp:\n  - method: GET\n"
                        "    path:\n      - \"{{BaseURL}}/\"\n")
        (tdir / "http" / "evil.yaml").write_text("id: evil\ninfo:\n  name: x\n  tags: intrusive,rce\ncode:\n  - engine: sh\n")
        u = "http://127.0.0.1:9/"
        r = run(adapters.run("nuclei", [u], options={"template_dir": str(tdir), "templates": ["http/tech-detect.yaml"]}))
        check("nuclei needs operator approval (gate.active_scan)", r["status"] == "approval_required")
        r = run(adapters.run("nuclei", [u], options={"templates": ["x.yaml"]}, approve=True))
        check("pinned template_dir required", r["status"] == "error" and "template_dir" in r["message"])
        r = run(adapters.run("nuclei", [u], options={"template_dir": str(tdir)}, approve=True))
        check("no default template set", r["status"] == "error")
        r = run(adapters.run("nuclei", [u], options={"template_dir": str(tdir), "templates": ["http/evil.yaml"]},
                             approve=True))
        check("code/intrusive template refused", r["status"] == "error", str(r))
        r = run(adapters.run("nuclei", [u], options={"template_dir": str(tdir), "tags": ["intrusive"]}, approve=True))
        check("intrusive tag refused", r["status"] == "error")
        r = run(adapters.run("nuclei", [u], options={"template_dir": str(tdir), "templates": ["../x.yaml"]},
                             approve=True))
        check("template path traversal refused", r["status"] == "error")
        opts = {"template_dir": str(tdir), "templates": ["http/tech-detect.yaml"]}
        r = run(adapters.run("nuclei", [u], options=opts, approve=True))
        check("nuclei ran", r["status"] == "ran", str(r)[:300])
        c = L.calls("nuclei")[-1]["argv"]
        check("no interactsh, no update check, redirects disabled", {"-ni", "-duc", "-disable-redirects"} <= set(c))
        check("pinned template hash recorded", len((r.get("pinned") or {}).get("templates_sha256", "")) == 64)
        check("nuclei receives only the validated template file (no dir/tag resolution)",
              "-tags" not in c and c[c.index("-t") + 1] == str(good.resolve()) and c.count("-t") == 1, str(c))
        import evidence
        fs = evidence.list_findings()
        check("match stored as CANDIDATE only", fs and all(f["verification_status"] != "verified" for f in fs)
              and any("nuclei candidate" in f["title"] for f in fs), str([(f["title"], f["verification_status"]) for f in fs]))
        n = len(L.calls("nuclei"))
        r2 = run(adapters.run("nuclei", [u], options=opts, approve=True))
        check("identical run served from cache", r2.get("cached") is True and len(L.calls("nuclei")) == n)
        good.write_text(good.read_text() + "# changed\n")
        r3 = run(adapters.run("nuclei", [u], options=opts, approve=True))
        check("changed template invalidates cache", not r3.get("cached") and len(L.calls("nuclei")) == n + 1)


def test_interactsh():
    print("\n[6 interactsh: operator-owned server only]")
    with lab() as L:
        r = run(adapters.run("interactsh", []))
        check("no server configured -> unavailable", r["status"] == "unavailable" and "never uses a default"
              in r["reason"])
        os.environ["PENTEST_MCP_INTERACTSH_SERVER"] = "oob.lab.test"
        os.environ["PENTEST_MCP_INTERACTSH_TOKEN"] = SECRET
        r = run(adapters.run("interactsh", [], options={"duration": 5}))
        check("interactsh ran with configured server", r["status"] == "ran", str(r)[:300])
        check("payload returned", r.get("payload") == "abc123.oob.lab.test")
        check("interaction parsed", r["count"] == 1)
        c = L.calls("interactsh-client")[-1]["argv"]
        check("explicit -server used", c[c.index("-server") + 1] == "oob.lab.test")
        check("token never passed as -token", "-token" not in c and "-t" not in c and SECRET not in json.dumps(c))
        trace_txt = (sessionmod.engagement_dir(None) / "trace.ndjson").read_text()
        check("server token redacted from trace", SECRET not in trace_txt and SECRET not in json.dumps(r))
        os.environ["PENTEST_MCP_INTERACTSH_SERVER"] = "http://bad/url"
        r = run(adapters.run("interactsh", []))
        check("malformed server rejected", r["status"] == "unavailable")


def test_bugbounty():
    print("\n[7 bug bounty: port discovery gated; ffuf delegated]")
    with lab(mode="bugbounty", target="app.lab.test", scope=["app.lab.test", "127.0.0.1"]) as L:
        r = run(adapters.run("naabu", ["127.0.0.1"]))
        check("bug-bounty port scan needs approval", r["status"] == "approval_required"
              and r["gate"] == "gate.active_scan_bugbounty")
        r = run(adapters.run("ffuf", ["http://127.0.0.1:9/"]))
        check("ffuf adapter delegates to hardened ffuf_fuzz (FUZZ required)", r.get("status") == "error"
              and "FUZZ" in str(r.get("result")))


def main() -> int:
    for t in (test_status_identity, test_scope_and_gates, test_dnsx_naabu, test_web_adapters, test_nuclei,
              test_interactsh, test_bugbounty):
        try:
            t()
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            check(f"{t.__name__} raised", False, repr(e))
    print("=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
