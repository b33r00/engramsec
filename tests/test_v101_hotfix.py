#!/usr/bin/env python3
"""EngramSec v1.0.1 security & reliability hotfix tests (from the first external
validation against an external lab). No pytest; no traffic to any real target: name
resolution is injected (scope.RESOLVER), SSH runs against a throwaway local
sshd on 127.0.0.1, scanners are only asked for policy decisions.

  P0 CTF scope enforcement   · P0 credential redaction
  P1 SSH adapter             · P1 canonical services · P1 methodology state
  P1 resume scope hash       · P2 shell offset / multiline wait_for / ports
"""
from __future__ import annotations

import asyncio
import getpass
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import engagement as E  # noqa: E402
import evidence  # noqa: E402
import redaction  # noqa: E402
import scope as S  # noqa: E402
import service_inventory as si  # noqa: E402
import session as sessionmod  # noqa: E402
import trace as tracemod  # noqa: E402
from config import command_ports, get_config, load_config, set_config  # noqa: E402

PASS, FAIL, SKIP = [], [], []

LAB_HOST, LAB_IP, NEIGHBOR = "lab.example", "198.51.100.10", "198.51.100.11"  # RFC 2606 / RFC 5737 placeholders
LAB_SCOPE = [f"{LAB_HOST}:5000", f"{LAB_IP}:5000"]
PW = "Lab-Pw-Example1"   # placeholder credential for the lifecycle test only


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def skip(name, why):
    SKIP.append(name)
    print(f"  [SKIP] {name} — {why}")


def run(c):
    return asyncio.run(c)


def fake_dns(table: dict):
    S.RESOLVER = lambda h: table.get(h, [])
    S._RES_CACHE.clear()


class engagement:
    """Isolated session store; scope from session_start like a real engagement."""

    def __init__(self, name="v101", mode="ctf", target=LAB_HOST, scope=None, dns=None):
        self.name, self.mode, self.target, self.scope = name, mode, target, scope
        self.dns = {LAB_HOST: [LAB_IP]} if dns is None else dns

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="v101-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        sessionmod.clear_pin()
        fake_dns(self.dns)
        set_config(load_config(mode=self.mode, output_dir=self.tmp + "/out"))
        self.start = sessionmod.session_start(self.name, self.target, scope=self.scope)
        return self

    @property
    def dir(self) -> Path:
        return Path(self.tmp) / sessionmod._slugify(self.name)

    def fresh_process(self):
        sessionmod.clear_pin()
        set_config(load_config(mode=self.mode, output_dir=self.tmp + "/out"))

    def disk_text(self) -> str:
        out = []
        for p in Path(self.tmp).rglob("*"):
            if p.is_file() and p.suffix not in (".sqlite", ".lock") and "sqlite" not in p.name:
                try:
                    out.append(p.read_text(errors="replace"))
                except OSError:
                    pass
        return "\n".join(out)

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        S.RESOLVER = None
        S._RES_CACHE.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


# ====================================================================== P0 scope


def test_ctf_scope_lab_matrix():
    print("\n[P0 CTF scope — lab matrix (explicit hostname + IP, TCP/5000 only)]")
    with engagement(scope=LAB_SCOPE) as eg:
        check("session started with explicit scope", eg.start["status"] == "started", str(eg.start))
        check("explicit list IS the scope (bare target not silently added)",
              eg.start["scope"] == LAB_SCOPE, str(eg.start["scope"]))
        check("hostname association recorded", eg.start["scope_resolution"] == {LAB_HOST: [LAB_IP]})
        cfg = get_config()
        a = lambda t, p=None, pr="tcp": cfg.authorize(t, p, pr)  # noqa: E731
        check("original lab IP TCP/5000 allowed", a(LAB_IP, 5000).allowed)
        check("hostname TCP/5000 allowed (resolves to the recorded IP)", a(LAB_HOST, 5000).allowed)
        check("same IP TCP/22 denied", not a(LAB_IP, 22).allowed)
        check("hostname TCP/22 denied", not a(LAB_HOST, 22).allowed)
        check("neighbouring IP TCP/5000 denied", not a(NEIGHBOR, 5000).allowed)
        check("different hostname denied", not a("other.example", 5000).allowed)
        check("subdomain of the target denied (no implied wildcard)", not a("x." + LAB_HOST, 5000).allowed)
        check("parent domain denied", not a("example", 5000).allowed)
        check("different protocol (UDP/5000) denied", not a(LAB_IP, 5000, "udp").allowed)
        check("unknown target denied", not a("unknown.invalid").allowed)
        check("CIDR around the IP denied", not cfg.scope_check(LAB_IP.rsplit(".", 1)[0] + ".0/24").allowed)
        # execution boundary: the runner's policy for real command lines
        pd = cfg.policy_denial
        check("runner: nmap -p 5000 <ip> allowed", pd(["nmap", "-p", "5000", "-sV", LAB_IP], target=LAB_IP) is None)
        check("runner: nmap -p- <ip> denied (ports beyond scope)", pd(["nmap", "-p-", LAB_IP], target=LAB_IP))
        check("runner: nmap default top-1000 denied (unknown ports)", pd(["nmap", LAB_IP], target=LAB_IP))
        check("runner: nmap -p 22,5000 denied", pd(["nmap", "-p", "22,5000", LAB_IP], target=LAB_IP))
        check("runner: nmap -sU -p 5000 denied (protocol)", pd(["nmap", "-sU", "-p", "5000", LAB_IP], target=LAB_IP))
        check("runner: neighbour IP inside a command denied",
              pd(["nmap", "-p", "5000", LAB_IP, NEIGHBOR], target=LAB_IP))
        check("runner: explicit port/protocol from a service tool honoured",
              pd(["ssh-keyscan", "-p", "5000", LAB_HOST], target=LAB_HOST, port=5000, protocol="tcp") is None
              and pd(["ssh-keyscan", "-p", "22", LAB_HOST], target=LAB_HOST, port=22, protocol="tcp"))
        check("runner: port-restricted host + tool with unknown ports denied",
              pd(["enum4linux-ng", "-A", LAB_IP], target=LAB_IP))
        # the MCP-facing explanation
        sc = S.scope_check(LAB_IP, 22)
        check("scope_check explains the denial (not 'unscoped/allowed')", sc["allowed"] is False
              and sc["status"] == "out_of_scope", str(sc))


def test_resolution_never_expands():
    print("\n[P0 resolution only restricts — DNS change, unresolvable, hostname-only scope]")
    with engagement(scope=LAB_SCOPE) as eg:
        cfg = get_config()
        fake_dns({LAB_HOST: [NEIGHBOR]})  # DNS now points elsewhere (rebinding / change)
        d = cfg.authorize(LAB_HOST, 5000, "tcp")
        check("hostname now resolving to an unauthorized IP is denied", not d.allowed and NEIGHBOR in d.reason,
              d.reason)
        fake_dns({})
        check("unresolvable hostname denied at execution", not cfg.authorize(LAB_HOST, 5000, "tcp").allowed)
        check("pure policy check unaffected by DNS (labels only)", cfg.scope_check(LAB_HOST, 5000).allowed)
    with engagement(target="box.ctf", scope=None, dns={"box.ctf": ["10.10.11.5"]}) as eg:
        cfg = get_config()
        check("default CTF scope = exact supplied host", eg.start["scope"] == ["box.ctf"], str(eg.start["scope"]))
        check("hostname-only scope usable via its recorded association", cfg.authorize("box.ctf", 80, "tcp").allowed)
        check("its resolved IP is NOT authorized for direct use", not cfg.authorize("10.10.11.5", 80, "tcp").allowed)
        check("a subdomain is not authorized", not cfg.authorize("dev.box.ctf", 80, "tcp").allowed)
    with engagement(target="nxdomain.ctf", scope=None, dns={}) as eg:
        check("session_start fails closed on an unresolvable scope hostname", eg.start["status"] == "error"
              and "resolution" in eg.start["message"], str(eg.start))


def test_scope_start_rules_and_persistence():
    print("\n[P0 session_start rules, persistence, fresh process, exclusions, bug bounty]")
    with engagement(scope=["10.9.9.9"]) as eg:
        check("explicit scope that does not cover the target is refused", eg.start["status"] == "error"
              and "not covered" in eg.start["message"], str(eg.start))
    with engagement(target="10.1.1.1", scope=["10.1.1.1:5000/udp", "bogus entry!!"]) as eg:
        check("invalid scope entries are refused, never dropped", eg.start["status"] == "error"
              and "invalid CTF scope" in eg.start["message"], str(eg.start))
    with engagement(target="10.1.1.1", scope=["10.1.1.1:5000/udp"]) as eg:
        cfg = get_config()
        check("explicit /udp entry authorizes UDP", cfg.authorize("10.1.1.1", 5000, "udp").allowed)
        check("... and not TCP", not cfg.authorize("10.1.1.1", 5000, "tcp").allowed)
    with engagement(scope=LAB_SCOPE) as eg:
        st = json.loads((eg.dir / "state.json").read_text())
        check("effective scope + association persisted in state.json",
              st["scope"] == LAB_SCOPE and st["scope_resolution"] == {LAB_HOST: [LAB_IP]})
        eg.fresh_process()
        cfg = get_config()
        check("fresh process: inline config empty", cfg.scope == [])
        check("fresh process: IP:5000 still allowed", cfg.authorize(LAB_IP, 5000, "tcp").allowed)
        check("fresh process: IP:22 still denied", not cfg.authorize(LAB_IP, 22, "tcp").allowed)
        check("fresh process: neighbour still denied", not cfg.authorize(NEIGHBOR, 5000, "tcp").allowed)
        r = sessionmod.session_start("v101", LAB_HOST)  # resume WITHOUT scope=
        check("resume without scope keeps the persisted scope (never broadens)", r.get("scope") == LAB_SCOPE,
              str(r.get("scope")))
        check("... port 22 still denied after resume", not get_config().authorize(LAB_IP, 22, "tcp").allowed)
    # CTF without any engagement scope: nothing authorized
    tmp = tempfile.mkdtemp(prefix="v101-none-")
    orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
    try:
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = Path(tmp), Path(tmp) / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode="ctf"))
        d = get_config().scope_check("127.0.0.1")
        check("CTF with no scope at all fails closed", not d.allowed and "fail-closed" in d.reason, d.reason)
        set_config(load_config(mode="bugbounty"))
        check("bug bounty with no scope still fails closed", not get_config().scope_check("example.com").allowed)
        set_config(load_config(mode="bugbounty", scope=["example.com"]))
        check("bug bounty inline list keeps its historical domain+subdomains meaning",
              get_config().scope_check("a.example.com").allowed and not get_config().scope_check("evil.com").allowed)
    finally:
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = orig
        sessionmod.clear_pin()
        shutil.rmtree(tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))
    # exclusions win in CTF (scope file)
    with engagement(target="127.0.0.1", scope=None) as eg:
        f = Path(eg.tmp) / "s.yaml"
        f.write_text("in_scope:\n  - 127.0.0.0/24\nout_of_scope:\n  - 127.0.0.9\n  - {target: 127.0.0.1, ports: [22]}\n")
        r = sessionmod.session_start("v101", "127.0.0.1", scope_file=str(f))
        cfg = get_config()
        check("CTF scope file accepted", r["status"] in ("started", "resumed"), str(r))
        check("exclusion wins over an allowing CIDR", not cfg.scope_check("127.0.0.9").allowed
              and cfg.scope_check("127.0.0.8").allowed)
        check("port exclusion wins", not cfg.authorize("127.0.0.1", 22, "tcp").allowed
              and cfg.authorize("127.0.0.1", 80, "tcp").allowed)


def test_execution_boundaries():
    print("\n[P0 every execution boundary re-checks scope (runner, service gate, web gate, shell, DNS)]")
    from tools import webcore
    from tools.runner import run_command
    from tools.services import core
    import shell as shellmod
    with engagement(scope=LAB_SCOPE) as eg:
        r = run(run_command(["nmap", "-p", "22", LAB_IP], target=LAB_IP))
        check("runner refuses before spawning (no process, denied result)", r.get("denied") and r["returncode"] is None)
        check("service gate: ssh_enum-style gate denies TCP/22", run(core.gate(LAB_IP, 22, "ssh_enum")))
        check("service gate: TCP/5000 allowed", run(core.gate(LAB_IP, 5000, "ssh_enum")) is None)
        check("service gate: UDP/5000 denied", run(core.gate(LAB_IP, 5000, "snmp_enum", protocol="udp")))
        check("web gate: http://ip:5000/ allowed, http://ip/ denied",
              webcore.scope_gate(f"http://{LAB_IP}:5000/") is None and webcore.scope_gate(f"http://{LAB_IP}/"))
        check("web gate: neighbour denied", webcore.scope_gate(f"http://{NEIGHBOR}:5000/"))
        check("shell policy (CTF now enforced): line naming the neighbour denied",
              shellmod._policy_denial(f"nc -zv {NEIGHBOR} 5000"))
        from tools import dns as dnsmod
        res = run(dnsmod.dns_resolve(["other.example"]))
        check("dns_resolve no longer resolves out-of-scope names in CTF",
              all(h.get("resolved_ips") in ([], None) for h in res.get("hosts", [])), json.dumps(res)[:300])


def test_command_port_parser():
    print("\n[P0 command port parser]")
    check("-p 22,80", command_ports(["nmap", "-p", "22,80", "h"]) == ({22, 80}, {"tcp"}))
    check("-p1-3", command_ports(["nmap", "-p1-3", "h"])[0] == {1, 2, 3})
    check("-p- => unknown/all", command_ports(["nmap", "-p-", "h"])[0] is None)
    check("no -p => unknown", command_ports(["nmap", "-sV", "h"])[0] is None)
    check("-sU => udp", command_ports(["nmap", "-sU", "-p", "161", "h"])[1] == {"udp"})
    check("T:/U: spec", command_ports(["nmap", "-sS", "-sU", "-p", "T:22,U:53", "h"]) == ({22, 53}, {"tcp", "udp"}))
    check("non-scanner => unknown", command_ports(["curl", "-p", "x"]) == (None, None))
    from config import IPV4_RE
    check("IPv4 scanner ignores SNMP OIDs (1.3.6.1.2.1.1.1.0 is not an IP)",
          IPV4_RE.findall("snmpget udp:127.0.0.1:161 1.3.6.1.2.1.1.1.0") == ["127.0.0.1"])
    with engagement(target="127.0.0.1", scope=["127.0.0.1"], dns={}):
        check("runner: snmpget with OIDs allowed for an in-scope host (regression)",
              get_config().policy_denial(["snmpget", "-v3", "udp:127.0.0.1:161", "1.3.6.1.2.1.1.1.0"],
                                         target="127.0.0.1", port=161, protocol="udp") is None)


# ====================================================================== P0 redaction


def test_redaction_patterns():
    print("\n[P0 credential redaction — patterns and false positives]")
    redaction.forget_secrets()
    rt = redaction.redact_text
    check("bare password NOT recognisable unless registered (documented)", rt(PW) == PW)
    import base64 as _b64
    from urllib.parse import quote as _q
    redaction.register_secret(PW, "labuser")
    check("bare password redacted once registered", PW not in rt(f"pw is {PW} ok") and "<redacted" in rt(PW))
    check("registered: url-encoded form", _q(PW) not in rt("u=" + _q(PW)) and PW not in rt("u=" + _q(PW)))
    _basic = _b64.b64encode(f"labuser:{PW}".encode()).decode()
    check("registered: HTTP Basic form", _basic not in rt("Authorization: Basic " + _basic))
    redaction.forget_secrets()
    cases = {
        "sshpass -p s3cr3t ssh -p 5000 u@h": ("s3cr3t", "-p 5000"),
        "sshpass -ps3cr3t ssh u@h": ("s3cr3t", None),
        "SSHPASS=s3cr3t sshpass -e ssh -p 5000 u@h": ("s3cr3t", "-p 5000"),
        "export DB_PASSWORD=s3cr3t; echo ok": ("s3cr3t", "; echo ok"),
        "API_TOKEN='s3cr3t' run": ("s3cr3t", None),
        "password=s3cr3t&user=a": ("s3cr3t", "user=a"),
        '{"password": "s3cr3t", "port": 5000}': ("s3cr3t", '"port": 5000'),
        "user: bob\nPassword: s3cr3t\nPort: 22": ("s3cr3t", "Port: 22"),
        "ssh://bob:s3cr3t@h:22/": ("s3cr3t", "@h:22"),
        "curl -u admin:s3cr3t http://h": ("s3cr3t", "admin:"),
        "smbclient -U guest%s3cr3t //h/s -p 445": ("s3cr3t", "-p 445"),
        "app --password s3cr3t --port 22": ("s3cr3t", "--port 22"),
        "mysql -uroot -ps3cr3t db": ("s3cr3t", None),
        "Authorization: Bearer s3cr3t": ("s3cr3t", None),
    }
    for text, (secret, keep) in cases.items():
        out = rt(text)
        check(f"redacted: {text.splitlines()[0][:40]!r}", secret not in out and (keep is None or keep in out), out)
    keep_cases = ["nmap -p 5000 -sV 198.51.100.10", "ssh -p 5000 user@host", "ffuf -u http://h:8080/FUZZ -w w",
                  "PasswordAuthentication yes", "auth methods: publickey,password", "Port: 22",
                  "user@host's password:", "mysql -u root -p -P 3306", "PASS=10 FAIL=0"]
    for text in keep_cases:
        check(f"preserved: {text!r}", rt(text) == text, rt(text))
    ra = redaction.redact_argv
    check("argv: sshpass -p masked, wrapped ssh -p 5000 kept",
          ra(["sshpass", "-p", "x1y2", "ssh", "-p", "5000", "h"]) == ["sshpass", "-p", "<redacted>", "ssh", "-p", "5000", "h"])
    check("argv: nmap -p 5000 kept", ra(["nmap", "-p", "5000", "h"]) == ["nmap", "-p", "5000", "h"])
    check("argv: smbclient -p 445 kept, -U user%pw masked",
          ra(["smbclient", "-U", "a%x1y2", "-p", "445"]) == ["smbclient", "-U", "a%<redacted>", "-p", "445"])
    check("argv: enum4linux-ng -p <pw> masked", "x1y2" not in ra(["enum4linux-ng", "-u", "a", "-p", "x1y2", "h"]))
    check("argv: ffuf -u URL kept", ra(["ffuf", "-u", "http://h:80/FUZZ"]) == ["ffuf", "-u", "http://h:80/FUZZ"])
    check("argv: curl Authorization header masked, Accept kept",
          ra(["curl", "-H", "Authorization: Bearer x1y2", "-H", "Accept: a"])[2] == "Authorization: <redacted>"
          and ra(["curl", "-H", "Accept: a"])[2] == "Accept: a")
    check("evidence.sanitize_cmd no longer masks nmap ports",
          evidence.sanitize_cmd(["nmap", "-p", "5000", "h"]) == ["nmap", "-p", "5000", "h"])
    check("safe_error redacts exception text", "x1y2" not in redaction.safe_error(ValueError("password=x1y2")))


def test_redaction_lifecycle():
    print("\n[P0 secret lifecycle — nothing persisted anywhere (trace, evidence, journal, state, checkpoint, log)]")
    redaction.forget_secrets()
    import shell as shellmod
    from tools.runner import ACTIVITY_LOG, run_command
    log_before = ACTIVITY_LOG.stat().st_size if ACTIVITY_LOG.exists() else 0
    with engagement(target="127.0.0.1", scope=["127.0.0.1"], dns={}) as eg:
        redaction.register_secret(PW, "labuser")
        # shell input like the external run (never sent to tmux here: trace path only)
        tracemod.record_shell(f"sshpass -p {PW} ssh -p 5000 labuser@127.0.0.1", "ran", None, "t1")
        tracemod.record_shell("SSHPASS=Unreg1stered sshpass -e ssh -p 5000 x", "ran", None, "t2")
        r = run(run_command(["sh", "-c", f"echo login {PW}; echo done"], target="127.0.0.1", secrets=[PW]))
        ev = evidence.record_execution_evidence("probe", "127.0.0.1", {"result": r})
        f = evidence.add_finding(f"creds labuser / {PW}", "127.0.0.1:5000", tool="manual",
                                 notes=f"password: {PW}")
        sessionmod.session_note("credential", f"labuser {PW}")
        E.hypothesis_add(f"login works with {PW}", description="password=Unreg1stered")
        E.checkpoint_create(reason="completion", note=f"used {PW}")
        try:
            raise RuntimeError(f"sshpass -p {PW} failed")
        except RuntimeError as e:
            msg = redaction.safe_error(e)
        text = eg.disk_text()
        check("registered password absent from every engagement file", PW not in text)
        check("unregistered SSHPASS= / password= values absent too", "Unreg1stered" not in text)
        check("ports preserved in the trace (-p 5000)", "-p 5000" in (eg.dir / "trace.ndjson").read_text())
        import evidence_integrity as EI
        vr = EI.evidence_verify(full=True)
        check("hash chain + evidence integrity still verify after redaction", vr.get("integrity") == "ok",
              str({k: vr.get(k) for k in ("integrity", "issues_total", "issues_sample")}))
        check("runner result stdout redacted", PW not in r["stdout"] and "done" in r["stdout"])
        check("exception text redacted", PW not in msg)
        check("finding title/notes redacted", PW not in json.dumps(evidence.get_finding(f["finding_id"])))
        check("evidence record redacted", ev and PW not in json.dumps(evidence.load_evidence(ev["evidence_id"])))
    new_log = ACTIVITY_LOG.read_text()[log_before:] if ACTIVITY_LOG.exists() else ""
    check("activity log carries no password", PW not in new_log)
    redaction.forget_secrets()


def test_mcp_boundary():
    print("\n[P0 MCP boundary — arguments registered before execution, responses/errors redacted]")
    import server
    redaction.forget_secrets()
    with engagement(target="127.0.0.1", scope=["127.0.0.1"], dns={}) as eg:
        tm = server.mcp._tool_manager
        out = run(tm.call_tool("secret_register", {"value": "Zq9-unique-secret"}, None))
        check("secret_register returns no secret", "Zq9-unique-secret" not in json.dumps(out, default=str))
        r = run(tm.call_tool("session_note", {"kind": "note", "text": "token is Zq9-unique-secret"}, None))
        check("response never echoes a registered secret", "Zq9-unique-secret" not in json.dumps(r, default=str))
        check("journal/state never store it", "Zq9-unique-secret" not in eg.disk_text())
        try:
            run(tm.call_tool("smb_enum", {"host": "127.0.0.1", "port": 1, "username": "u",
                                          "password": "Pw-arg-7781", "timeout": 2}, None))
        except Exception as e:  # noqa: BLE001
            check("tool exception text carries no password", "Pw-arg-7781" not in str(e))
        check("tool 'password' argument registered before the body ran (trace clean)",
              "Pw-arg-7781" not in eg.disk_text())
    redaction.forget_secrets()


# ====================================================================== P1 resume hash


def subprocess_resume(tmp: str) -> dict:
    code = ("import json,sys; sys.path.insert(0, %r); import engagement as E; "
            "print(json.dumps(E.engagement_resume(), default=str))" % str(REPO))
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp}
    env.pop("PENTEST_MCP_ENGAGEMENT", None)
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=120)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"error": r.stdout[-500:] + r.stderr[-1500:]}


def test_resume_scope_hash():
    print("\n[P1 resume scope hash — identical, genuine change, missing historical/current, fresh process]")
    # reproduction: resume BEFORE session_start, then session_start
    tmp = tempfile.mkdtemp(prefix="v101-res-")
    orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
    try:
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = Path(tmp), Path(tmp) / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode="ctf"))
        fake_dns({LAB_HOST: [LAB_IP]})
        sessionmod.set_current_engagement("ext-repro")
        E.engagement_resume("ext-repro")  # writes a checkpoint with NO scope (hash None)
        sessionmod.session_start("ext-repro", LAB_HOST, scope=LAB_SCOPE)
        cp = json.loads((Path(tmp) / "ext-repro" / "state" / "checkpoint.json").read_text())
        check("first scope after a scope-less checkpoint is 'established', not 'changed'",
              cp.get("scope_established") and not cp.get("scope_changed"), json.dumps(cp.get("scope_changed")))
        r = E.engagement_resume("ext-repro")
        check("identical hashes: no SCOPE CHANGED (external-validation false positive fixed)",
              not any("SCOPE" in w for w in r["warnings"]) and r["scope_check"]["match"] is True, str(r["warnings"]))
        rr = subprocess_resume(tmp)
        check("fresh-process resume: match, no warning", rr.get("scope_check", {}).get("match") is True
              and not any("SCOPE" in w for w in rr.get("warnings", [])), str(rr)[:400])
        # legacy v1.0.0 hash of the same entries
        cur = E.scope_ref()
        cp = json.loads((Path(tmp) / "ext-repro" / "state" / "checkpoint.json").read_text())
        cp["scope"]["sha256"] = cur["legacy_sha256"]
        cp.pop("scope_established", None)
        (Path(tmp) / "ext-repro" / "state" / "checkpoint.json").write_text(json.dumps(cp))
        r = E.engagement_resume("ext-repro")
        check("v1.0.0-format hash of the same scope is a match (upgrade is not a change)",
              r["scope_check"]["match"] is True and not any("SCOPE" in w for w in r["warnings"]), str(r["scope_check"]))
        # genuine change
        sessionmod.session_start("ext-repro", LAB_HOST, scope=LAB_SCOPE + [f"{LAB_IP}:22"])
        rr = subprocess_resume(tmp)
        check("genuine change reported by a fresh resume",
              any("SCOPE CHANGED" in w for w in rr.get("warnings", [])), str(rr.get("warnings")))
        r2 = E.engagement_resume("ext-repro")
        check("after it was presented once, the next resume is quiet",
              not any("SCOPE" in w for w in r2["warnings"]), str(r2["warnings"]))
        # missing current hash: the scope disappears
        st = json.loads((Path(tmp) / "ext-repro" / "state.json").read_text())
        st["scope"] = []
        (Path(tmp) / "ext-repro" / "state.json").write_text(json.dumps(st))
        sessionmod.clear_pin()
        set_config(load_config(mode="ctf"))
        sessionmod.set_current_engagement("ext-repro")
        r3 = E.engagement_resume("ext-repro")
        check("missing current scope is reported (SCOPE MISSING), never hidden",
              any("SCOPE MISSING" in w for w in r3["warnings"]), str(r3["warnings"]))
        check("hash helper: None vs None equal, None vs x not",
              E.scope_hash_equal(None, {"sha256": None}) and not E.scope_hash_equal(None, {"sha256": "x"}))
    finally:
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = orig
        sessionmod.clear_pin()
        S.RESOLVER = None
        shutil.rmtree(tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


# ====================================================================== P1 services


NMAP_XML = """<?xml version="1.0"?><nmaprun><host><address addr="%s" addrtype="ipv4"/>
<hostnames><hostname name="%s" type="user"/><hostname name="v2202603117937437836.luckysrv.de" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="5000"><state state="open"/><service name="ssh" product="OpenSSH" version="10.0p2"/></port></ports>
</host></nmaprun>"""


def test_canonical_services():
    print("\n[P1 canonical service identity — hostname/IP dedup, aliases, evidence, legacy untouched]")
    with engagement(scope=LAB_SCOPE) as eg:
        a = si.upsert(LAB_IP, 5000, "tcp", "open", "ssh", source_tool="nmap")
        b = si.upsert(LAB_HOST, 5000, "tcp", "open", "ssh", source_tool="ssh_enum")
        check("IP and hostname are ONE service", a["service_id"] == b["service_id"] and si.query()["total"] == 1)
        check("hostname kept as alias", LAB_HOST in b.get("aliases", []))
        check("find() by hostname returns the canonical record", si.find(LAB_HOST, 5000)["service_id"] == a["service_id"])
        check("query(host=<alias>) finds it", si.query(host=LAB_HOST)["total"] == 1)
        check("other port is a different service", si.upsert(LAB_IP, 22, "tcp")["service_id"] != a["service_id"])
        sid = si.attach_evidence(LAB_HOST, 5000, "tcp", ["ev-test0000000001"])
        check("evidence attached to the canonical record via the alias",
              sid == a["service_id"] and "ev-test0000000001" in si.get(sid)["evidence_refs"])
    with engagement(target="10.0.0.7", scope=["10.0.0.7"], dns={}) as eg:
        ents = si.parse_nmap_xml(NMAP_XML % ("10.0.0.7", "lab.ctf"))
        check("nmap XML user hostname captured as alias (PTR ignored)", ents[0]["aliases"] == ["lab.ctf"])
        si.ingest(ents, "nmap", "run-x", None)
        r = si.upsert("lab.ctf", 5000, "tcp", "open", "ssh", source_tool="ssh_enum")
        check("alias learned from scan evidence merges a later hostname record (no DNS)",
              si.query()["total"] == 1 and r["host"] == "10.0.0.7")
        # a legacy (pre-v1.0.1) duplicate is reported, never rewritten
        path = Path(si.inventory_path())
        data = json.loads(path.read_text())
        legacy_id = si.service_id("lab.ctf", "tcp", 5000)
        data["services"][legacy_id] = {**data["services"][r["service_id"]], "service_id": legacy_id, "host": "lab.ctf"}
        path.write_text(json.dumps(data))
        before = path.read_text()
        dup = si.duplicates()
        check("duplicates() reports the legacy hostname/IP pair",
              len(dup["groups"]) == 1 and set(dup["groups"][0]["service_ids"]) == {legacy_id, r["service_id"]}, str(dup))
        check("historical records are not rewritten by the report", path.read_text() == before)


# ====================================================================== P1 methodology


def _exec_event(tool, target, status="ran", args=None):
    return tracemod.record({"kind": "execution", "tool": tool, "target": target, "status": status,
                            "args": args or {}, "mode": "ctf"})


def test_methodology_state():
    print("\n[P1 methodology state derived from successful runs (partial vs completed, blocked, manual)]")
    import methodology as M
    with engagement(target="10.0.0.8", scope=["10.0.0.8", "10.0.0.9"], dns={}) as eg:
        si.upsert("10.0.0.8", 22, "tcp", "open", "ssh", source_tool="nmap")
        si.upsert("10.0.0.9", 2222, "tcp", "open", "ssh", source_tool="nmap")
        sid = "ctf.network.ssh-enumeration"
        row = lambda: next(r for r in M.methodology_status()["skills"] if r["id"] == sid)  # noqa: E731
        check("nothing ran: not_started", row()["status"] == "not_started", str(row()))
        _exec_event("ssh_enum", "10.0.0.8:22", status="failed")
        check("only a failed attempt: in_progress (never completed)", row()["status"] == "in_progress", str(row()))
        _exec_event("ssh_enum", "10.0.0.8:22")
        check("one of two services enumerated: partially_completed", row()["status"] == "partially_completed",
              str(row()))
        nxt = M.methodology_next(limit=20)
        rec = next((r for r in nxt["recommendations"] if r["id"] == sid), None)
        check("recommendation keeps only the open target",
              rec and all("10.0.0.9" in a["target"] for a in rec["actions"]), json.dumps(rec)[:400])
        _exec_event("ssh_enum", "10.0.0.9:2222")
        check("both enumerated: completed (derived)", row()["status"] == "completed"
              and row()["status_source"] == "derived", str(row()))
        nxt = M.methodology_next(limit=20)
        check("completed work is not recommended again",
              not any(r["id"] == sid for r in nxt["recommendations"]))
        M.methodology_mark(sid, "not_applicable", note="operator")
        check("manual terminal mark wins", row()["status"] == "not_applicable" and row()["status_source"] == "manual")
        # linux: an identity-only authenticated run is partial, basic profile completes
        lid = "ctf.linux.linux-host-enumeration"
        si.upsert("10.0.0.8", 22, "tcp", "open", "ssh", product="OpenSSH", version="9.2p1 Debian 2", source_tool="x")
        _exec_event("ssh_authenticated_enum", "10.0.0.8:22", args={"checks": ["whoami", "id"]})
        lrow = next(r for r in M.methodology_status()["skills"] if r["id"] == lid)
        check("identity-only authenticated run: linux enumeration partially_completed",
              lrow["status"] == "partially_completed", str(lrow))
    with engagement(scope=LAB_SCOPE) as eg:
        si.upsert(LAB_IP, 5000, "tcp", "open", "ssh", source_tool="nmap")
        _exec_event("ssh_enum", f"{LAB_HOST}:5000")
        row = next(r for r in M.methodology_status()["skills"] if r["id"] == "ctf.network.ssh-enumeration")
        check("lab: ssh_enum by hostname completes the IP-keyed service (aliases)", row["status"] == "completed",
              str(row))
        nxt = M.methodology_next(limit=20)
        ps = next((r for r in nxt["recommendations"] if r["id"] == "ctf.initial-recon.port-scan"), None)
        calls = [a["suggested_call"] for a in (ps or {}).get("actions", [])]
        check("port-restricted scope: no scan_quick/scan_tcp suggested, nmap_scan on the authorized port instead",
              ps is None or (calls and all(c.startswith("nmap_scan(") and "-p 5000" in c for c in calls)), str(calls))
    with engagement(target="10.0.0.8", scope=["10.0.0.8"], dns={}) as eg:
        si.upsert("10.0.0.8", 22, "tcp", "open", "ssh", source_tool="nmap")
        _exec_event("ssh_enum", "10.0.0.8:22", status="denied")
        row = next(r for r in M.methodology_status()["skills"] if r["id"] == "ctf.network.ssh-enumeration")
        check("only denied attempts: blocked", row["status"] == "blocked", str(row))


# ====================================================================== P2 shell


def test_shell_fixes():
    print("\n[P2 shell: pane offset (blank rows, clear), multiline wait_for, opt-in]")
    import shell as shellmod
    e = {"last_capture_lines": 0}
    t1, e = shellmod.new_output("$ echo a\na\n$ \n\n\n\n", e)
    check("first read returns content without blank screen rows", t1 == "$ echo a\na\n$ ", repr(t1))
    t2, e = shellmod.new_output("$ echo a\na\n$ echo b\nb\n$ \n\n\n", e)
    check("output that filled previously blank rows is NOT skipped (v1.0.0 bug)",
          t2.split("\n")[:2] == ["$ echo b", "b"], repr(t2))
    t3, e = shellmod.new_output("==whoami\nlabuser\n==END\n$ \n\n", e)  # screen was cleared
    check("after `clear` the new screen is returned, not silently dropped", "labuser" in t3 and "==END" in t3, repr(t3))
    reg_text = json.dumps(e)
    check("registry stores only a line hash, never pane text", "labuser" not in reg_text and "last_line_sig" in e)
    check("multiline wait_for: ^==END matches mid-pane",
          re.compile(r"^==END", re.MULTILINE).search("x\n==END\n$ ") is not None)
    src = (REPO / "shell.py").read_text()
    check("shell_send compiles wait_for with re.MULTILINE", "re.compile(wait_for, re.MULTILINE)" in src)
    import server
    tools = {t.name for t in run(server.mcp.list_tools())}
    check("local shell tools are opt-in (not registered by default)", not (tools & {"shell_open", "shell_send"}))
    if shutil.which("tmux"):
        set_config(load_config(mode="ctf", scope=["127.0.0.1"]))
        o = run(shellmod.shell_open("v101"))
        sid = o["session_id"]
        try:
            run(shellmod.shell_send(sid, "printf 'one\\n'", wait_for=r"^one$", timeout=10))
            run(shellmod.shell_send(sid, "clear", wait_seconds=0.5))
            r = run(shellmod.shell_send(sid, "printf '==W\\nme\\n==END\\n'", wait_for=r"^==END$", timeout=10))
            check("real tmux: output after clear captured and ^==END$ matched",
                  "me" in r["new_output"] and not r["timed_out"], repr(r["new_output"])[:300])
        finally:
            run(shellmod.shell_close(sid))
    else:
        skip("real tmux shell", "tmux not installed")


# ====================================================================== P1 SSH adapter


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class LocalSSHD:
    """Throwaway unprivileged sshd on 127.0.0.1 (key auth for the current user)."""

    def __init__(self):
        self.dir = Path(tempfile.mkdtemp(prefix="v101-sshd-"))
        os.chmod(self.dir, 0o700)
        self.port = _free_port()
        self.proc = None
        self.log = self.dir / "sshd.log"

    def start(self) -> bool:
        sshd = shutil.which("sshd") or "/usr/bin/sshd"
        if not (Path(sshd).exists() and shutil.which("ssh-keygen") and shutil.which("ssh")):
            return False
        d = self.dir
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / "hk")], check=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / "client")], check=True)
        shutil.copy(d / "client.pub", d / "authorized_keys")
        os.chmod(d / "authorized_keys", 0o600)
        (d / "cfg").write_text(
            f"Port {self.port}\nListenAddress 127.0.0.1\nHostKey {d / 'hk'}\nPidFile {d / 'pid'}\n"
            f"AuthorizedKeysFile {d / 'authorized_keys'}\nPasswordAuthentication no\n"
            "KbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\nPermitTTY no\n"
            "AllowTcpForwarding no\nX11Forwarding no\nLogLevel VERBOSE\n")
        self.proc = subprocess.Popen([sshd, "-D", "-e", "-f", str(d / "cfg")], stdout=subprocess.DEVNULL,
                                     stderr=open(self.log, "w"), start_new_session=True)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return True
            except OSError:
                time.sleep(0.1)
        return False

    def fingerprint(self) -> str:
        out = subprocess.run(["ssh-keygen", "-lf", str(self.dir / "hk.pub")], capture_output=True, text=True).stdout
        return out.split()[1]

    def connections(self) -> int:
        return self.log.read_text(errors="replace").count("Connection from") if self.log.exists() else 0

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


def test_ssh_adapter_units():
    print("\n[P1 SSH adapter — catalog, parsing, refusals]")
    from tools.services import ssh_remote as R
    mutating = re.compile(r"(?<![0-9])>(?!&1)|\brm\b|\bchmod\b|\bchown\b|\bmv\b|\bcp\b|\btee\b|\bdd\b|\bsudo\s+(?!-n -l$)"
                          r"|\bkill\b|\bcrontab\b|\bsystemctl\b|\bapt\b|\bpip\b|\bcurl\b|\bwget\b|/etc/shadow|id_rsa")
    bad = {n: c for n, c in R.CHECKS.items() if mutating.search(c)}
    check("every catalog check is read-only (no writes/redirects/escalation/fetch)", not bad, str(bad))
    check("sudo is only ever `sudo -n -l` (never sends a password)",
          [c for c in R.CHECKS.values() if "sudo" in c] == ["sudo -n -l"])
    sample = ("\n@@ENGRAMSEC:whoami@@\nlabuser\n@@ENGRAMSEC:rc=0@@\n\n@@ENGRAMSEC:id@@\n"
              "uid=1052(labuser) gid=1052(labuser) groups=1052(labuser),27(sudo)\n@@ENGRAMSEC:rc=0@@\n"
              "\n@@ENGRAMSEC:sudo_list@@\nsudo: a password is required\n@@ENGRAMSEC:rc=1@@\n"
              "\n@@ENGRAMSEC:os_release@@\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n@@ENGRAMSEC:rc=0@@\n")
    sec = R.parse_sections(sample)
    f = R.derive_facts(sec)
    check("parse_sections splits per check with rc", sec["whoami"]["output"] == "labuser" and sec["sudo_list"]["rc"] == 1)
    check("facts: user/uid/groups/os/sudo", f["user"] == "labuser" and f["uid"] == 1052 and "sudo" in f["groups"]
          and f["os"].startswith("Debian") and f["sudo"].startswith("password_required"), str(f))
    with engagement(target="127.0.0.1", scope=["127.0.0.1:2222"], dns={}) as eg:
        fp = "SHA256:" + "A" * 43
        r = run(R.ssh_authenticated_enum("127.0.0.1", "u", fp, port=2222))
        check("refused without any credential", r["status"] == "denied")
        r = run(R.ssh_authenticated_enum("127.0.0.1", "u", None, port=2222, password="Xx-unit-1"))
        check("refused without a host key fingerprint", r["status"] == "denied" and "fingerprint" in r["reason"])
        r = run(R.ssh_authenticated_enum("127.0.0.1", "u", fp, port=2222, password="Xx-unit-1",
                                         checks=["whoami", "rm -rf /"]))
        check("free-form/unknown checks refused", r["status"] == "denied" and "catalog" in r["reason"])
        r = run(R.ssh_authenticated_enum("127.0.0.1", "u", fp, port=22, password="Xx-unit-1"))
        check("port outside scope refused before any traffic", r["status"] == "denied", str(r.get("reason")))
        loose = Path(eg.tmp) / "pw"
        loose.write_text("Xx-file-2\n")
        os.chmod(loose, 0o644)
        r = run(R.ssh_authenticated_enum("127.0.0.1", "u", fp, port=2222, password_file=str(loose)))
        check("group/world-readable password file refused", r["status"] == "denied" and "chmod 600" in r["reason"])
        check("password never stored by a refused call", "Xx-unit-1" not in eg.disk_text())
    # password path plumbing without a password-capable sshd: intercept the runner
    from tools.services import core
    captured = {}
    orig = core.run_external

    async def fake_run_external(tool, cmd, target, timeout=120, secrets=None, stdin_data=None, port=None,
                                protocol=None, env=None):
        if cmd[0] == "ssh-keyscan":
            return {"cmd": cmd, "returncode": 0, "stdout": KEYLINE, "stderr": "", "duration_s": 0.0}
        captured.update(cmd=list(cmd), env=dict(env or {}))
        helper = (env or {}).get("SSH_ASKPASS")
        captured["askpass_out"] = subprocess.run([helper], capture_output=True, text=True, env=env).stdout \
            if helper else ""
        return {"cmd": cmd, "returncode": 0, "stdout": sample, "stderr": "", "duration_s": 0.1}

    kg = Path(tempfile.mkdtemp(prefix="v101-kg-"))
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(kg / "k")], check=True)
    KEYLINE = "127.0.0.1 " + (kg / "k.pub").read_text().split(" ", 2)[0] + " " + \
        (kg / "k.pub").read_text().split()[1] + "\n"
    kfp = subprocess.run(["ssh-keygen", "-lf", str(kg / "k.pub")], capture_output=True, text=True).stdout.split()[1]
    core.run_external = fake_run_external
    pwd_dir = Path(tempfile.mkdtemp(prefix="v101-pw-"))
    try:
        with engagement(target="127.0.0.1", scope=["127.0.0.1:2222"], dns={}) as eg:
            pwd_dir = Path(tempfile.mkdtemp(prefix="v101-pw-"))  # operator file lives OUTSIDE the store
            pwf = pwd_dir / "pw600"
            pwf.write_text("Pw-file-3141\n")
            os.chmod(pwf, 0o600)
            r = run(R.ssh_authenticated_enum("127.0.0.1", "labuser", kfp, port=2222, password_file=str(pwf)))
            check("password path ran (mocked transport)", r["status"] == "ran" and r["facts"]["user"] == "labuser",
                  json.dumps(r)[:300])
            check("password never on the ssh argv", "Pw-file-3141" not in " ".join(captured["cmd"]))
            check("askpass helper delivers the password to ssh", captured["askpass_out"].strip() == "Pw-file-3141")
            check("strict host key options set", "StrictHostKeyChecking=yes" in captured["cmd"]
                  and any(c.startswith("UserKnownHostsFile=") for c in captured["cmd"]))
            check("no agent / forwarding / pty", "IdentityAgent=none" in captured["cmd"] and "-T" in captured["cmd"]
                  and "ClearAllForwardings=yes" in captured["cmd"])
            check("askpass temp dir removed after the run",
                  not Path(captured["env"]["ENGRAMSEC_ASKPASS_FILE"]).exists())
            check("password absent from results and from every engagement file",
                  "Pw-file-3141" not in json.dumps(r) and "Pw-file-3141" not in eg.disk_text())
            check("pinned known_hosts written for the engagement", (eg.dir / "ssh" / "known_hosts").exists())
            r2 = run(R.ssh_authenticated_enum("127.0.0.1", "labuser", "SHA256:" + "B" * 43, port=2222,
                                              password_file=str(pwf)))
            check("fingerprint mismatch: refused, no login attempted",
                  r2["status"] == "error" and r2["host_key_verified"] is False, json.dumps(r2)[:300])
    finally:
        core.run_external = orig
        shutil.rmtree(kg, ignore_errors=True)
        shutil.rmtree(pwd_dir, ignore_errors=True)


def test_ssh_adapter_local_sshd():
    print("\n[P1 SSH adapter — real local sshd (isolated, 127.0.0.1, key auth)]")
    from tools.services import ssh_remote as R
    lab = LocalSSHD()
    try:
        if not lab.start():
            return skip("local sshd integration", "sshd/ssh-keygen unavailable or sshd failed to start")
        fp = lab.fingerprint()
        user = getpass.getuser()
        with engagement(target="127.0.0.1", scope=[f"127.0.0.1:{lab.port}"], dns={}) as eg:
            n0 = lab.connections()
            r = run(R.ssh_authenticated_enum("127.0.0.1", user, fp, port=lab.port,
                                             identity_file=str(lab.dir / "client"), profile="identity"))
            check("authenticated run succeeded", r["status"] == "ran", json.dumps(r)[:500])
            check("facts parsed (whoami == current user)", r.get("facts", {}).get("user") == user)
            check("host key verified against the pinned fingerprint", r.get("host_key_verified") is True)
            check("evidence stored and traced", r.get("evidence_refs") and r.get("run_id")
                  and tracemod.get_event(r["run_id"])["tool"] == "ssh_authenticated_enum")
            svc = si.find("127.0.0.1", lab.port)
            check("linked to the canonical service record",
                  svc and "ssh_authenticated_enum" in svc.get("enumerations", {}))
            bad = run(R.ssh_authenticated_enum("127.0.0.1", user, "SHA256:" + "C" * 43, port=lab.port,
                                               identity_file=str(lab.dir / "client"), profile="identity"))
            check("wrong fingerprint: refused before authentication", bad["status"] == "error"
                  and bad["host_key_verified"] is False)
            n1 = lab.connections()
            out = run(R.ssh_authenticated_enum("127.0.0.1", user, fp, port=lab.port + 1 if lab.port < 65535 else 1,
                                               identity_file=str(lab.dir / "client"), profile="identity"))
            check("unauthorized port: denied with zero traffic to the lab",
                  out["status"] == "denied" and lab.connections() == n1, str(out.get("reason")))
            check("connections only from the allowed runs", lab.connections() > n0)
            kh = (eg.dir / "ssh" / "known_hosts").read_text()
            check("known_hosts holds only the pinned lab key", kh.count("\n") == 1 and str(lab.port) in kh)
    finally:
        lab.stop()


def main():
    print("=" * 70)
    print("EngramSec v1.0.1 hotfix tests")
    print("=" * 70)
    tests = [test_ctf_scope_lab_matrix, test_resolution_never_expands, test_scope_start_rules_and_persistence,
             test_execution_boundaries, test_command_port_parser, test_redaction_patterns, test_redaction_lifecycle,
             test_mcp_boundary, test_resume_scope_hash, test_canonical_services, test_methodology_state,
             test_shell_fixes, test_ssh_adapter_units, test_ssh_adapter_local_sshd]
    for t in tests:
        try:
            t()
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            check(f"{t.__name__} raised: {e!r}", False)
    print("=" * 70)
    print(f"PASS={len(PASS)} FAIL={len(FAIL)} SKIP={len(SKIP)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL[:40]))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
