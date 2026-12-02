#!/usr/bin/env python3
"""V2.1 hardening — interactsh token transport, nuclei trusted-template policy,
subprocess cancellation (no pytest).

Uses the fake-binary lab from test_v2_adapters (fake binaries first on PATH;
nothing leaves 127.0.0.1). The fake interactsh-client inspects its OWN
/proc/self/cmdline and /proc/self/environ and the -config file it receives and
logs only booleans/modes (never the token).
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_v2_adapters as base  # noqa: E402

from test_v2_adapters import SECRET, adapters, lab, run  # noqa: E402

PASS, FAIL, SKIP = base.PASS, base.FAIL, base.SKIP
check = base.check


def _probes(L):
    return [c for c in L.calls() if c.get("bin") == "interactsh-probe"]


def _leftover_secret_dirs(before: set) -> set:
    roots = {tempfile.gettempdir()}
    if os.environ.get("XDG_RUNTIME_DIR"):
        roots.add(os.environ["XDG_RUNTIME_DIR"])
    now = set()
    for r in roots:
        try:
            now |= {os.path.join(r, n) for n in os.listdir(r) if n.startswith("engramsec-sec-")}
        except OSError:
            pass
    return now - before


def test_interactsh_token():
    print("\n[1 interactsh token: config file only, never argv/env, always removed]")
    before = _leftover_secret_dirs(set())
    with lab() as L:
        os.environ["PENTEST_MCP_INTERACTSH_SERVER"] = "oob.lab.test"
        os.environ["PENTEST_MCP_INTERACTSH_TOKEN"] = SECRET
        r = run(adapters.run("interactsh", [], options={"duration": 5}))
        check("run with token succeeds", r["status"] == "ran", str(r)[:300])
        p = _probes(L)[-1]
        check("token not in the client's argv", p["token_in_argv"] is False)
        check("token not in /proc/<pid>/cmdline", p["token_in_cmdline"] is False)
        check("token not in the client's environment", p["token_in_environ"] is False)
        check("token delivered via -config file", bool(p.get("config")) and p.get("cfg_has_token") is True, str(p))
        check("config file is 0600 in a 0700 directory", p.get("cfg_mode") == "0o600" and p.get("dir_mode") == "0o700",
              str(p))
        sess_root = Path(base.get_config().output_dir).resolve()
        check("config file is outside engagement/output artifacts",
              not str(Path(p["config"]).resolve()).startswith(str(sess_root))
              and "sessions" not in Path(p["config"]).parts)
        check("config file removed after success", not os.path.exists(p["config"]))
        blob = json.dumps(r)
        ev = base.sessionmod.engagement_dir(None)
        disk = "".join(f.read_text(errors="replace") for f in ev.rglob("*") if f.is_file())
        check("token absent from result, trace, evidence, logs on disk", SECRET not in blob and SECRET not in disk)

        os.environ["FAKE_ISH_FAIL"] = "1"
        r = run(adapters.run("interactsh", [], options={"duration": 5}))
        p = _probes(L)[-1]
        check("process failure: config removed", not os.path.exists(p["config"]))
        check("process failure: stderr token redacted", SECRET not in json.dumps(r), json.dumps(r)[:300])
        os.environ.pop("FAKE_ISH_FAIL")

        os.environ["FAKE_ISH_SLEEP"] = "30"
        t0 = time.monotonic()
        r = run(adapters.run("interactsh", [], options={"duration": 5}))
        p = _probes(L)[-1]
        check("timeout: run bounded by duration", time.monotonic() - t0 < 25, str(time.monotonic() - t0))
        check("timeout: config removed", not os.path.exists(p["config"]))

        async def cancel_it():
            task = asyncio.create_task(adapters.run("interactsh", [], options={"duration": 60}))
            for _ in range(200):
                await asyncio.sleep(0.05)
                if _probes(L) and _probes(L)[-1].get("config") and len(_probes(L)) >= 4:
                    break
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                return True
            return False
        n0 = len(_probes(L))
        cancelled = run(cancel_it())
        p = _probes(L)[-1]
        check("cancellation propagates", cancelled is True)
        check("cancellation: config removed", len(_probes(L)) > n0 - 1 and not os.path.exists(p["config"]))
        os.environ.pop("FAKE_ISH_SLEEP")

        # token file (preferred) with permission check
        os.environ.pop("PENTEST_MCP_INTERACTSH_TOKEN")
        tf = L.tmp / "ish.token"
        tf.write_text(SECRET + "\n")
        tf.chmod(0o644)
        os.environ["PENTEST_MCP_INTERACTSH_TOKEN_FILE"] = str(tf)
        r = run(adapters.run("interactsh", [], options={"duration": 5}))
        check("group/world-readable token file refused", r["status"] == "unavailable" and "chmod 600" in r["reason"])
        tf.chmod(0o600)
        r = run(adapters.run("interactsh", [], options={"duration": 5}))
        p = _probes(L)[-1]
        check("0600 token file accepted; token via config only", r["status"] == "ran" and p.get("cfg_has_token")
              and not p["token_in_argv"], str(r)[:200])
        tf.write_text("bad token\nwith newline")
        r = run(adapters.run("interactsh", [], options={"duration": 5}))
        check("token with whitespace/control chars refused (no YAML injection)", r["status"] == "unavailable")
        tf.write_text("A" * 513 + "\n")
        r = run(adapters.run("interactsh", [], options={"duration": 5}))
        check("over-long token (>512 chars) refused", r["status"] == "unavailable")
        ln = tf.with_name("ish.link")
        tf.write_text(SECRET + "\n")
        ln.symlink_to(tf)
        os.environ["PENTEST_MCP_INTERACTSH_TOKEN_FILE"] = str(ln)
        r = run(adapters.run("interactsh", [], options={"duration": 5}))
        check("symlinked token file refused", r["status"] == "unavailable")
        os.environ.pop("PENTEST_MCP_INTERACTSH_TOKEN_FILE")
        r = run(adapters.run("interactsh", [], options={"duration": 5}))
        p = _probes(L)[-1]
        check("no token configured -> no -config passed", r["status"] == "ran" and not p.get("config"))
    check("no engramsec-sec-* directories left behind", not _leftover_secret_dirs(before),
          str(_leftover_secret_dirs(before)))


def test_child_env():
    print("\n[2 adapter child environment carries no EngramSec credentials]")
    os.environ["PENTEST_MCP_H1_TOKEN"] = "h1tok"
    os.environ["PENTEST_MCP_BURP_API_KEY"] = "burpkey"
    os.environ["PENTEST_MCP_INTERACTSH_SERVER_X"] = "keep"
    try:
        env = adapters.child_env()
        check("tokens/keys stripped", "PENTEST_MCP_H1_TOKEN" not in env and "PENTEST_MCP_BURP_API_KEY" not in env)
        check("non-secret settings kept", env.get("PENTEST_MCP_INTERACTSH_SERVER_X") == "keep" and "PATH" in env)
    finally:
        for k in ("PENTEST_MCP_H1_TOKEN", "PENTEST_MCP_BURP_API_KEY", "PENTEST_MCP_INTERACTSH_SERVER_X"):
            os.environ.pop(k, None)


T_OK = ("id: {id}\ninfo:\n  name: {id}\n  severity: info\n  tags: {tags}\nhttp:\n  - method: GET\n"
        "    path:\n      - \"{{{{BaseURL}}}}/{id}\"\n")


def _tpl(d: Path, rel: str, text: str):
    p = d / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_nuclei_policy():
    print("\n[3 nuclei trusted-template policy: one validator for paths and tags]")
    with lab() as L:
        tdir = L.tmp / "tpl"
        _tpl(tdir, "http/tech.yaml", T_OK.format(id="tech", tags="tech,panel"))
        _tpl(tdir, "http/panel.yaml", T_OK.format(id="panel", tags="panel"))
        _tpl(tdir, "http/evil-code.yaml", "id: evilcode\ninfo:\n  name: x\n  severity: high\n  tags: panel\n"
                                          "code:\n  - engine: [sh]\n    source: id\n")
        _tpl(tdir, "http/dns.yaml", "id: d\ninfo:\n  name: d\n  severity: info\n  tags: panel\ndns:\n"
                                    "  - name: \"{{FQDN}}\"\n")
        _tpl(tdir, "http/post.yaml", T_OK.format(id="post", tags="cms").replace("method: GET", "method: POST"))
        _tpl(tdir, "http/hardhost.yaml", T_OK.format(id="hh", tags="cms").replace("{{BaseURL}}/hh",
                                                                                  "https://other.example/x"))
        _tpl(tdir, "http/oast.yaml", T_OK.format(id="oast2", tags="cms").replace("/oast2", "/?u={{interactsh-url}}"))
        _tpl(tdir, "http/payloads.yaml", T_OK.format(id="pl", tags="cms") + "    payloads:\n      p: [a, b]\n")
        _tpl(tdir, "http/malformed.yaml", "id: [unclosed\n")
        _tpl(tdir, "http/noinfo.yaml", "id: noinfo\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}']\n")
        _tpl(tdir, "http/raw.yaml", "id: raw\ninfo:\n  name: raw\n  severity: info\n  tags: rawok\nhttp:\n  - raw:\n"
                                    "      - |\n        GET /x HTTP/1.1\n        Host: {{Hostname}}\n")
        _tpl(tdir, "http/rawpost.yaml", "id: rawpost\ninfo:\n  name: r\n  severity: info\n  tags: cms\nhttp:\n"
                                        "  - raw:\n      - |\n        POST /x HTTP/1.1\n        Host: {{Hostname}}\n")
        outside = L.tmp / "outside"
        _tpl(outside, "steal.yaml", T_OK.format(id="steal", tags="panel"))
        (tdir / "http" / "link.yaml").symlink_to(outside / "steal.yaml")
        (tdir / "linkdir").symlink_to(outside)
        u = "http://127.0.0.1:9/"

        def nrun(opts, targets=None):
            return run(adapters.run("nuclei", targets or [u], options={"template_dir": str(tdir), **opts},
                                    approve=True))

        r = nrun({"tags": ["tech"]})
        check("allowed tag runs", r["status"] == "ran", str(r)[:300])
        argv = L.calls("nuclei")[-1]["argv"]
        check("tag resolved by EngramSec to explicit files", "-tags" not in argv
              and argv[argv.index("-t") + 1].endswith("http/tech.yaml"))
        pin = r.get("pinned") or {}
        check("effective selection auditable (method, files, hashes)", pin.get("selection") == "tags"
              and pin.get("template_count") == 1 and pin["templates"][0]["path"] == "http/tech.yaml", str(pin)[:300])

        r = nrun({"tags": ["panel"]})
        argv = L.calls("nuclei")[-1]["argv"]
        files = [argv[i + 1] for i, a in enumerate(argv) if a == "-t"]
        rej = {x["template"] for x in (r.get("pinned") or {}).get("rejected", [])}
        check("tag selection excludes templates explicit validation would reject",
              r["status"] == "ran" and not any(f.endswith(("evil-code.yaml", "dns.yaml")) for f in files)
              and {"http/evil-code.yaml", "http/dns.yaml"} <= rej, str((files, rej)))
        check("tag selection never follows symlinked files/dirs",
              not any("steal" in f or "link" in f for f in files) and all(str(tdir.resolve()) in f for f in files))

        r = nrun({"tags": ["intrusive"]})
        check("disallowed tag refused", r["status"] == "error" and "not allowed" in r["message"])
        r = nrun({"tags": ["tech", "rce"]})
        check("mixed allowed/disallowed tags refuse the whole request", r["status"] == "error")
        r = nrun({"tags": ["nosuchtag"]})
        check("unknown tag refused", r["status"] == "error" and "matched no approved" in r["message"])
        r = nrun({"tags": ["Tech;rm"]})
        check("malformed tag string refused", r["status"] == "error")
        r = nrun({"templates": ["http/tech.yaml"]})
        check("explicit approved template runs", r["status"] == "ran" and r["pinned"]["selection"] == "explicit")
        for rel, why in (("http/evil-code.yaml", "code protocol"), ("http/dns.yaml", "dns (not proxied)"),
                         ("http/post.yaml", "unsafe method"), ("http/hardhost.yaml", "hard-coded host"),
                         ("http/oast.yaml", "OAST placeholder"), ("http/payloads.yaml", "payloads"),
                         ("http/malformed.yaml", "malformed YAML"), ("http/noinfo.yaml", "missing info"),
                         ("http/rawpost.yaml", "raw POST"), ("http/link.yaml", "symlink escape"),
                         ("linkdir/steal.yaml", "symlinked directory escape"), ("../outside/steal.yaml", "traversal"),
                         ("/etc/passwd.yaml", "absolute path")):
            r = nrun({"templates": [rel]})
            check(f"explicit unapproved template refused: {why}", r["status"] == "error", str(r)[:200])
        r = nrun({"templates": ["http/raw.yaml"]})
        check("raw GET with Host {{Hostname}} accepted", r["status"] == "ran", str(r)[:200])
        r = nrun({"templates": ["http/tech.yaml", "http/post.yaml"]})
        check("mixed approved/unapproved explicit list refused", r["status"] == "error")
        r = run(adapters.run("nuclei", [u], options={"template_dir": str(L.tmp / "missing"), "tags": ["tech"]},
                             approve=True))
        check("missing template directory refused", r["status"] == "error" and "does not exist" in r["message"])
        os.environ["PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS"] = str(L.tmp / "outside")
        r = nrun({"tags": ["tech"]})
        check("template_dir outside trusted roots refused", r["status"] == "error" and "trusted" in r["message"])
        os.environ.pop("PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS")
        r = nrun({"tags": ["tech"]})
        check("no trusted root configured -> refused", r["status"] == "error" and "TEMPLATE_ROOTS" in r["message"])
        os.environ["PENTEST_MCP_NUCLEI_TEMPLATE_ROOTS"] = str(L.tmp)
        n = len(L.calls("nuclei"))
        r = nrun({"tags": ["tech"]}, targets=["http://evil.notinscope.test/"])
        check("scope violation denied before any run", r["status"] == "denied" and len(L.calls("nuclei")) == n)
        r = nrun({"tags": ["tech"]})
        check("every nuclei request goes through the scope proxy", "-proxy" in L.calls("nuclei")[-1]["argv"]
              or r.get("cached") is True)


def test_runner_cancellation():
    print("\n[4 run_command: cancellation kills the child]")
    from tools.runner import run_command
    pidfile = Path(tempfile.mkdtemp()) / "pid"
    script = f"import os,time; open({str(pidfile)!r},'w').write(str(os.getpid())); time.sleep(60)"

    async def go():
        task = asyncio.create_task(run_command([sys.executable, "-c", script], timeout=120, enforce_scope=False))
        for _ in range(100):
            await asyncio.sleep(0.05)
            if pidfile.exists() and pidfile.read_text():
                break
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        return int(pidfile.read_text())
    pid = run(go())
    time.sleep(0.2)
    alive = True
    try:
        os.kill(pid, 0)
        st = Path(f"/proc/{pid}/stat").read_text().split()[2] if Path(f"/proc/{pid}/stat").exists() else "X"
        alive = st not in ("Z", "X")
    except ProcessLookupError:
        alive = False
    check("cancelled run_command leaves no live child process", not alive)


def main() -> int:
    for t in (test_interactsh_token, test_child_env, test_nuclei_policy, test_runner_cancellation):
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
