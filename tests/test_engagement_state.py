#!/usr/bin/env python3
"""Step 2 — engagement state, summary, resume, checkpoints, hypotheses (no pytest)."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import engagement as E
import evidence
import inventory
import methodology as M
import service_inventory as si
import session as sessionmod
import trace as tracemod
from config import get_config, load_config, set_config

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class engagement:
    def __init__(self, name="st", target="10.0.0.5", mode="ctf", scope_file_text=None):
        self.name, self.target, self.mode, self.sft = name, target, mode, scope_file_text

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="st-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode=self.mode, output_dir=self.tmp + "/out"))
        f = None
        if self.sft:
            f = Path(self.tmp) / "scope.yaml"
            f.write_text(textwrap.dedent(self.sft))
        self.start = sessionmod.session_start(self.name, self.target, scope_file=str(f) if f else None)
        self.dir = Path(self.tmp) / sessionmod._slugify(self.name)
        return self

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def ran(tool, target, stdout="ok", status_rc=0):
    out = tracemod.finalize_tool(tool, target, {}, {"status": "ran", "result": {"cmd": [tool], "returncode": status_rc,
                                                                                "stdout": stdout}})
    out["evidence_refs"] = tracemod.get_event(out["run_id"])["evidence_refs"]
    return out


def scan():
    si.ingest(si.parse_nmap_text("Nmap scan report for 10.0.0.5\n445/tcp open microsoft-ds Samba\n"
                                 "80/tcp open http nginx\n"), "scan_quick", "run-x", None)
    return ran("scan_quick", "10.0.0.5", "445/tcp open")


def executions():
    return [e for e in tracemod.list_events() if e.get("kind") == "execution"]


# ====================================================================== creation & updates


def test_creation_and_updates():
    print("\n[checkpoint creation & automatic updates]")
    with engagement() as e:
        st = e.dir / "state"
        check("session_start creates checkpoint/resume/progress", all((st / f).exists() for f in
                                                                       ("checkpoint.json", "resume.md", "progress.json")))
        cp = json.loads((st / "checkpoint.json").read_text())
        for k in ("engagement", "target", "mode", "scope", "completed", "failed", "hypotheses_open", "findings_key",
                  "artifacts", "outstanding", "last_activity", "next", "updated_at"):
            check(f"checkpoint field {k}", k in cp)
        check("compact JSON serialization", ", " not in (st / "checkpoint.json").read_text()[:200]
              and ": " not in (st / "checkpoint.json").read_text()[:200])
        r = scan()
        rd = E.checkpoint_read()
        check("tool execution reflected (refresh on read)", "scan_quick@10.0.0.5" in rd["checkpoint"]["completed"])
        check("run evidence referenced as artifact, output not duplicated",
              r["evidence_refs"][0] in rd["checkpoint"]["artifacts"] and "445/tcp open" not in json.dumps(rd["checkpoint"]))
        ran("smb_enum", "10.0.0.5:445", status_rc=1)
        check("failed investigation recorded", any(f["tool"] == "smb_enum" for f in E.checkpoint_read()["checkpoint"]["failed"]))
        f = evidence.add_finding("Anonymous SMB share", "10.0.0.5:445", tool="smb_enum", lead_priority="high")
        check("finding creation reflected", any(x["id"] == f["finding_id"] for x in E.checkpoint_read()["checkpoint"]["findings_key"]))
        evidence.update_finding(f["finding_id"], verification_status="false_positive")
        check("finding update reflected (false positive drops out)",
              not any(x["id"] == f["finding_id"] for x in E.checkpoint_read()["checkpoint"]["findings_key"]))
        M.methodology_mark("ctf.network.smb-enumeration", "in_progress")
        cp = E.checkpoint_read()["checkpoint"]
        check("methodology progress reflected", cp["counts"]["methodology"]["in_progress"] == 1
              and any("smb-enumeration" in o for o in cp["outstanding"]))
        E.AUTO_MIN_INTERVAL, old = 0.0, E.AUTO_MIN_INTERVAL
        try:
            h = E.hypothesis_add("Web root exposes backups", target="10.0.0.5:80")
            disk = json.loads((st / "checkpoint.json").read_text())
            check("automatic update on hypothesis change (no read needed)",
                  any(x["id"] == h["hypothesis"]["id"] for x in disk["hypotheses_open"]))
            ran("http_probe", "http://10.0.0.5/")
            disk = json.loads((st / "checkpoint.json").read_text())
            check("automatic update on tool completion", "http_probe@http://10.0.0.5/" in disk["completed"])
        finally:
            E.AUTO_MIN_INTERVAL = old
        sessionmod.session_set_phase("done")
        check("session completion writes checkpoint", json.loads((st / "checkpoint.json").read_text())["reason"] == "completion")
        prog = json.loads((st / "progress.json").read_text())
        check("progress.json holds the larger derived progress", len(prog["investigations"]) >= 3 and prog["stages"])
        md = E.checkpoint_read(markdown=True)["markdown"]
        check("resume.md rendered", md.startswith("# Resume — st") and "Open hypotheses" in md)
        tmp_files = list(st.glob("*.tmp*"))
        check("atomic writes leave no temp files", not tmp_files, str(tmp_files))


def test_size_limits():
    print("\n[size limits & prioritisation]")
    with engagement() as e:
        si.ingest([{"host": f"10.0.{i // 250}.{i % 250}", "port": 80 + i, "proto": "tcp", "state": "open", "name": "http",
                    "product": "Apache httpd", "version": "2.4.41 (Ubuntu)", "extrainfo": None, "cpes": []}
                   for i in range(80)], "scan_tcp", "run-s", None)
        for i in range(150):
            evidence.add_finding(f"Finding number {i} with a deliberately long descriptive title for size testing",
                                 f"10.0.0.{i % 250}", tool="web_dir_scan", trace_op=False,
                                 lead_priority="high" if i < 5 else "medium")
        for i in range(120):
            tracemod.record_tool_run(f"tool{i % 7}", f"http://10.0.{i}.1/some/long/path/segment", {},
                                     {"status": "ran", "result": {"cmd": ["x"], "returncode": 0 if i % 5 else 1}})
        ids = []
        for i in range(60):
            r = E.hypothesis_add(f"Hypothesis {i}: a long explanation of what might be going on with this target",
                                 target=f"10.0.0.{i}", status="investigating" if i < 4 else "proposed")
            ids.append(r["hypothesis"]["id"])
        rd = E.checkpoint_read()
        cp = rd["checkpoint"]
        raw = (e.dir / "state" / "checkpoint.json").read_bytes()
        md = (e.dir / "state" / "resume.md").read_bytes()
        check("checkpoint.json < 4 KB under heavy load", len(raw) <= 4000, str(len(raw)))
        check("resume.md < 4 KB under heavy load", len(md) <= 4000, str(len(md)))
        check("omissions recorded, not silent", cp.get("omitted") and cp.get("more"))
        check("open hypotheses kept preferentially (>=3, investigating first)",
              len(cp["hypotheses_open"]) >= 3 and cp["hypotheses_open"][0]["s"] == "investigating")
        check("high-priority findings kept first", cp["findings_key"][0]["p"] == "high")
        check("no information lost: all hypotheses in hypotheses.json",
              len(json.loads((e.dir / "state" / "hypotheses.json").read_text())["hypotheses"]) == 60)
        check("counts remain exact despite trimming", cp["counts"]["hypotheses"]["proposed"] == 56
              and cp["counts"]["services"] == 80)
        full = E.fit(E.build_state("st")[0], limit=100000)
        check("unconstrained build has no omissions", not full.get("omitted"))


def test_hypotheses():
    print("\n[hypothesis lifecycle]")
    with engagement() as e:
        r = scan()
        ev = r["evidence_refs"][0]
        f = evidence.add_finding("Readable share", "10.0.0.5:445", tool="smb_enum")
        h = E.hypothesis_add("Share contains backups", "public share may hold db dumps", target="10.0.0.5:445",
                             findings=[f["finding_id"]], notes="seen in listing")
        hid = h["hypothesis"]["id"]
        hy = h["hypothesis"]
        check("all fields present", all(k in hy for k in ("id", "title", "description", "target", "status",
                                                          "supporting_refs", "contradicting_refs", "related_findings",
                                                          "created_at", "updated_at", "notes")))
        check("default status proposed", hy["status"] == "proposed")
        check("stable id (same title+target -> same id, merged)",
              E.hypothesis_add("Share contains backups", target="10.0.0.5:445")["hypothesis"]["id"] == hid
              and E.hypothesis_add("Share contains backups", target="10.0.0.5:445")["duplicate"] is True)
        check("investigating", E.hypothesis_update(hid, status="investigating")["hypothesis"]["status"] == "investigating")
        bad = E.hypothesis_update(hid, status="supported")
        check("'supported' refused without supporting evidence", bad["status"] == "error")
        check("unknown reference rejected", E.hypothesis_update(hid, add_supporting=["ev-0000000000000000"])["status"] == "error")
        check("foreign reference type rejected", E.hypothesis_update(hid, add_supporting=["http://x"])["status"] == "error")
        ok = E.hypothesis_update(hid, status="supported", add_supporting=[ev], note="dump listed in share")
        check("supported with evidence", ok["status"] == "ok" and ok["hypothesis"]["status"] == "supported")
        h2 = E.hypothesis_add("FTP allows anonymous upload", target="10.0.0.5:21")["hypothesis"]["id"]
        E.hypothesis_update(h2, status="rejected", add_contradicting=[ev], note="no FTP service at all")
        h3 = E.hypothesis_add("Kerberos pre-auth disabled", target="10.0.0.5")["hypothesis"]["id"]
        E.hypothesis_update(h3, status="inconclusive", note="need credentials")
        lst = E.hypothesis_list()
        check("counts per status", lst["counts"] == {"proposed": 0, "investigating": 0, "supported": 1, "rejected": 1,
                                                     "inconclusive": 1}, str(lst["counts"]))
        check("open_only filter", E.hypothesis_list(open_only=True)["total"] == 0)
        full = E.hypothesis_list(full=True)["hypotheses"]
        hist = next(x for x in full if x["id"] == hid)["history"]
        check("status history kept", [x["to"] for x in hist] == ["investigating", "supported"])
        check("invalid status rejected", E.hypothesis_add("x", status="confirmed")["status"] == "error")
        h4 = E.hypothesis_add("Admin panel default creds", target="10.0.0.5:80")["hypothesis"]["id"]
        evidence.add_finding("Admin panel found", "10.0.0.5:80", tool="web_dir_scan", lead_priority="high",
                             verification_status="candidate")
        ran("nikto_scan", "http://10.0.0.5/", "OSVDB-0000: default credentials")
        check("scanner output never changes hypothesis status",
              next(x for x in E.hypothesis_list(full=True)["hypotheses"] if x["id"] == h4)["status"] == "proposed")
        ops = [x for x in tracemod.list_events() if x["tool"] in ("hypothesis_add", "hypothesis_update")]
        check("every change mirrored to the trace with a snapshot", ops and all((x["args"] or {}).get("hypothesis")
                                                                               for x in ops))


# ====================================================================== recovery & integrity


def test_recovery():
    print("\n[missing / corrupted / foreign checkpoints; deterministic rebuild]")
    with engagement() as e:
        scan()
        hid = E.hypothesis_add("Weak SMB signing", target="10.0.0.5:445")["hypothesis"]["id"]
        st = e.dir / "state"
        (st / "checkpoint.json").unlink()
        r = E.checkpoint_read()
        check("missing checkpoint rebuilt", r.get("recovered") == "missing" and r["checkpoint"]["engagement"] == "st")
        (st / "checkpoint.json").write_text("{not json")
        r = E.checkpoint_read()
        check("corrupted checkpoint quarantined + rebuilt", r.get("recovered") == "corrupted"
              and list(st.glob("corrupt-*checkpoint.json")))
        foreign = json.loads((st / "checkpoint.json").read_text())
        foreign["engagement"] = "other-engagement"
        (st / "checkpoint.json").write_text(json.dumps(foreign))
        r = E.checkpoint_read()
        check("foreign checkpoint rejected (identity)", r.get("recovered") == "identity_mismatch"
              and r["checkpoint"]["engagement"] == "st")
        (st / "hypotheses.json").write_text("garbage")
        lst = E.hypothesis_list()
        check("corrupted hypotheses.json recovered from trace", lst.get("recovered") == "recovered_from_trace"
              and lst["total"] == 1 and lst["hypotheses"][0]["id"] == hid)
        (st / "hypotheses.json").unlink()
        check("missing hypotheses.json rebuilt from trace", E.hypothesis_list()["total"] == 1)
        a = E.fit(E.build_state("st")[0])
        b = E.fit(E.build_state("st")[0])
        for x in (a, b):
            x.pop("updated_at")
        check("deterministic reconstruction", a == b)


SCOPE_1 = """
in_scope: ["*.example.com", "10.0.0.0/24"]
"""
SCOPE_2 = """
in_scope: ["*.example.com"]
out_of_scope: ["10.0.0.5"]
"""


def test_scope_hash():
    print("\n[scope hash verification on resume]")
    with engagement(mode="bugbounty", scope_file_text=SCOPE_1, target="10.0.0.5") as e:
        cp = E.checkpoint_read()["checkpoint"]
        check("checkpoint references the scope file hash", cp["scope"]["sha256"] == e.start["scope_file"]["sha256"])
        r = E.engagement_resume()
        check("unchanged scope -> match", r["scope_check"]["match"] and not r["warnings"])
        f2 = Path(e.tmp) / "scope2.yaml"
        f2.write_text(SCOPE_2)
        sessionmod.session_start("st", "10.0.0.5", scope_file=str(f2))
        r = E.engagement_resume()
        check("re-imported scope detected as change on resume", r["scope_check"]["match"] is False
              and any("SCOPE CHANGED" in w for w in r["warnings"]))
        check("recommendations use the CURRENT scope (excluded target not recommended)",
              "10.0.0.5" not in json.dumps(r["recommended_next"]))
        r2 = E.engagement_resume()
        check("change acknowledged after being presented once", r2["scope_check"]["match"] is True)
        orig = Path(json.loads((e.dir / "scope" / "normalized.json").read_text())["original_path"])
        os.chmod(orig, 0o644)
        orig.write_text("in_scope: ['*.evil.com']\n")
        r3 = E.engagement_resume()
        check("tampered scope surfaces integrity warning", any("integrity" in w for w in r3["warnings"]))
    with engagement() as e:
        E.checkpoint_create()
        set_config(get_config().with_overrides(scope=["10.9.9.0/24"], scope_owner="st"))
        r = E.engagement_resume()
        check("inline scope change detected without rebuild in between", r["scope_check"]["match"] is False)


# ====================================================================== resume


def test_resume_no_execution():
    print("\n[resume workflow — nothing executed]")
    with engagement() as e:
        scan()
        f = evidence.add_finding("Readable share", "10.0.0.5:445", tool="smb_enum", lead_priority="high")
        E.hypothesis_add("Creds in share", target="10.0.0.5:445", findings=[f["finding_id"]], status="investigating")
        inventory.upsert_discoveries([{"normalized_url": "http://10.0.0.5/login", "origin": "http://10.0.0.5",
                                       "host": "10.0.0.5", "scheme": "http", "port": 80, "method": "GET", "path": "/login",
                                       "path_template": "/login", "query_params": {}, "path_params": [],
                                       "form_params": {}, "scope_status": "unscoped", "source": "crawl"}], "sitemap_build")
        before = len(executions())
        sessionmod.clear_pin()
        sessionmod.session_start("st", "10.0.0.5")  # explicit session resume
        r = E.engagement_resume()
        check("resume executes no tool", len(executions()) == before and r["executed"] is False)
        check("resume recorded only as an op", tracemod.list_events()[-1]["tool"] in ("engagement_resume",))
        check("identity verified", r["identity_verified"])
        check("open hypotheses presented", r["open_hypotheses"] and r["open_hypotheses"][0]["status"] == "investigating")
        check("compact findings + services", r["key_findings"][0]["id"] == f["finding_id"] and r["services"])
        check("only relevant artifact metadata (bounded, no raw output)",
              len(r["relevant_artifacts"]) <= 8 and all("stdout" not in a for a in r["relevant_artifacts"]))
        check("next actions recommended", r["recommended_next"] and r["checkpoint_next"]["type"] == "hypothesis")
        check("resume output stays small", len(json.dumps(r)) < 9000, str(len(json.dumps(r))))
        s = E.engagement_summary()
        check("summary includes P6 endpoints, P7 services, artifacts, trace counts",
              s["counts"]["web_endpoints"] == 1 and s["counts"]["services"] == 2 and s["counts"]["artifacts"] >= 1
              and s["counts"]["trace_events"] > 0)
        check("summary bounded", len(json.dumps(s)) < 8000)


# ====================================================================== processes & concurrency


def test_processes_and_concurrency():
    print("\n[persistence across processes & concurrent engagements]")
    tmp = tempfile.mkdtemp(prefix="st-proc-")
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp}
    cli = [sys.executable, str(REPO / "cli.py")]
    try:
        for eng in ("eng-a", "eng-b"):
            subprocess.run(cli + ["session-start", eng, "10.0.0.5"], env=env, capture_output=True, timeout=60)
        a = subprocess.run(cli + ["hypothesis", "add", "Hypothesis from process A", "--target", "10.0.0.5"],
                           env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-a"}, capture_output=True, text=True, timeout=60)
        hid = json.loads(a.stdout)["hypothesis"]["id"]
        b = subprocess.run(cli + ["hypothesis", "list"], env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-a"},
                           capture_output=True, text=True, timeout=60)
        check("hypothesis persists across processes", json.loads(b.stdout)["hypotheses"][0]["id"] == hid)
        c = subprocess.run(cli + ["hypothesis", "list"], env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-b"},
                           capture_output=True, text=True, timeout=60)
        check("other engagement unaffected", json.loads(c.stdout)["total"] == 0)
        code = textwrap.dedent(f"""
            import sys, os
            sys.path.insert(0, {str(REPO)!r})
            import engagement as E
            for i in range(12):
                r = E.hypothesis_add(f"{{sys.argv[1]}} hypothesis {{i}}", target="10.0.0.5")
                assert r["status"] == "ok", r
        """)
        procs = [subprocess.Popen([sys.executable, "-c", code, tag], env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-a"},
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) for tag in ("p1", "p2", "p3")]
        errs = [p.communicate(timeout=120)[1] for p in procs]
        check("concurrent writers all succeed", all(p.returncode == 0 for p in procs), b"".join(errs)[-300:])
        data = json.loads((Path(tmp) / "eng-a" / "state" / "hypotheses.json").read_text())
        check("no lost updates under concurrency (36 + 1)", len(data["hypotheses"]) == 37, str(len(data["hypotheses"])))
        cpa = subprocess.run(cli + ["checkpoint", "read"], env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-a"},
                             capture_output=True, text=True, timeout=60)
        cpb = subprocess.run(cli + ["checkpoint", "read"], env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-b"},
                             capture_output=True, text=True, timeout=60)
        ja, jb = json.loads(cpa.stdout)["checkpoint"], json.loads(cpb.stdout)["checkpoint"]
        check("checkpoints are per engagement", ja["engagement"] == "eng-a" and jb["engagement"] == "eng-b"
              and ja["counts"]["hypotheses"]["proposed"] == 37 and jb["counts"]["hypotheses"]["proposed"] == 0)
        md = subprocess.run(cli + ["checkpoint", "read", "--markdown"], env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-a"},
                            capture_output=True, text=True, timeout=60)
        check("CLI markdown resume", md.stdout.startswith("# Resume — eng-a") and len(md.stdout.encode()) <= 4000)
        s = subprocess.run([sys.executable, str(REPO / "scripts/engagement/engagement_summary.py")],
                           env={**env, "PENTEST_MCP_ENGAGEMENT": "eng-b"}, capture_output=True, text=True, timeout=60)
        check("standalone script engagement_summary", json.loads(s.stdout)["engagement"] == "eng-b")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_interfaces():
    print("\n[MCP interface]")
    import server
    names = {t.name for t in asyncio.run(server.mcp.list_tools())}
    check("7 state tools exposed", {"engagement_summary", "engagement_resume", "checkpoint_create", "checkpoint_read",
                                    "hypothesis_add", "hypothesis_update", "hypothesis_list"} <= names)


def main():
    print("=" * 70)
    print("Step 2: engagement state tests")
    print("=" * 70)
    for t in [test_creation_and_updates, test_size_limits, test_hypotheses, test_recovery, test_scope_hash,
              test_resume_no_execution, test_processes_and_concurrency, test_interfaces]:
        try:
            t()
        except Exception as e:  # noqa: BLE001
            FAIL.append(t.__name__)
            import traceback
            traceback.print_exc()
            print(f"  [FAIL] {t.__name__} raised: {e!r}")
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
