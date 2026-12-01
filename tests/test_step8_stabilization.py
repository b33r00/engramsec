#!/usr/bin/env python3
"""Step 8 — stabilization regressions from the Step 7 real interactive session (no pytest).

1. CTF scope attribution: the supplied target (127.0.0.1/32) is the engagement's
   effective scope in EVERY process (state.json), so evidence/inventory are
   'in_scope' and a fresh resume reports no false SCOPE CHANGED. Bug bounty
   never falls back to stored state (fail-closed).
2. Wordlist parsing: '#' comments / blank lines are never requested (real lab,
   real ffuf); ffuf -ac calibration labels never become discoveries.
3. Finding identity: same origin + path + finding type merges regardless of title.
4. Skill-load classification is outcome-based (later use of the skill's tools).
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import engagement as E  # noqa: E402
import evidence  # noqa: E402
import inventory  # noqa: E402
import metrics  # noqa: E402
import scope as scopemod  # noqa: E402
import session as sessionmod  # noqa: E402
from config import get_config, load_config, set_config  # noqa: E402
from tests import web_lab  # noqa: E402
from tools import web, webcore  # noqa: E402

PASS, FAIL, SKIP = [], [], []
LAB = web_lab.start()
WORDLIST = str(REPO / "wordlists" / "web-small.txt")


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def skip(name, why):
    SKIP.append(name)
    print(f"  [SKIP] {name} — {why}")


def run(c):
    return asyncio.run(c)


class engagement:
    def __init__(self, name="s8", mode="ctf", target="127.0.0.1", scope=None):
        self.name, self.mode, self.target, self.scope = name, mode, target, scope

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="s8-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode=self.mode, output_dir=self.tmp + "/out"))
        self.start = sessionmod.session_start(self.name, self.target, scope=self.scope)
        LAB.clear()
        return self

    @property
    def dir(self) -> Path:
        return Path(self.tmp) / sessionmod._slugify(self.name)

    def fresh_process(self, mode=None):
        """What a new MCP/CLI process sees: config from defaults (no inline
        scope), engagement pin re-read from the pointer."""
        sessionmod.clear_pin()
        set_config(load_config(mode=mode or self.mode, output_dir=self.tmp + "/out"))

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def subprocess_resume(tmp: str) -> dict:
    """A genuinely fresh Python process (like Claude Code session 2)."""
    code = ("import json,sys; sys.path.insert(0, %r); import engagement as E; "
            "print(json.dumps(E.engagement_resume(), default=str))" % str(REPO))
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp}
    env.pop("PENTEST_MCP_ENGAGEMENT", None)
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=120)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"error": r.stdout[-500:] + r.stderr[-1500:]}


# ====================================================================== 1. scope attribution


def test_ctf_scope_identity():
    print("\n[1a CTF: the supplied target is the effective scope, in this and in a fresh process]")
    with engagement() as eg:
        cfg = get_config()
        check("session_start pins 127.0.0.1/32", eg.start["scope"] == ["127.0.0.1/32"], str(eg.start["scope"]))
        check("127.0.0.1 is in_scope (live process)", cfg.scope_status("127.0.0.1") == "in_scope")
        check("lab URL is in_scope", cfg.scope_status(LAB.base + "/backup.zip") == "in_scope")
        other = cfg.scope_check("10.9.9.9")
        check("other host is out_of_scope and denied (v1.0.1: CTF scope enforced)",
              other.status == "out_of_scope" and not other.allowed)
        before = E.scope_ref()
        check("scope hash present", bool(before.get("sha256")))
        eg.fresh_process()
        check("fresh process: config has no inline scope", get_config().scope == [])
        after = E.scope_ref()
        check("fresh process: same scope hash (stable identity)", after.get("sha256") == before.get("sha256"),
              f"{before} vs {after}")
        check("fresh process: 127.0.0.1 still in_scope", get_config().scope_status(LAB.base + "/") == "in_scope")
        d = get_config().scope_check(LAB.base + "/")
        check("CTF in_scope carries no enforcement restrictions",
              not d.path_restricted and d.rate_limit is None and not d.restrictions)


def test_ctf_evidence_and_inventory_scope():
    print("\n[1b evidence + endpoint inventory inherit the effective scope (real lab, real ffuf)]")
    if not shutil.which("ffuf"):
        return skip("ctf evidence scope", "ffuf not installed")
    with engagement() as eg:
        eg.fresh_process()  # the Step 7 failure happened outside the session_start process
        out = run(web.web_dir_scan(LAB.base + "/", wordlist=WORDLIST, extensions="zip,bak", tool="ffuf"))
        check("scan ran", out.get("status") == "ran", str(out.get("status")))
        norm = evidence.load_evidence(out["normalized_evidence_id"])
        sts = {d["scope_status"] for d in norm["discoveries"]}
        check("all discoveries in_scope (was 'unscoped')", sts == {"in_scope"}, str(sts))
        st = inventory.stats()
        svc = {s["scope_status"] for s in st["services_list"]}
        check("inventory services in_scope", svc == {"in_scope"}, str(svc))
        data = json.loads(Path(inventory.inventory_path()).read_text())
        eps = {e.get("scope_status") for e in data["endpoints"].values()}
        check("inventory endpoints in_scope", eps == {"in_scope"}, str(eps))


def test_resume_no_false_scope_change():
    print("\n[1c fresh-session resume: no false SCOPE CHANGED; real changes still detected]")
    with engagement(name="res") as eg:
        E.checkpoint_create(reason="manual")
        eg.fresh_process()
        E.checkpoint_create(reason="auto")  # e.g. a CLI `integrity verify` in another process
        cp = json.loads((eg.dir / "state" / "checkpoint.json").read_text())
        check("auto checkpoint from another process keeps the hash", cp["scope"].get("sha256") is not None
              and "scope_changed" not in cp, json.dumps(cp.get("scope")))
        r = subprocess_resume(eg.tmp)
        check("fresh subprocess resume ran", r.get("status") == "ok", str(r)[:400])
        check("no SCOPE CHANGED warning", not any("SCOPE CHANGED" in w for w in r.get("warnings", [])),
              str(r.get("warnings")))
        check("scope_check.match and current hash present",
              (r.get("scope_check") or {}).get("match") is True
              and (r.get("scope_check") or {}).get("current_sha256"), str(r.get("scope_check")))
        # a REAL scope change: the operator widens the CTF scope
        # (v1.0.1: an explicit list IS the scope and must cover the target)
        r_w = sessionmod.session_start("res", "127.0.0.1", scope=["127.0.0.1/32", "10.10.10.0/24"])
        check("widened CTF scope accepted", r_w.get("status") in ("started", "resumed"), str(r_w))
        cp2 = json.loads((eg.dir / "state" / "checkpoint.json").read_text())
        check("real change recorded in checkpoint", bool(cp2.get("scope_changed"))
              and cp2["scope_changed"]["to"] != cp2["scope_changed"]["from"], str(cp2.get("scope_changed")))
        r2 = subprocess_resume(eg.tmp)
        check("real change reported by a fresh resume",
              any("SCOPE CHANGED" in w for w in r2.get("warnings", [])), str(r2.get("warnings")))


def test_bugbounty_fail_closed():
    print("\n[1d bug bounty: no fallback to stored scope; missing scope fails closed]")
    with engagement(name="bb", mode="bugbounty", scope=["127.0.0.1/32"]) as eg:
        check("bb start with inline scope", eg.start.get("status") == "started", str(eg.start))
        check("bb in_scope in the starting process", get_config().scope_status("127.0.0.1") == "in_scope")
        eg.fresh_process(mode="bugbounty")
        d = get_config().scope_check("127.0.0.1")
        check("fresh bb process WITHOUT re-applied scope denies (fail-closed)",
              not d.allowed and d.status == "out_of_scope", f"{d.status} {d.reason}")
        pol, origin = scopemod.active_policy()
        check("bb active_policy does not read state.json", pol is None, origin)
    with engagement(name="bb2", mode="bugbounty") as eg:
        check("bb start without scope is refused", eg.start.get("status") == "error", str(eg.start))


# ====================================================================== 2. wordlists


def test_wordlist_derivation():
    print("\n[2a wordlist: comments/blank lines skipped; extensions only on entries]")
    work = Path(tempfile.mkdtemp(prefix="wl-"))
    try:
        src = work / "wl.txt"
        src.write_text("# header comment\n\nadmin\n   # indented comment\n  \nbackup\nindex.php\n")
        p, n = web._derived_wordlist(str(src), "dir", "zip", "index", None, work)
        lines = Path(p).read_text().splitlines()
        check("dir: only real entries", lines == ["admin", "backup", "index.php"] and n == 3, str(lines))
        check("dir: a sanitized copy is used, not the raw file", p != str(src))
        clean = work / "clean.txt"
        clean.write_text("a\nb\n")
        p2, n2 = web._derived_wordlist(str(clean), "dir", "", "index", None, work)
        check("dir: clean wordlist used as-is", p2 == str(clean) and n2 == 2)
        p3, _ = web._derived_wordlist(str(src), "file", "zip,bak", "index", None, work)
        words = Path(p3).read_text().splitlines()
        check("file mode: extensions applied to entries only",
              words == ["admin.zip", "admin.bak", "backup.zip", "backup.bak"], str(words))
        p4, n4 = web._derived_wordlist(WORDLIST, "dir", "", "index", None, work)
        check("bundled web-small.txt: comment removed",
              not any(w.startswith("#") or not w.strip() for w in Path(p4).read_text().splitlines()) and n4 == 50,
              str(n4))
        cmd = web._build_scan_cmd("ffuf", "http://x/", "w.txt", "dir", "zip", "o.json", 5, None, None, None,
                                  None, None, 0, True, 10, rate=None)
        check("ffuf invoked with -ic (ignore comments) as well", "-ic" in cmd, str(cmd))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_wordlist_real_scan():
    print("\n[2b real lab + real ffuf: no comment requests; calibration labels never become results]")
    if not shutil.which("ffuf"):
        return skip("wordlist real scan", "ffuf not installed")
    entries = [w.strip() for w in Path(WORDLIST).read_text().splitlines() if w.strip() and not w.startswith("#")]
    allowed = {"/" + w for w in entries} | {"/" + w + "." + e for w in entries for e in ("zip", "bak")}
    with engagement(name="wl"):
        out = run(web.web_dir_scan(LAB.base + "/", wordlist=WORDLIST, extensions="zip,bak", tool="ffuf"))
        check("scan ran", out.get("status") == "ran", str(out.get("status")))
        paths = [r["path"] for r in LAB.log]
        check("no request carried the comment text",
              not any("Minimal" in p or "%23" in p or "#" in p for p in paths))
        check("wordlist_size counts entries only", out["wordlist_size"] == len(entries), str(out["wordlist_size"]))
        norm = evidence.load_evidence(out["normalized_evidence_id"])
        dpaths = {d["path"] for d in norm["discoveries"]}
        check("no '/' discovery from a comment line", "/" not in dpaths, str(sorted(dpaths)))
        check("every discovery maps to a wordlist entry (+ext)", dpaths <= allowed, str(sorted(dpaths - allowed)))
        c = out["counts"]
        check("raw == kept when nothing is filtered or merged",
              c["raw"] - c["filtered_baseline"] - c["filtered_wildcard"] == c["kept"], json.dumps(c))
        check("backup.zip discovered", "/backup.zip" in dpaths)


# ====================================================================== 3. finding identity


def _count_findings(eg) -> int:
    return len(list((eg.dir / "findings").glob("fnd-*.json")))


def test_finding_dedup():
    print("\n[3 finding identity: same origin + path + type merges regardless of title]")
    origin = LAB.base
    with engagement(name="dd") as eg:
        ev1 = evidence.store_evidence("web_results", "web_dir_scan", origin + "/", {"discoveries": []})["evidence_id"]
        ev2 = evidence.store_evidence("http", "http_probe", origin + "/backup.zip", {"status": 200})["evidence_id"]
        fid = webcore.observe("Potentially sensitive path /backup.zip (200)", origin + "/", "web_dir_scan", [ev1],
                              f"web_dir_scan|{origin}|/backup.zip|sensitive")
        n0 = _count_findings(eg)
        m = evidence.add_finding("Exposed backup archive /backup.zip (contents unverified)",
                                 origin + "/backup.zip", tool="web_dir_scan", evidence_ids=[ev2],
                                 notes="manual analysis notes")
        check("Step 7 case: manual report merges into the scanner finding", m["finding_id"] == fid,
              f"{m['finding_id']} vs {fid}")
        check("no new finding file", _count_findings(eg) == n0)
        rec = evidence.get_finding(fid)
        check("original title kept", rec["title"].startswith("Potentially sensitive path"))
        check("evidence references merged", rec["evidence_ids"] == [ev1, ev2], str(rec["evidence_ids"]))
        check("manual title + notes kept as merged report",
              any(a["title"].startswith("Exposed backup") and a["notes"] == "manual analysis notes"
                  for a in rec.get("merged_reports", [])))
        check("history appended, not rewritten", rec["classification_history"][0]["field"] == "created"
              and any(h["field"] == "merged_report" for h in rec["classification_history"]))
        # idempotency
        for _ in range(3):
            again = evidence.add_finding("Exposed backup archive /backup.zip (contents unverified)",
                                         origin + "/backup.zip", tool="web_dir_scan", evidence_ids=[ev2],
                                         notes="manual analysis notes")
            fid2 = webcore.observe("Potentially sensitive path /backup.zip (200)", origin + "/", "web_dir_scan",
                                   [ev1], f"web_dir_scan|{origin}|/backup.zip|sensitive")
        rec2 = evidence.get_finding(fid)
        check("repeated candidate creation is idempotent",
              again["finding_id"] == fid and fid2 == fid and _count_findings(eg) == n0
              and len(rec2["merged_reports"]) == 1 and rec2["evidence_ids"] == [ev1, ev2]
              and len(rec2["classification_history"]) == len(rec["classification_history"]))
        typed = evidence.add_finding("Backup archive reachable", origin + "/backup.zip/", tool=None,
                                     finding_type="sensitive")
        check("typed report (any tool, trailing slash) merges", typed["finding_id"] == fid)
        other = evidence.add_finding("Default credentials on /backup.zip?", origin + "/backup.zip",
                                     tool="http_repeat")
        check("untyped report from another tool stays separate", other["finding_id"] != fid)
        xss = evidence.add_finding("Reflected XSS", origin + "/backup.zip", tool="web_dir_scan", finding_type="xss")
        check("different finding type stays separate", xss["finding_id"] not in (fid, other["finding_id"]))
        diffpath = evidence.add_finding("Exposed backup", origin + "/old.zip", tool="web_dir_scan")
        check("different path stays separate", diffpath["finding_id"] not in (fid, other["finding_id"]))
        root = evidence.add_finding("t1", origin + "/", tool="web_dir_scan")
        root2 = evidence.add_finding("t2", origin + "/", tool="web_dir_scan")
        check("site-root findings keep title identity (no over-merge)", root["finding_id"] != root2["finding_id"])

    print("\n[3b reverse order + legacy pre-Step-8 records]")
    with engagement(name="dd2") as eg:
        man = evidence.add_finding("Exposed backup archive /backup.zip", origin + "/backup.zip", tool="web_dir_scan")
        fid = webcore.observe("Potentially sensitive path /backup.zip (200)", origin + "/", "web_dir_scan", [],
                              f"web_dir_scan|{origin}|/backup.zip|sensitive")
        check("scanner observation after a manual report merges into it", fid == man["finding_id"])
        legacy_key = f"web_dir_scan|{origin}/admin|exposed admin".lower()  # old title-based key, no resource
        leg = evidence.add_finding("exposed admin", origin + "/admin", tool="web_dir_scan", dedup_key=legacy_key)
        check("legacy record has no resource field", "resource" not in evidence.get_finding(leg["finding_id"]))
        fid3 = webcore.observe("Potentially sensitive path /admin (301)", origin + "/", "web_dir_scan", [],
                               f"web_dir_scan|{origin}|/admin|sensitive")
        check("scanner observation merges into a legacy record", fid3 == leg["finding_id"])
        import evidence_integrity as ei
        v = ei.evidence_verify(None, True, None)
        check("integrity ok after merges", v.get("integrity") == "ok", json.dumps(v.get("issues_by_type")))


# ====================================================================== 4. skill-load classification


def test_skill_load_outcome():
    print("\n[4 skill loads: unindicated at load, justified by later use of the skill's tools]")
    with engagement(name="sk") as eg:
        slug = sessionmod._slugify(eg.name)
        metrics.record("skill_context", slug, item="web-enumeration", kind="unnecessary", bytes=600)
        metrics.record("mcp_response", slug, tool="http_probe", bytes=700)
        metrics.record("skill_context", slug, item="active-directory", kind="unnecessary", bytes=500)
        metrics.record("mcp_response", slug, tool="web_dir_scan", bytes=900)
        s = metrics.metrics_summary(slug)["skills"]
        check("both loads were unindicated at load time", s["unindicated_at_load"] == 2, json.dumps(s))
        check("web-enumeration justified by later http_probe", s["justified_by_later_use"] == 1, json.dumps(s))
        check("active-directory (no later ldap/smb) stays unnecessary", s["unnecessary"] == 1, json.dumps(s))
        eff = metrics.metrics_summary(slug)["efficiency"]
        check("native skill bytes reported (not hidden as 0)", eff["native_skill_context_bytes"] == 1100)


def main() -> int:
    for t in (test_ctf_scope_identity, test_ctf_evidence_and_inventory_scope, test_resume_no_false_scope_change,
              test_bugbounty_fail_closed, test_wordlist_derivation, test_wordlist_real_scan, test_finding_dedup,
              test_skill_load_outcome):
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
