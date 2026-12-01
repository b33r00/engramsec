#!/usr/bin/env python3
"""Step 6 — evidence integrity hash chain, capsules, anchors, tamper detection (no pytest)."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import tracemalloc
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import artifacts as A
import engagement as E
import evidence
import evidence_integrity as ei
import metrics
import session as sessionmod
import trace as tracemod
from config import load_config, set_config

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


class engagement:
    def __init__(self, name="ig", tmp=None):
        self.name, self.shared = name, tmp

    def __enter__(self):
        self.tmp = self.shared or tempfile.mkdtemp(prefix="ig-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        sessionmod.clear_pin()
        set_config(load_config(mode="ctf", output_dir=self.tmp + "/out"))
        sessionmod.session_start(self.name, "10.0.0.5")
        self.dir = Path(self.tmp) / self.name
        self.manifest = self.dir / "integrity" / "manifest.jsonl"
        return self

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        sessionmod.clear_pin()
        if not self.shared:
            shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def scan(stdout="22/tcp open ssh\nNmap done", target="10.0.0.5"):
    o = tracemod.finalize_tool("scan_quick", target, {}, {"status": "ran", "result": {
        "cmd": ["nmap", target], "returncode": 0, "stdout": stdout}})
    return tracemod.get_event(o["run_id"])["evidence_refs"][0]


def issues(v):
    return set(v["issues_by_type"])


def lines(e):
    return e.manifest.read_bytes().split(b"\n")


# ====================================================================== hashing & chain basics


def test_hashing_and_chain():
    print("\n[SHA-256, canonical events, valid chain]")
    with engagement() as e:
        p = Path(e.tmp) / "x.bin"
        p.write_bytes(b"abc" * 1000)
        check("streaming SHA-256 matches hashlib", ei.sha256_file(p) == (hashlib.sha256(b"abc" * 1000).hexdigest(), 3000))
        a = ei.canonical({"b": 1, "a": "é", "c": [2, 1]})
        check("canonical JSON: sorted keys, compact, UTF-8", a == '{"a":"é","b":1,"c":[2,1]}'.encode())
        ev = scan()
        f = evidence.add_finding("ssh", "10.0.0.5:22", tool="scan_quick", evidence_ids=[ev])
        evidence.make_capsule(f["finding_id"])
        evs, probs = ei.read_events("ig")
        check("events recorded for evidence/finding/capsule",
              {"evidence_created", "finding_saved", "capsule_created"} <= {x["event"] for x in evs})
        check("chain starts at GENESIS, seq 1..n", evs[0]["prev_hash"] == ei.GENESIS
              and [x["seq"] for x in evs] == list(range(1, len(evs) + 1)))
        recomputed = all(hashlib.sha256(ei.canonical({k: v for k, v in x.items() if k not in ("event_hash", "_line")}))
                         .hexdigest() == x["event_hash"] for x in evs)
        check("event hash = SHA-256(canonical event without event_hash)", recomputed)
        check("each event links to the previous hash", all(evs[i]["prev_hash"] == evs[i - 1]["event_hash"]
                                                           for i in range(1, len(evs))))
        rec = next(x for x in evs if x["event"] == "evidence_created")
        raw = e.dir / "raw" / f"{ev}.json"
        check("event carries id, engagement, relative path, file sha, size, ts",
              rec["artifact_id"] == ev and rec["engagement"] == "ig" and rec["relative_path"] == f"raw/{ev}.json"
              and rec["content_sha256"] == hashlib.sha256(raw.read_bytes()).hexdigest()
              and rec["file_size"] == raw.stat().st_size and rec["ts"])
        v = ei.evidence_verify()
        check("valid chain verifies ok", v["integrity"] == "ok" and not probs, json.dumps(v["issues_sample"]))
        s = ei.evidence_integrity_status()
        check("status fields", s["overall"] == "ok" and s["verified_files"] == 1 and s["valid_capsules"] == 1
              and s["chain_head"]["seq"] == s["integrity_events"])
        with engagement("other", tmp=e.tmp):
            evidence.store_evidence("command", "m", "t", {"command": ["x"], "stdout": "other"})
            check("engagement-specific chains (own GENESIS)", ei.read_events("other")[0][0]["prev_hash"] == ei.GENESIS)


def test_large_file_streaming():
    print("\n[large-file streaming]")
    with engagement() as e:
        big = Path(e.tmp) / "big.txt"
        with open(big, "wb") as f:
            for _ in range(64):
                f.write(os.urandom(1 << 20))
        tracemalloc.start()
        sha, size = ei.sha256_file(big)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        check("64 MiB hashed with bounded memory (< 8 MiB peak)", size == 64 << 20 and peak < 8 << 20, f"peak={peak}")
        rec = evidence.store_evidence_file(str(big), "blob", "manual", "10.0.0.5")
        evs, _ = ei.read_events("ig")
        b = next(x for x in evs if x["event"] == "blob_created")
        check("blob event records streamed hash + size", b["content_sha256"] == sha and b["file_size"] == size)
        t0 = time.monotonic()
        v = ei.evidence_verify(full=True)
        check("full verification of the large blob", v["integrity"] == "ok" and v["hashing"]["bytes"] >= size,
              json.dumps(v["hashing"]))
        print(f"    full verify incl. 64 MiB: {time.monotonic() - t0:.2f}s")
        del rec


# ====================================================================== tamper detection


def test_tamper_detection():
    print("\n[tamper detection: content, metadata, removal]")
    with engagement() as e:
        ev1, ev2, ev3 = scan("A" * 100), scan("B" * 100, "10.0.0.6"), scan("C" * 100, "10.0.0.7")
        ei.evidence_verify()
        p1 = e.dir / "raw" / f"{ev1}.json"
        data = bytearray(p1.read_bytes())
        i = data.index(b"AAAA")
        data[i] = ord("Z")
        p1.write_bytes(bytes(data))
        before = p1.read_bytes()
        v = ei.evidence_verify()
        check("single-byte modification detected", v["integrity"] == "tampered" and "modified_content" in issues(v))
        check("original (modified) file preserved untouched", p1.read_bytes() == before)
        check("incident record written", v["incident_path"] and (e.dir / v["incident_path"]).exists())
        check("tamper recorded as a NEW chained event", any(x["event"] == "tamper_detected"
                                                            for x in ei.read_events("ig")[0]))
        r = A.artifact_read(ev1, allow_unverified=True)
        check("artifact_read reports modified", r["integrity"] == "modified")
        n_t = sum(1 for x in ei.read_events("ig")[0] if x["event"] == "tamper_detected")
        ei.evidence_verify()
        check("same issue not re-chained on every verify",
              sum(1 for x in ei.read_events("ig")[0] if x["event"] == "tamper_detected") == n_t)
        p2 = e.dir / "raw" / f"{ev2}.json"
        rec = json.loads(p2.read_text())
        rec["tool"] = "forged_tool"  # metadata only: the content-address (payload) hash is unaffected
        p2.write_text(json.dumps(rec, indent=2))
        import artifact_index as ai
        check("payload hash alone would NOT notice metadata edits", ai.verify_evidence(ev2)["status"] == "verified")
        v = ei.evidence_verify()
        mod = [x for x in json.loads((e.dir / v["report_path"]).read_text())["issues"]
               if x["issue"] == "modified_content" and ev2 in x["path"]]
        check("modified metadata detected via manifest file hash", bool(mod))
        try:
            A.artifact_read(ev2)
            refused = False
        except A.ArtifactError:
            refused = True
        check("artifact_read refuses metadata-modified evidence", refused)
        (e.dir / "raw" / f"{ev3}.json").unlink()
        v = ei.evidence_verify()
        check("removed evidence detected", "removed_evidence" in issues(v) and v["counts"]["missing"] == 1)


def test_chain_tampering():
    print("\n[chain tampering: reorder, missing, modified events, cross-engagement]")
    with engagement() as e:
        for i in range(5):
            scan(f"x{i}", f"10.0.0.{i + 10}")
        orig = e.manifest.read_bytes()
        ls = orig.split(b"\n")
        ls[1], ls[2] = ls[2], ls[1]
        e.manifest.write_bytes(b"\n".join(ls))
        v = ei.evidence_verify(record_incidents=False)
        check("reordered events detected", "reordered_events" in issues(v) or "broken_link" in issues(v),
              str(issues(v)))
        ls = orig.split(b"\n")
        del ls[2]
        e.manifest.write_bytes(b"\n".join(ls))
        v = ei.evidence_verify(record_incidents=False)
        check("missing chain events detected", {"missing_events", "broken_link"} <= issues(v), str(issues(v)))
        ls = orig.split(b"\n")
        ev = json.loads(ls[1])
        ev["content_sha256"] = "0" * 64
        ls[1] = ei.canonical(ev)
        e.manifest.write_bytes(b"\n".join(ls))
        v = ei.evidence_verify(record_incidents=False)
        check("modified event (metadata in chain) detected", "event_modified" in issues(v))
        ls = orig.split(b"\n")
        ev = json.loads(ls[1])
        ev["engagement"] = "someone-else"
        ev["event_hash"] = ei.event_hash(ev)
        ls[1] = ei.canonical(ev)
        e.manifest.write_bytes(b"\n".join(ls))
        v = ei.evidence_verify(record_incidents=False)
        check("foreign-engagement event detected (+ broken link)", {"cross_engagement_event", "broken_link"} <= issues(v))
        e.manifest.write_bytes(orig)
        check("restored chain verifies ok", ei.evidence_verify()["integrity"] == "ok")


def test_capsules():
    print("\n[proof capsule integrity]")
    with engagement() as e:
        ev = scan("proof output")
        f = evidence.add_finding("open ssh", "10.0.0.5:22", tool="scan_quick", evidence_ids=[ev])
        cap = evidence.make_capsule(f["finding_id"])
        for k in ("capsule_id", "engagement", "finding_id", "evidence_ids", "evidence_hashes", "created_at",
                  "execution_refs", "integrity_sha256", "reproducible_command"):
            check(f"capsule has {k}", k in cap)
        h = cap["evidence_hashes"][0]
        check("capsule stores the evidence FILE sha256",
              h["file_sha256"] == hashlib.sha256((e.dir / "raw" / f"{ev}.json").read_bytes()).hexdigest())
        check("capsule valid on read", evidence.get_capsule(cap["capsule_id"])["integrity_status"] == "valid")
        cp = e.dir / "findings" / "capsules" / f"{cap['capsule_id']}.json"
        c = json.loads(cp.read_text())
        c["title"] = "forged title"
        cp.write_text(json.dumps(c, indent=2))
        check("modified capsule -> compromised", evidence.get_capsule(cap["capsule_id"])["integrity_status"]
              == "compromised")
        v = ei.evidence_verify(record_incidents=False)
        check("verify reports capsule modified + compromised", {"capsule_modified", "capsule_compromised"} <= issues(v))
        ev2 = scan("second proof", "10.0.0.8")
        f2 = evidence.add_finding("second", "10.0.0.8:22", tool="scan_quick", evidence_ids=[ev2])
        cap2 = evidence.make_capsule(f2["finding_id"])
        p = e.dir / "raw" / f"{ev2}.json"
        p.write_text(p.read_text().replace("second proof", "SECOND proof"))
        check("evidence changed after capsule -> capsule compromised",
              evidence.get_capsule(cap2["capsule_id"])["integrity_status"] == "compromised")
        n_caps = len(list((e.dir / "findings" / "capsules").glob("*.json")))
        try:
            evidence.make_capsule(f2["finding_id"])
            refused = False
        except evidence.EvidenceError as x:
            refused = "compromised" in str(x)
        check("never regenerates a capsule from modified evidence", refused
              and len(list((e.dir / "findings" / "capsules").glob("*.json"))) == n_caps)
        p.unlink()
        check("evidence removed -> capsule compromised",
              evidence.get_capsule(cap2["capsule_id"])["integrity_status"] == "compromised")


def test_references():
    print("\n[missing & cross-engagement evidence references]")
    tmp = tempfile.mkdtemp(prefix="ig-x-")
    try:
        with engagement("eng-b", tmp=tmp):
            foreign = evidence.store_evidence("command", "m", "t", {"command": ["x"], "stdout": "B only"})["evidence_id"]
        with engagement("eng-a", tmp=tmp):
            evidence.add_finding("refs", "t", tool="m", evidence_ids=[foreign, "ev-" + "f" * 16])
            v = ei.evidence_verify(record_incidents=False)
            rep = json.loads((Path(tmp) / "eng-a" / v["report_path"]).read_text())
            kinds = {(i["issue"], i.get("evidence_id")) for i in rep["issues"]}
            check("cross-engagement reference detected", ("cross_engagement_reference", foreign) in kinds)
            check("missing evidence reference detected", ("missing_evidence_reference", "ev-" + "f" * 16) in kinds)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_reclassification_and_trace():
    print("\n[reclassification never touches raw evidence; trace history]")
    with engagement() as e:
        ev = scan()
        raw = (e.dir / "raw" / f"{ev}.json").read_bytes()
        f = evidence.add_finding("x", "t", tool="m", evidence_ids=[ev])
        for st in ("verified", "false_positive", "candidate"):
            evidence.update_finding(f["finding_id"], verification_status=st, note="analyst decision")
        check("raw evidence byte-identical after updates", (e.dir / "raw" / f"{ev}.json").read_bytes() == raw)
        saved = [x for x in ei.read_events("ig")[0] if x["event"] == "finding_saved"]
        check("each update recorded as a new chained event", len(saved) >= 4)
        check("finding history verifies ok", ei.evidence_verify()["integrity"] == "ok")
        fp = e.dir / "findings" / f"{f['finding_id']}.json"
        rec = json.loads(fp.read_text())
        rec["severity"] = "critical"
        fp.write_text(json.dumps(rec, indent=2))
        check("out-of-band finding edit detected", "finding_modified_out_of_band" in
              issues(ei.evidence_verify(record_incidents=False)))
        evidence.update_finding(f["finding_id"], severity="low", note="legit update")  # re-chains current state
        E.checkpoint_create(reason="manual")
        evs = ei.read_events("ig")[0]
        check("explicit checkpoint chained with a trace snapshot",
              {"checkpoint", "trace_snapshot"} <= {x["event"] for x in evs})
        tp = e.dir / "trace.ndjson"
        t = tp.read_text().replace('"status":"ran"', '"status":"failed"', 1) if '"status":"ran"' in tp.read_text() \
            else tp.read_text().replace('"ran"', '"xan"', 1)
        tp.write_text(t)
        check("rewritten trace history detected", "trace_history_modified" in
              issues(ei.evidence_verify(record_incidents=False)))


def test_torn_and_corrupt_records():
    print("\n[interrupted writes, corrupted final record, recovery]")
    with engagement() as e:
        for i in range(3):
            scan(f"t{i}", f"10.0.1.{i}")
        good = e.manifest.read_bytes()
        with open(e.manifest, "ab") as f:
            f.write(b'{"v":1,"seq":99,"event":"evid')  # crash mid-append
        v = ei.evidence_verify(record_incidents=False)
        check("torn final record reported (not tampering)", "torn_final_record" in issues(v)
              and v["integrity"] != "tampered")
        scan("after crash", "10.0.1.9")
        now = e.manifest.read_bytes()
        check("valid history byte-identical after recovery", now.startswith(good))
        evs = ei.read_events("ig")[0]
        check("recovery event appended, fragment preserved",
              any(x["event"] == "recovery" for x in evs) and list((e.dir / "integrity" / "torn").glob("*.bin")))
        frag = next((e.dir / "integrity" / "torn").glob("*.bin")).read_bytes()
        check("preserved fragment is byte-exact", frag == b'{"v":1,"seq":99,"event":"evid')
        check("chain verifies ok after recovery", ei.evidence_verify()["integrity"] == "ok")
        before = e.manifest.read_bytes()
        with open(e.manifest, "ab") as f:
            f.write(b"this is not json\n")  # complete but corrupt final record
        v = ei.evidence_verify(record_incidents=False)
        check("corrupted final record detected", "unparseable_record" in issues(v) and v["integrity"] == "tampered")
        scan("after corruption", "10.0.1.10")
        after = e.manifest.read_bytes()
        check("corrupt manifest never auto-rewritten", after.startswith(before + b"this is not json\n"))
        last = json.loads(after.strip().split(b"\n")[-1])
        check("next event flags the unreadable predecessor", last["prev_hash"].startswith("UNPARSEABLE:")
              and last["meta"].get("prev_unparseable"))


def test_anchor():
    print("\n[anchors: comparison, rebuilt / truncated chain]")
    with engagement() as e:
        ev = scan("anchored")
        scan("more", "10.0.2.1")
        out = Path(tempfile.mkdtemp(prefix="anchor-"))
        a = ei.evidence_anchor(out_path=str(out))
        ext = Path(a["written"][1])
        check("anchor exported locally + outside the engagement", ext.exists() and not str(ext).startswith(e.tmp))
        check("anchor matches current chain", ei.evidence_verify(anchor=str(ext))["anchor"]["anchor_match"] is True)
        scan("later work", "10.0.2.2")
        check("anchor still matches after legitimate appends",
              ei.evidence_verify(anchor=str(ext))["anchor"]["anchor_match"] is True)
        # attacker with full write access: modify evidence AND rebuild the entire chain consistently
        p = e.dir / "raw" / f"{ev}.json"
        p.write_text(p.read_text().replace("anchored", "ANCHORED"))
        rebuilt, prev = [], ei.GENESIS
        for i, x in enumerate(ei.read_events("ig")[0], start=1):
            x = {k: v for k, v in x.items() if k not in ("_line", "event_hash")}
            if x.get("relative_path") == f"raw/{ev}.json":
                x["content_sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
                x["file_size"] = p.stat().st_size
            x["seq"], x["prev_hash"] = i, prev
            x["event_hash"] = ei.event_hash(x)
            prev = x["event_hash"]
            rebuilt.append(ei.canonical(x))
        e.manifest.write_bytes(b"\n".join(rebuilt) + b"\n")
        shutil.rmtree(e.dir / "integrity" / "anchors", ignore_errors=True)
        st = e.dir / "integrity" / "state.json"
        st.unlink(missing_ok=True)
        import artifact_index as ai
        v_no = ei.evidence_verify(record_incidents=False)
        bad_payload = "payload_hash_mismatch" in issues(v_no)
        check("documented limit: a consistent rebuild passes the chain checks without an anchor",
              not ({"broken_link", "event_modified", "modified_content"} & issues(v_no)))
        check("(content address still catches payload edits independently)", bad_payload)
        v = ei.evidence_verify(anchor=str(ext), record_incidents=False)
        check("independent anchor detects the rebuilt chain", "chain_rewritten_since_anchor" in issues(v))
        e.manifest.write_bytes(b"\n".join(rebuilt[:1]) + b"\n")
        check("anchor detects truncation", "chain_truncated_since_anchor" in
              issues(ei.evidence_verify(anchor=str(ext), record_incidents=False)))
        j = json.loads(ext.read_text())
        j["seq"] = 1
        ext.write_text(json.dumps(j))
        check("modified anchor file rejected", ei.evidence_verify(anchor=str(ext), record_incidents=False)["anchor"]
              ["issue"] == "anchor_unreadable")
        del ai


def test_incremental_and_performance():
    print("\n[incremental verification & performance]")
    with engagement() as e:
        old = ei.FSYNC
        t0 = time.monotonic()
        for i in range(600):
            evidence.store_evidence("command", "bulk", f"10.3.{i // 250}.{i % 250}",
                                    {"command": ["x"], "stdout": f"line {i} " + "data " * 40})
        t_store = time.monotonic() - t0
        t0 = time.monotonic()
        v1 = ei.evidence_verify(full=True)
        t_full = time.monotonic() - t0
        t0 = time.monotonic()
        v2 = ei.evidence_verify()
        t_inc = time.monotonic() - t0
        print(f"    600 evidence: store+chain {t_store:.1f}s ({t_store / 600 * 1000:.1f} ms/item, fsync={old}), "
              f"full verify {t_full:.2f}s ({v1['hashing']['bytes']} B), incremental {t_inc:.2f}s "
              f"(hashed {v2['hashing']['hashed']})")
        check("full verify ok", v1["integrity"] == "ok" and v1["counts"]["verified"] == 600)
        check("incremental verify re-hashes no unchanged files", v2["hashing"]["hashed"] == 0
              and v2["hashing"]["cached"] >= 600)
        p = next((e.dir / "raw").glob("ev-*.json"))
        p.write_text(p.read_text().replace("data", "DATA", 1))
        v3 = ei.evidence_verify(record_incidents=False)
        check("cache invalidated by a change (incremental catches it)", "modified_content" in issues(v3)
              and v3["hashing"]["hashed"] == 1)
        q = sorted((e.dir / "raw").glob("ev-*.json"))[5]
        st = q.stat()
        q.write_bytes(q.read_bytes().replace(b"data", b"dAta", 1))  # same size
        os.utime(q, ns=(st.st_atime_ns, st.st_mtime_ns))             # mtime forged back
        v4 = ei.evidence_verify(full=True, record_incidents=False)
        rep = json.loads((e.dir / v4["report_path"]).read_text())
        check("full verification catches same-size edits with forged mtime",
              any(q.name in i.get("path", "") for i in rep["issues"]))
        m = metrics.metrics_summary()
        check("verification metered (ops, bytes, seconds)", m["status"] == "ok"
              and metrics.aggregate()["integrity"]["ops"] >= 4 and metrics.aggregate()["integrity"]["bytes"] > 0)
        check("compact MCP-size summary", len(json.dumps(v1)) < 4000)


def test_concurrency():
    print("\n[concurrent writers]")
    tmp = tempfile.mkdtemp(prefix="ig-c-")
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp}
    try:
        subprocess.run([sys.executable, str(REPO / "cli.py"), "session-start", "cc", "10.0.0.5"], env=env,
                       capture_output=True, timeout=60)
        code = textwrap.dedent(f"""
            import sys
            sys.path.insert(0, {str(REPO)!r})
            import evidence
            for i in range(30):
                evidence.store_evidence("command", "c", "t", {{"command": ["x"], "stdout": f"{{sys.argv[1]}}-{{i}}"}})
        """)
        procs = [subprocess.Popen([sys.executable, "-c", code, f"w{i}"], env={**env, "PENTEST_MCP_ENGAGEMENT": "cc"},
                                  stderr=subprocess.PIPE) for i in range(4)]
        errs = [p.communicate(timeout=300)[1] for p in procs]
        check("4 concurrent writers succeed", all(p.returncode == 0 for p in procs), b"".join(errs)[-300:])
        out = subprocess.run([sys.executable, str(REPO / "cli.py"), "integrity", "verify", "--full"],
                             env={**env, "PENTEST_MCP_ENGAGEMENT": "cc"}, capture_output=True, text=True, timeout=120)
        v = json.loads(out.stdout)
        check("chain intact under concurrency (no forks, no gaps)", v["integrity"] == "ok" and out.returncode == 0,
              json.dumps(v.get("issues_sample"))[:300])
        check("every write chained (120 evidence)", v["counts"]["verified"] == 120)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_redaction_symlink_legacy():
    print("\n[secret redaction, symlinks, legacy adoption]")
    with engagement() as e:
        secret = "Sup3rS3cretPw!"
        evidence.register_secret(secret)
        ev = scan(f"login with {secret} ok")
        evidence.add_finding(f"cred {secret}", "t", tool="m", evidence_ids=[ev], notes=f"pw {secret}")
        ei.record("export", "ig", None, None, None, None, {"note": f"free text with {secret} and spaces"})
        p = e.dir / "raw" / f"{ev}.json"
        p.write_text(p.read_text().replace("ok", "OK"))
        v = ei.evidence_verify()
        blob = b"".join(x.read_bytes() for x in (e.dir / "integrity").rglob("*") if x.is_file())
        check("no secrets in manifest, reports, incidents", secret.encode() not in blob)
        check("free-text metadata redacted", b"<redacted:free-text>" in e.manifest.read_bytes())
        target = Path(e.tmp) / "outside.json"
        target.write_text("{}")
        for name, dst in (("c" * 16, str(target)), ("d" * 16, "/nonexistent/dangling")):
            link = e.dir / "raw" / f"ev-{name}.json"
            os.symlink(dst, link)
            rep = json.loads((e.dir / ei.evidence_verify(record_incidents=False)["report_path"]).read_text())
            check(f"symlinked evidence flagged ({'dangling' if 'nonexistent' in dst else 'existing target'})",
                  any(i["issue"] == "symlink" and link.name in i["path"] for i in rep["issues"]))
            link.unlink()
        del v
    with engagement() as e:
        orig = ei.record_file
        ei.record_file = lambda *a, **k: None  # simulate evidence written before Step 6
        try:
            legacy = scan("legacy data")
        finally:
            ei.record_file = orig
        v = ei.evidence_verify()
        check("pre-Step-6 evidence adopted after content-address check", v["integrity"] == "ok"
              and any(x["event"] == "evidence_adopted" and x["artifact_id"] == legacy for x in ei.read_events("ig")[0]))
        ei.record_file = lambda *a, **k: None
        try:
            bad = scan("legacy tampered")
        finally:
            ei.record_file = orig
        p = e.dir / "raw" / f"{bad}.json"
        p.write_text(p.read_text().replace("tampered", "TAMPERED"))
        v = ei.evidence_verify(record_incidents=False)
        rep = json.loads((e.dir / v["report_path"]).read_text())
        check("tampered legacy evidence is refused adoption", any(r["path"].endswith(f"{bad}.json")
                                                                  for r in rep["adoption"]["refused"]))


def test_interfaces():
    print("\n[MCP / CLI / scripts]")
    import server
    names = {t.name for t in asyncio.run(server.mcp.list_tools())}
    check("4 MCP tools", {"evidence_verify", "evidence_integrity_status", "evidence_manifest", "evidence_anchor"} <= names)
    tmp = tempfile.mkdtemp(prefix="ig-i-")
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp, "PENTEST_MCP_ENGAGEMENT": "ifc"}
    try:
        with engagement("ifc", tmp=tmp) as e:
            scan("interface test")
            mcp = json.loads(asyncio.run(server.mcp.call_tool("evidence_integrity_status", {})).content[0].text)
            m = json.loads(asyncio.run(server.mcp.call_tool("evidence_manifest", {"limit": 3})).content[0].text)
            check("manifest export returns a path, not content", m["export_path"].startswith("integrity/exports/")
                  and len(m["page"]) <= 3 and (e.dir / m["export_path"]).exists())
            check("export recorded in the chain", any(x["event"] == "export" for x in ei.read_events("ifc")[0]))
        cli = json.loads(subprocess.run([sys.executable, str(REPO / "cli.py"), "integrity", "status"], env=env,
                                        capture_output=True, text=True, timeout=120).stdout)
        scr = json.loads(subprocess.run([sys.executable, str(REPO / "scripts/integrity/integrity_status.py")], env=env,
                                        capture_output=True, text=True, timeout=120).stdout)
        check("MCP == CLI == script (verified files, overall)", mcp["verified_files"] == cli["verified_files"]
              == scr["verified_files"] == 1 and mcp["overall"] == cli["overall"] == scr["overall"] == "ok")
        p = next((Path(tmp) / "ifc" / "raw").glob("ev-*.json"))
        p.write_text(p.read_text().replace("interface", "INTERFACE"))
        r = subprocess.run([sys.executable, str(REPO / "cli.py"), "integrity", "verify"], env=env,
                           capture_output=True, text=True, timeout=120)
        check("CLI verify exits 2 on tampering", r.returncode == 2 and json.loads(r.stdout)["integrity"] == "tampered")
        a = subprocess.run([sys.executable, str(REPO / "scripts/integrity/integrity_anchor.py")], env=env,
                           capture_output=True, text=True, timeout=120)
        check("anchor via script", json.loads(a.stdout)["status"] == "ok")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    print("=" * 70)
    print("Step 6: evidence integrity tests")
    print("=" * 70)
    for t in [test_hashing_and_chain, test_large_file_streaming, test_tamper_detection, test_chain_tampering,
              test_capsules, test_references, test_reclassification_and_trace, test_torn_and_corrupt_records,
              test_anchor, test_incremental_and_performance, test_concurrency, test_redaction_symlink_legacy,
              test_interfaces]:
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
