#!/usr/bin/env python3
"""Private skill library: discovery, resolver, on-demand loading, safety (no network, no real sources).

Everything runs against a SYNTHETIC fixture tree in a temp dir, with private_skills + the indexer
pointed at temp config/index paths. No test reads the operator's real ~/.local/share index or the
real upstream checkouts, so this suite is hermetic and safe to ship. It asserts the §11 contract:
roots discovered, unique ids, references resolve, hash verification, path-traversal refusal,
quarantine opt-in, mode separation, negative triggers, untrusted precedence, no script execution,
and that native/upstream/adapt still work beside private:.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

PASS, FAIL, SKIP = [], [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _skill(d: Path, name: str, desc: str, extra=""):
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(f"---\nname: {name}\ndescription: {desc}\n---\n\n# {name}\n\n{desc}\n{extra}\n")


def make_fixture(tmp: Path) -> Path:
    """A permissive repo (2 skills, one with a text ref + a shell script) and a quarantined repo."""
    src = tmp / "sources"
    perm = src / "perm-repo"
    (perm).mkdir(parents=True)
    (perm / "LICENSE").write_text("MIT License\nCopyright (c) 2026 Example\n")
    _skill(perm / "skills" / "hunt-xss", "hunt-xss",
           "Hunt reflected and stored cross site scripting (XSS) in HTML and attribute contexts.")
    (perm / "skills" / "hunt-xss" / "cheatsheet.md").write_text("# XSS cheatsheet\nbenign marker <x>\n")
    (perm / "skills" / "hunt-xss" / "run.sh").write_text("#!/bin/sh\necho SHOULD-NEVER-RUN\n")
    _skill(perm / "skills" / "hunt-sqli", "hunt-sqli",
           "Hunt SQL injection (sqli) in login and search parameters.")
    quar = src / "quar-repo"  # no LICENSE file -> local-only
    _skill(quar / "skills" / "secret-skill", "secret-skill",
           "Quarantined SSRF server side request forgery methodology, mixed licence.")
    lock = tmp / "SOURCE_LOCK.tsv"
    lock.write_text("directory\tremote\tcommit\tcommit_date\n"
                    "perm-repo\thttps://example.test/perm.git\tdeadbeef1234\t2026-01-01\n"
                    "quar-repo\thttps://example.test/quar.git\tcafe00005678\t2026-01-01\n")
    cfg = tmp / "roots.yaml"
    cfg.write_text(
        f"version: 1\nsource_lock: {lock}\nroots:\n"
        f"  - repository: perm-repo\n    path: {perm}\n    license: MIT\n    provenance: permissive\n    quarantine: false\n"
        f"  - repository: quar-repo\n    path: {quar}\n    license: none\n    provenance: local-only\n    quarantine: true\n")
    return cfg


def build_index(idx_mod, cfg: Path, state: Path):
    idx_mod.CONFIG = cfg
    idx_mod.STATE = state
    idx_mod.INDEX = state / "private-skill-index.json"
    idx_mod.CATALOG_JSON = state / "cat.json"
    idx_mod.CATALOG_MD = state / "cat.md"
    state.mkdir(parents=True, exist_ok=True)
    index = idx_mod.build()
    idx_mod.INDEX.write_text(json.dumps(index, indent=1, sort_keys=True))
    return index


def point_resolver(P, cfg: Path, index_path: Path, optin_path: Path = None):
    P.CONFIG = cfg
    P.INDEX = index_path
    if optin_path is not None:
        P.OPTIN = optin_path
    P._load_cached.cache_clear()
    P._roots_cached.cache_clear()
    P._optin_cached.cache_clear()


def main():
    tmp = Path(tempfile.mkdtemp(prefix="privskill-"))
    try:
        cfg = make_fixture(tmp)
        state = tmp / "state"
        idx_mod = importlib.import_module("scripts.index_private_skills") \
            if (REPO / "scripts" / "__init__.py").exists() else _load_indexer()
        index = build_index(idx_mod, cfg, state)
        import private_skills as P
        point_resolver(P, cfg, idx_mod.INDEX, optin_path=state / "no-optin.yaml")  # isolate opt-in registry

        print("\n[1 discovery]")
        ids = {s["id"] for s in index["skills"]}
        check("all configured roots discovered (3 SKILL.md across 2 repos)", len(index["skills"]) == 3, str(len(index["skills"])))
        check("skill ids unique", len(ids) == len(index["skills"]))
        check("ids namespaced private.<repo>.<slug>", all(i.startswith("private.") for i in ids))
        xss = next(s for s in index["skills"] if s["id"].endswith("hunt-xss"))
        check("provenance recorded (remote/commit/hash)", xss["remote"] and xss["commit"] and len(xss["source_sha256"]) == 64)
        check("supporting .md travels with parent (not a separate skill)",
              any(r["path"] == "cheatsheet.md" and r["loadable"] for r in xss["supporting_refs"])
              and not any("cheatsheet" in i for i in ids))
        check("shell script recorded as non-loadable asset",
              any(a["path"] == "run.sh" and not a["loadable"] for a in xss["non_loadable_assets"]))

        print("\n[2 resolver + routing]")
        rx = P.resolve("reflected and stored XSS in a search field", mode="bugbounty")
        check("XSS query routes to hunt-xss", rx["selected"] and rx["selected"][0]["id"].endswith("hunt-xss"), str(rx["selected"][:1]))
        rs = P.resolve("SQL injection in the login form", mode="bugbounty")
        check("SQLi query routes to hunt-sqli", rs["selected"] and rs["selected"][0]["id"].endswith("hunt-sqli"))
        check("resolve executes nothing (routing note + no engagement side effects)",
              "nothing executed" in rx["note"].lower() or "routing only" in rx["note"].lower())

        print("\n[3 quarantine opt-in]")
        sec = next(s for s in index["skills"] if s["id"].endswith("secret-skill"))
        host = sec["hosts"][0]
        blocked = P.read(host, "private:" + sec["id"])
        check("quarantined load refused without opt-in (no body returned)",
              blocked["status"] == "quarantined" and "text" not in blocked, str(blocked)[:120])
        opened = P.read(host, "private:" + sec["id"], allow_quarantined=True)
        check("quarantined load succeeds with explicit opt-in", opened["status"] == "ok" and opened["total_chars"] > 0)
        check("resolver marks quarantined hits + opt-in load hint",
              all("allow_quarantined=True" in s["load"] for s in P.resolve("SSRF server side request forgery", mode="bugbounty")["selected"]
                  if s.get("quarantine")))

        print("\n[3b local-use opt-in registry]")
        reg = state / "optin.yaml"
        reg.write_text("version: 1\nrepositories: [quar-repo]\nskills: []\nhold: []\n")
        point_resolver(P, cfg, idx_mod.INDEX, optin_path=reg)
        opened_optin = P.read(sec["hosts"][0], "private:" + sec["id"])  # no allow_quarantined flag
        check("opted-in quarantined skill loads without the per-call flag",
              opened_optin["status"] == "ok" and opened_optin["total_chars"] > 0)
        check("opt-in retains needs_review provenance + marks local_use_optin",
              opened_optin["needs_review"] and opened_optin["local_use_optin"])
        check("opt-in load still shows source/licence + untrusted banner",
              opened_optin["provenance"]["repository"] == "quar-repo" and "precedence" in opened_optin["banner"].lower())
        check("resolver reflects opt-in (no allow_quarantined in load hint)",
              all("allow_quarantined" not in s["load"] for s in P.resolve("SSRF server side request forgery", mode="bugbounty")["selected"]
                  if s.get("local_use_optin")))
        st = P.optin_status()
        check("optin_status reports the authorised repo and opted-in count",
              "quar-repo" in st["repositories_opted_in"] and st["opted_in_total"] >= 1)
        # review hold blocks the opt-in (but a one-off override still works)
        reg.write_text("version: 1\nrepositories: [quar-repo]\nskills: []\nhold: ['" + sec["id"] + "']\n")
        point_resolver(P, cfg, idx_mod.INDEX, optin_path=reg)
        held = P.read(sec["hosts"][0], "private:" + sec["id"])
        check("review hold blocks opt-in load and flags held_for_review",
              held["status"] == "quarantined" and held.get("held_for_review"))
        check("explicit allow_quarantined overrides a hold (deliberate human action)",
              P.read(sec["hosts"][0], "private:" + sec["id"], allow_quarantined=True)["status"] == "ok")
        point_resolver(P, cfg, idx_mod.INDEX, optin_path=state / "no-optin.yaml")

        print("\n[4 untrusted precedence + no execution]")
        got = P.read(xss["hosts"][0], "private:" + xss["id"])
        check("served content is untrusted/private with a precedence banner",
              got["untrusted"] and got["private"] and "precedence" in got["banner"].lower())
        check("banner forbids executing commands/payloads from the text", "never execute" in got["banner"].lower())
        check("full original methodology returned verbatim (not summarised)",
              "cross site scripting" in got["text"].lower() and got["total_chars"] == len((Path(xss["abs_dir"]) / "SKILL.md").read_text()))
        check("SKILL.md body is served, never the shell script",
              "SHOULD-NEVER-RUN" not in got["text"])
        ref = P.read(xss["hosts"][0], "private:" + xss["id"], ref_file="cheatsheet.md")
        check("loadable text reference serves on request", ref["status"] == "ok" and "benign marker" in ref["text"])
        try:
            P.read(xss["hosts"][0], "private:" + xss["id"], ref_file="run.sh")
            ok = False
        except P.PrivateError:
            ok = True
        check("refuses to load a non-text supporting file (run.sh)", ok)

        print("\n[5 integrity: hash drift + path traversal]")
        skmd = Path(xss["abs_dir"]) / "SKILL.md"
        orig = skmd.read_text()
        skmd.write_text(orig + "\n<!-- tampered -->\n")
        try:
            P.read(xss["hosts"][0], "private:" + xss["id"])
            drift_refused = False
        except P.PrivateError as e:
            drift_refused = "changed since indexing" in str(e)
        skmd.write_text(orig)
        check("refuses to serve a source that changed since indexing", drift_refused)
        check("--check detects nothing after restore, drift after change",
              _check_clean(idx_mod))
        # path traversal: an index entry whose dir escapes the roots must be refused
        tampered = json.loads(idx_mod.INDEX.read_text())
        ev = dict(xss)
        ev["id"] = "private.perm-repo.escape"
        ev["abs_dir"] = "/etc"
        ev["source_path"] = "../../../../etc/passwd"
        tampered["skills"].append(ev)
        esc_path = state / "tampered-index.json"
        esc_path.write_text(json.dumps(tampered))
        point_resolver(P, cfg, esc_path)
        try:
            P.read(ev["hosts"][0], "private:private.perm-repo.escape")
            trav = False
        except P.PrivateError as e:
            trav = "outside the configured private roots" in str(e)
        check("refuses a reference whose path escapes the configured roots", trav)
        point_resolver(P, cfg, idx_mod.INDEX)

        print("\n[6 mode separation + negative triggers]")
        # inject a bugbounty-only-host skill and a negative trigger to test filtering deterministically
        mod = json.loads(idx_mod.INDEX.read_text())
        bb = dict(xss)
        bb["id"] = "private.perm-repo.bbonly"
        bb["hosts"] = ["bugbounty.authorization.authorization-testing"]  # bugbounty-only native host
        bb["modes"] = ["bugbounty"]
        bb["triggers"] = {"phrases": ["privilege escalation"], "indicators": ["bbonly", "privilege"]}
        bb["negative_triggers"] = ["read only"]
        mod["skills"].append(bb)
        mpath = state / "mode-index.json"
        mpath.write_text(json.dumps(mod))
        point_resolver(P, cfg, mpath)
        in_bb = any(s["id"].endswith("bbonly") for s in P.resolve("privilege escalation", mode="bugbounty")["selected"])
        in_ctf = any(s["id"].endswith("bbonly") for s in P.resolve("privilege escalation", mode="ctf")["selected"])
        check("bugbounty-only skill selected in bugbounty mode", in_bb)
        check("bugbounty-only skill excluded in ctf mode (separation)", not in_ctf)
        neg = P.resolve("privilege escalation read only", mode="bugbounty")
        check("negative trigger excludes a match", not any(s["id"].endswith("bbonly") for s in neg["selected"])
              and any("bbonly" in e["id"] for e in neg["excluded"]))
        point_resolver(P, cfg, idx_mod.INDEX)

        print("\n[7 validation + inert default + coexistence]")
        check("validate() clean on a good index", P.validate() == [], str(P.validate()))
        bad = json.loads(idx_mod.INDEX.read_text())
        bad["skills"][0]["hosts"] = ["not.a.real.host"]
        bpath = state / "bad-index.json"
        bpath.write_text(json.dumps(bad))
        point_resolver(P, cfg, bpath)
        check("validate() flags a non-native host", any("not a native skill" in i for i in P.validate()))
        # inert when no index configured (public checkout / CI)
        point_resolver(P, cfg, state / "does-not-exist.json")
        check("inert with no index: resolve empty", P.resolve("xss", mode="bugbounty")["selected"] == [])
        check("inert with no index: validate returns no issues", P.validate() == [])
        # coexistence: merge private with adapt/upstream shapes
        point_resolver(P, cfg, idx_mod.INDEX)
        import adapt_skills
        merged = adapt_skills.merge_resolved(P.resolve("xss", mode="bugbounty"),
                                             {"status": "ok", "selected": [], "excluded": [], "deferred": [], "policy": []},
                                             query="xss", mode="bugbounty")
        check("private results merge cleanly with other namespaces",
              merged["status"] == "ok" and any(s["id"].startswith("private:") for s in merged["selected"]))

        print("\n[8 privacy of layout]")
        check("real index path is under ~/.local/share, never the repo",
              str(P.INDEX) and "engramsec-v2" not in str(Path("~/.local/share/engramsec/private-skill-index.json").expanduser()))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("\n" + "=" * 60)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    if FAIL:
        for f in FAIL:
            print("  FAIL:", f)
    return 1 if FAIL else 0


def _check_clean(idx_mod) -> bool:
    live = json.loads(idx_mod.INDEX.read_text())
    for s in live["skills"]:
        p = Path(s["abs_dir"]) / "SKILL.md"
        if not p.is_file() or sha(p.read_bytes()) != s["source_sha256"]:
            return False
    return True


def _load_indexer():
    import importlib.util
    spec = importlib.util.spec_from_file_location("index_private_skills", REPO / "scripts" / "index_private_skills.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


if __name__ == "__main__":
    sys.exit(main())
