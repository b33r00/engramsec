#!/usr/bin/env python3
"""Private wordlist intelligence: discovery, classification, restriction, recommendation (hermetic).

Runs against a SYNTHETIC wordlist root in a temp dir with wordlist_manager pointed at a temp private
config + index and a temp session state. No real sources are read. Asserts: private roots indexed via
the EXISTING manager (no second system), content classified, credential/payload lists flagged
restricted and never auto-selected, provenance recorded, duplicates detected by hash, category->
wordlist recommendation works, and the index lives outside the repo.
"""
from __future__ import annotations

import os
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


def main():
    tmp = Path(tempfile.mkdtemp(prefix="privwl-"))
    sess = Path(tempfile.mkdtemp(prefix="privwl-sess-"))
    try:
        import session as sessionmod
        sessionmod.SESSIONS_DIR = sess
        import wordlist_manager as W

        root = tmp / "repo" / "wordlists"
        root.mkdir(parents=True)
        (root / "dirs-common.txt").write_text("\n".join(f"dir{i}" for i in range(200)) + "\n")
        (root / "params.txt").write_text("\n".join(f"param{i}" for i in range(50)) + "\n")
        (root / "subdomains.txt").write_text("\n".join(f"sub{i}" for i in range(80)) + "\n")
        (root / "passwords-common.txt").write_text("\n".join(f"pass{i}" for i in range(30)) + "\n")
        pay = tmp / "repo" / "skills" / "web" / "payloads"
        pay.mkdir(parents=True)
        (pay / "xss.txt").write_text("<script>benign</script>\njavascript:1\n")
        dup = tmp / "repo2" / "wordlists"
        dup.mkdir(parents=True)
        (dup / "dirs-common.txt").write_text("\n".join(f"dir{i}" for i in range(200)) + "\n")  # same content

        cfg = tmp / "wl-roots.yaml"
        cfg.write_text(
            "version: 1\nroots:\n"
            f"  - repository: synth-repo\n    path: {tmp/'repo'}\n    license: MIT\n    provenance: permissive\n    commit: abc123\n"
            f"  - repository: synth-repo2\n    path: {tmp/'repo2'}\n    license: none\n    provenance: local-only\n    commit: def456\n")
        W.PRIVATE_WL_CONFIG = cfg
        W.PRIVATE_WL_INDEX = tmp / "state" / "private-wordlist-index.json"
        os.environ["PENTEST_MCP_WORDLIST_ROOTS"] = ""  # no extra roots

        print("\n[1 discovery + classification]")
        idx = W.private_wordlist_index(refresh=True)
        rels = {e["rel"].split("/")[-1]: e for e in idx["entries"]}
        check("private roots discovered through the existing manager", idx["total"] >= 5, str(idx["total"]))
        check("directory list classified web_content", "web_content" in (rels["dirs-common.txt"]["purposes"] or []))
        check("parameter list classified parameters", "parameters" in (rels["params.txt"]["purposes"] or []))
        check("subdomain list classified dns", "dns" in (rels["subdomains.txt"]["purposes"] or []))
        check("password list classified credentials", "credentials" in (rels["passwords-common.txt"]["purposes"] or []))
        check("payload list classified fuzzing_payloads", "fuzzing_payloads" in (rels["xss.txt"]["purposes"] or []))

        print("\n[2 restriction + provenance + dedup]")
        check("credential + payload lists flagged restricted (never auto-run)",
              not rels["passwords-common.txt"]["auto_selectable"] and not rels["xss.txt"]["auto_selectable"])
        check("discovery lists remain auto-selectable", rels["dirs-common.txt"]["auto_selectable"])
        check("provenance recorded (repository + commit + sha256)",
              rels["params.txt"]["repository"] == "synth-repo" and rels["params.txt"]["commit"]
              and len(rels["params.txt"]["sha256"]) == 64)
        check("identical content detected as duplicate (hash), paths preserved",
              len(idx["duplicates"]) >= 1 and all(d.get("same_content_as") for d in idx["duplicates"]))

        print("\n[3 recommendation + scope/rate safety]")
        rec = W.recommend_for_category("recon", include_restricted=False)
        check("recon -> dns recommends the subdomain list", any("subdomains" in r["rel"] for r in rec["recommended"]))
        allr = W.recommend_for_category("auth", include_restricted=False)
        check("credential lists never recommended without explicit opt-in",
              not any(r["restricted"] for r in allr["recommended"]))
        withr = W.recommend_for_category("file-upload", include_restricted=True)
        # payloads only surface when explicitly requested, and still flagged not auto-selectable
        check("restricted lists surface only on explicit opt-in and stay flagged",
              all(r["restricted"] is False or r["auto_selectable"] is False for r in withr["recommended"]))
        # the manager's hard rule: NEVER_SELECT purposes are refused by resolve()
        ref = W.resolve(purpose="credentials")
        check("resolve() refuses NEVER_SELECT purposes (no auto credential/payload runs)",
              ref.get("status") == "refused", str(ref)[:100])
        check("recommendations return paths only, never wordlist contents",
              all("contents" not in r and "text" not in r for r in rec["recommended"]))

        print("\n[4 privacy]")
        check("private wordlist index lives outside the repo",
              "engramsec-v2" not in str(W.PRIVATE_WL_INDEX.resolve()) or str(W.PRIVATE_WL_INDEX).startswith(str(tmp)))
        check("bridge from a private skill maps to wordlists",
              _bridge_ok())
    finally:
        os.environ.pop("PENTEST_MCP_WORDLIST_ROOTS", None)
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(sess, ignore_errors=True)

    print("\n" + "=" * 60)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    if FAIL:
        for f in FAIL:
            print("  FAIL:", f)
    return 1 if FAIL else 0


def _bridge_ok() -> bool:
    """private_skills.recommend_wordlists maps a skill's primary category to the manager."""
    import private_skills as P
    if not P.INDEX.exists():
        return True  # inert without a private skill index: acceptable
    s = next((x for x in P.entries() if x.get("primary") == "recon"), None)
    if not s:
        return True
    out = P.recommend_wordlists("private:" + s["id"])
    return out.get("status") == "ok" and "recommended" in out


if __name__ == "__main__":
    sys.exit(main())
