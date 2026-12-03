#!/usr/bin/env python3
"""Index the operator's LOCAL private skill collections for EngramSec's `private:` namespace.

Read-only discovery over the roots in ~/.config/engramsec/private-skill-roots.yaml. For every
directory that holds a SKILL.md it records a stable id, provenance (remote/commit/hash), detected
licence, categories, host mapping, triggers and a quarantine flag — then writes the index and a
catalog OUTSIDE the repository (~/.local/share/engramsec/). Nothing is copied into the repo and
nothing from the sources is executed or imported; only text is read and only the YAML frontmatter
block is parsed (safe_load). Run with `-I`.

    python -I scripts/index_private_skills.py            # build the index + catalog
    python -I scripts/index_private_skills.py --check     # verify the live index still matches disk

Design: index first, load on demand. private_skills.py reads this index and serves content; it does
no discovery of its own. Supporting references travel with their parent skill; they are never counted
as separate skills. Scripts/installers/assets are recorded as non-loadable.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

import yaml

CONFIG = Path(os.path.expanduser("~/.config/engramsec/private-skill-roots.yaml"))
STATE = Path(os.path.expanduser("~/.local/share/engramsec"))
INDEX = STATE / "private-skill-index.json"
CATALOG_JSON = STATE / "private-skill-catalog.json"
CATALOG_MD = STATE / "private-skill-catalog.md"
INDEX_VERSION = 1

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "site", "dist", "build",
             ".gradle", "assets", "demo", "tests", "test"}
MAX_DEPTH = 8
FM = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)
# supporting-reference extensions that may be loaded (text only); everything else is recorded inert
REF_EXTS = {".md", ".markdown", ".txt", ".rst", ".adoc"}
SCRIPT_EXTS = {".sh", ".py", ".js", ".ts", ".rb", ".go", ".pl", ".ps1", ".bat", ".exe", ".bin",
               ".install", ".yml", ".yaml", ".json", ".toml", ".cfg", ".ini"}

# ---- categorisation: vuln classes and technologies from id/name/description/path ----
VULN = {
    "xss": r"\bxss|cross[- ]site[- ]scripting|dom[- ]?xss\b",
    "sqli": r"\bsqli|sql[- ]injection\b",
    "nosqli": r"\bnosql",
    "ssti": r"\bssti|template[- ]injection\b",
    "ssrf": r"\bssrf|server[- ]side[- ]request\b",
    "xxe": r"\bxxe|xml[- ]external\b",
    "idor": r"\bidor|bola|broken object level|insecure direct object\b",
    "access-control": r"\bbroken access|bfla|privilege escalation|authz|authorization\b",
    "auth": r"\bauthentication|login|password reset|account takeover|\bato\b|mfa|2fa\b",
    "jwt-crypto": r"\bjwt\b|json web token|\bjws\b|\bjwe\b|algorithm confusion|token forgery",
    "oauth-oidc": r"\boauth|oidc|openid\b",
    "saml-sso": r"\bsaml|sso|single sign\b",
    "csrf": r"\bcsrf|xsrf\b",
    "cors": r"\bcors\b",
    "race-condition": r"\brace[- ]condition|toctou\b",
    "cache-poison": r"\bcache[- ]?poison|cache deception\b",
    "http-smuggling": r"\bsmuggl|request smuggling|desync\b",
    "deserialization": r"\bdeserial|insecure deserialization\b",
    "file-upload": r"\bfile[- ]upload|unrestricted upload\b",
    "path-traversal": r"\bpath[- ]traversal|lfi|rfi|directory traversal\b",
    "graphql": r"\bgraphql\b",
    "grpc": r"\bgrpc\b",
    "websocket": r"\bwebsockets?\b",
    "business-logic": r"\bbusiness[- ]logic|workflow abuse\b",
    "llm-ai": r"\bllm|prompt[- ]injection|\bai\b|rag|vector|jailbreak\b",
    "mcp": r"\bmcp|model context protocol\b",
    "agentic": r"\bagent(ic)?\b",
    "cicd": r"\bci[/-]?cd|pipeline|github actions|supply[- ]chain\b",
    "cloud-misconfig": r"\bcloud|s3|aws|azure|gcp|iam|bucket\b",
    "container-k8s": r"\bk8s|kubernetes|container|docker|pod\b",
    "iac": r"\biac|terraform|cloudformation|infrastructure as code\b",
    "sast": r"\bsast|static analysis\b",
    "dast": r"\bdast|dynamic analysis\b",
    "sca": r"\bsca|dependency|sbom|software composition\b",
    "mobile-android": r"\bandroid|apk|\.dex|smali\b",
    "mobile-ios": r"\bios|ipa|swift|objective-c\b",
    "recon": r"\brecon|osint|subdomain|asset discovery\b",
    "shadow-api": r"\bshadow api|undocumented endpoint\b",
    "source-leak": r"\bsource[- ]leak|exposed \.git|secret leak\b",
    "tls-network": r"\btls\b|\bssl\b|port scan|network pentest\b",
    "threat-modeling": r"\bthreat model\b",
    "reporting": r"\breporting|report writing|write[- ]?up|responsible disclosure\b",
    "validation": r"\bfinding validation|false positive|triage findings?\b",
}
TECH = {
    "graphql": r"graphql", "grpc": r"grpc", "websocket": r"websocket",
    "kubernetes": r"k8s|kubernetes", "docker": r"docker|container",
    "aws": r"\baws|s3\b", "azure": r"azure", "gcp": r"\bgcp|google cloud\b",
    "android": r"android|apk", "ios": r"\bios|ipa\b", "terraform": r"terraform",
    "jwt": r"\bjwt\b", "oauth": r"oauth|oidc", "saml": r"saml",
    "llm": r"\bllm|rag\b", "mcp": r"mcp", "node": r"node\.js|npm", "python": r"python|pip",
}
# vuln category -> candidate native host ids (first existing one wins at load)
HOST = {
    "xss": ["web.input.injection-verification"], "sqli": ["web.input.injection-verification"],
    "nosqli": ["web.input.injection-verification"], "ssti": ["web.input.injection-verification"],
    "xxe": ["web.input.injection-verification"], "ssrf": ["web.ssrf.ssrf-verification"],
    "path-traversal": ["web.input.file-and-path-handling"], "file-upload": ["web.input.file-and-path-handling"],
    "idor": ["bugbounty.authorization.authorization-testing"],
    "access-control": ["bugbounty.authorization.authorization-testing"],
    "auth": ["bugbounty.authentication.authentication-testing"],
    "jwt-crypto": ["web.tokens.jwt-oauth"], "oauth-oidc": ["web.tokens.jwt-oauth"],
    "saml-sso": ["bugbounty.authentication.authentication-testing"],
    "csrf": ["web.client.cors-csrf-framing"], "cors": ["web.client.cors-csrf-framing"],
    "race-condition": ["web.logic.race-condition-assessment"],
    "business-logic": ["bugbounty.business-logic.business-logic-review"],
    "cache-poison": ["bugbounty.web.web-surface-mapping"], "http-smuggling": ["bugbounty.web.web-surface-mapping"],
    "deserialization": ["web.input.injection-verification"],
    "graphql": ["bugbounty.api.api-security-review"], "grpc": ["bugbounty.api.api-security-review"],
    "websocket": ["bugbounty.api.api-security-review"], "shadow-api": ["bugbounty.api.api-security-review"],
    "llm-ai": ["ai.llm.llm-application-review"], "mcp": ["ai.mcp.mcp-server-review"],
    "agentic": ["ai.agentic.agentic-app-review"],
    "cicd": ["supplychain.cicd.pipeline-review"], "cloud-misconfig": ["bugbounty.web.configuration-review"],
    "container-k8s": ["supplychain.cicd.pipeline-review"], "iac": ["supplychain.cicd.pipeline-review"],
    "sast": ["supplychain.cicd.pipeline-review"], "dast": ["bugbounty.web.web-surface-mapping"],
    "sca": ["supplychain.cicd.pipeline-review"],
    "mobile-android": ["mobile.app.mobile-app-review"], "mobile-ios": ["mobile.app.mobile-app-review"],
    "recon": ["bugbounty.reconnaissance.asset-discovery"], "source-leak": ["bugbounty.reconnaissance.asset-discovery"],
    "tls-network": ["network.fingerprint.service-correlation"],
    "threat-modeling": ["core.engagement.kickoff"], "reporting": ["reporting.finding.report-draft"],
    "validation": ["validation.finding.finding-gate"],
}
FALLBACK_HOST = "core.engagement.kickoff"
REPO_HOST_HINT = {"claude-active-directory": ["ctf.active-directory.ad-read-only-enumeration",
                                              "ad.engagement.ad-methodology"]}
PHASE = {"recon", "cicd", "reporting", "validation", "sast", "dast", "sca", "threat-modeling", "tls-network"}

# category -> natural-language aliases (structured; used for trigger phrases + indicator tokens)
CATEGORY_ALIASES = {
    "xss": ["xss", "cross site scripting", "dom xss", "html injection"],
    "sqli": ["sqli", "sql injection"], "nosqli": ["nosql injection", "nosqli"],
    "ssti": ["ssti", "template injection", "server side template injection"],
    "ssrf": ["ssrf", "server side request forgery"], "xxe": ["xxe", "xml external entity"],
    "idor": ["idor", "bola", "broken object level authorization", "insecure direct object reference"],
    "access-control": ["broken access control", "privilege escalation", "bfla", "forced browsing"],
    "auth": ["authentication bypass", "account takeover", "password reset", "login", "mfa bypass"],
    "jwt-crypto": ["jwt", "json web token", "algorithm confusion"], "oauth-oidc": ["oauth", "oidc", "openid connect"],
    "saml-sso": ["saml", "single sign on", "sso"], "csrf": ["csrf", "cross site request forgery"],
    "cors": ["cors", "cross origin"], "race-condition": ["race condition", "toctou"],
    "cache-poison": ["cache poisoning", "web cache poisoning", "cache deception"],
    "http-smuggling": ["http request smuggling", "request smuggling", "desync", "http smuggling"],
    "deserialization": ["insecure deserialization", "deserialization"],
    "file-upload": ["file upload", "unrestricted file upload"],
    "path-traversal": ["path traversal", "directory traversal", "lfi", "local file inclusion"],
    "graphql": ["graphql"], "grpc": ["grpc"], "websocket": ["websocket"],
    "business-logic": ["business logic", "workflow abuse"],
    "llm-ai": ["prompt injection", "llm", "jailbreak", "rag"], "mcp": ["mcp", "model context protocol"],
    "agentic": ["agentic", "ai agent"], "cicd": ["ci cd", "cicd", "pipeline", "github actions", "supply chain"],
    "cloud-misconfig": ["cloud misconfiguration", "s3 bucket", "iam"],
    "container-k8s": ["kubernetes", "k8s", "container escape", "pod security"],
    "iac": ["terraform", "infrastructure as code"], "sast": ["sast", "static analysis"],
    "dast": ["dast", "dynamic analysis"], "sca": ["dependency confusion", "sbom", "software composition"],
    "mobile-android": ["android", "apk", "deeplink"], "mobile-ios": ["ios", "ipa"],
    "recon": ["subdomain enumeration", "recon", "osint", "asset discovery"],
    "shadow-api": ["shadow api", "undocumented endpoint"], "source-leak": ["source leak", "exposed git"],
    "tls-network": ["tls", "network pentest", "port scan"], "threat-modeling": ["threat model"],
    "reporting": ["report writing", "responsible disclosure"], "validation": ["finding validation", "false positive"],
}

STOP = {"the", "a", "an", "and", "or", "for", "to", "of", "in", "on", "with", "skill", "test",
        "testing", "hunt", "using", "via", "how", "guide", "review", "assessment", "security"}


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_roots() -> dict:
    if not CONFIG.exists():
        raise SystemExit(f"no config at {CONFIG}; create it first (see the header of this script)")
    cfg = yaml.safe_load(CONFIG.read_text()) or {}
    lock = {}
    lp = os.path.expanduser(cfg.get("source_lock") or "")
    if lp and Path(lp).exists():
        for ln in Path(lp).read_text().splitlines()[1:]:
            parts = ln.split("\t")
            if len(parts) >= 3:
                lock[parts[0]] = {"remote": parts[1], "commit": parts[2]}
    for r in cfg.get("roots", []):
        r["abs"] = Path(os.path.expanduser(r["path"])).resolve()
        r["lock"] = lock.get(r["repository"], {})
    return cfg


def frontmatter(text: str) -> dict:
    m = FM.match(text)
    if not m:
        return {}
    try:
        d = yaml.safe_load(m.group(1))
        return d if isinstance(d, dict) else {}
    except yaml.YAMLError:
        return {}


def categorise(identity: str, blob: str, fm: dict) -> tuple[list, list]:
    """Membership from all structured signal; ORDER by identity (id/name/path) first so the
    skill's actual subject — and thus its primary host — outranks categories only mentioned in prose."""
    hay = (blob + " " + " ".join(str(v) for v in fm.values() if isinstance(v, (str, int)))).lower()
    idlow = identity.lower()
    matched = [c for c, rx in VULN.items() if re.search(rx, hay)]
    vulns = sorted(matched, key=lambda c: (0 if re.search(VULN[c], idlow) else 1,
                                           1 if c in PHASE else 0, matched.index(c)))
    techs = [t for t, rx in TECH.items() if re.search(rx, hay)]
    return vulns, techs


def triggers(name: str, desc: str, rel: str, vulns: list, techs: list) -> tuple[list, list]:
    """Phrases = category + technology names. Indicators keep the skill's IDENTITY first (slug, category
    and technology words), then distinctive description terms — never alphabetically truncated, so the
    defining term (e.g. 'smuggling') is always kept."""
    slug = rel.rsplit("/", 1)[-1]
    alias = [a for v in vulns for a in CATEGORY_ALIASES.get(v, [v.replace("-", " ")])]
    phrases = set(alias) | {t for t in techs if len(t) > 2}
    identity = re.findall(r"[a-z0-9]+", f"{slug} {name}".lower())
    cat_tokens = [w for a in alias for w in a.split()] + [w for v in vulns for w in v.split("-")] + list(techs)
    desc_tokens = re.findall(r"[a-z0-9]+", desc.lower())
    ordered: list = []
    for tok in identity + cat_tokens + desc_tokens:
        if len(tok) >= 3 and tok not in STOP and tok not in ordered:
            ordered.append(tok)
    return sorted(phrases), ordered[:24]


def hosts_for(vulns: list, host_ids: set) -> list:
    out = []
    for v in vulns:
        for h in HOST.get(v, []):
            if h in host_ids and h not in out:
                out.append(h)
    if not out:
        out = [FALLBACK_HOST if FALLBACK_HOST in host_ids else sorted(host_ids)[0]]
    return out[:3]


def modes_for(repo: str, vulns: list) -> list:
    # suggestion only; the resolver still intersects with the host's real modes
    if repo in ("claude-active-directory",):
        return ["ctf"]
    return ["bugbounty", "ctf"]


def discover(root: dict) -> list[dict]:
    base = root["abs"]
    found = []
    if not base.is_dir():
        return found
    for dirpath, dirnames, filenames in os.walk(base):
        rel_depth = len(Path(dirpath).relative_to(base).parts)
        dirnames[:] = [] if rel_depth >= MAX_DEPTH else [d for d in dirnames if d not in SKIP_DIRS]
        if "SKILL.md" not in filenames:
            continue
        skill_dir = Path(dirpath)
        rel = skill_dir.relative_to(base).as_posix() or "."
        sk = skill_dir / "SKILL.md"
        try:
            raw = sk.read_bytes()
        except OSError:
            continue
        text = raw.decode("utf-8", errors="replace")
        fm = frontmatter(text)
        name = str(fm.get("name") or fm.get("title") or skill_dir.name).strip()[:120]
        desc = str(fm.get("description") or fm.get("summary") or "").strip()[:400]
        slug = re.sub(r"[^a-z0-9]+", "-", rel.lower()).strip("-") or "root"
        sid = f"private.{root['repository']}.{slug}"
        vulns, techs = categorise(f"{rel} {name}", f"{rel} {name} {desc}", fm)
        refs, scripts = [], []
        for f in sorted(filenames):
            if f == "SKILL.md":
                continue
            ext = Path(f).suffix.lower()
            rec = {"path": f, "sha256": sha((skill_dir / f).read_bytes())} if (skill_dir / f).is_file() else {"path": f}
            (refs if ext in REF_EXTS else scripts).append({**rec, "loadable": ext in REF_EXTS})
        ph, ind = triggers(name, desc, rel, vulns, techs)
        # primary (and the dedicated-skill boost) only when a category names the skill ITSELF
        # (its slug/name) — tools, umbrellas and recon skills get primary=None and no boost.
        idhay = f"{slug} {name}".lower()
        id_cats = [v for v in vulns if re.search(VULN[v], idhay)]
        primary = id_cats[0] if id_cats else None
        primary_aliases = CATEGORY_ALIASES.get(primary, []) if primary else []
        needs_review = bool(root.get("quarantine")) or not (name and desc and vulns)
        review_flags = _review_flags(text)
        found.append({
            "id": sid, "name": name, "description": desc,
            "repository": root["repository"], "source_path": rel + "/SKILL.md",
            "abs_dir": str(skill_dir), "remote": root["lock"].get("remote"),
            "commit": root["lock"].get("commit"), "source_sha256": sha(raw),
            "bytes": len(raw), "supporting_refs": refs, "non_loadable_assets": scripts,
            "license": root.get("license"), "provenance": root.get("provenance"),
            "quarantine": bool(root.get("quarantine")),
            "vuln_categories": vulns, "technologies": techs,
            "modes": modes_for(root["repository"], vulns),
            "hosts": [], "triggers": {"phrases": ph, "indicators": ind},
            "primary": primary, "primary_aliases": primary_aliases, "id_cat_count": len(id_cats),
            "negative_triggers": [], "capabilities": [],
            "status": "needs_review" if needs_review else "active",
            "review_flags": review_flags,
            "frontmatter_keys": sorted(fm.keys())[:30],
        })
    return found


# markers suggesting third-party proprietary excerpts / conflicting provenance (flag, do not copy)
_REVIEW_MARKERS = {
    "portswigger-academy": r"portswigger|burp suite academy|web security academy",
    "hackthebox": r"hack the box|hackthebox|\bhtb\b",
    "tryhackme": r"tryhackme",
    "offsec": r"offensive security|oscp|\boffsec\b",
    "others-copyright": r"all rights reserved|©\s*20\d\d|\(c\)\s*20\d\d",
    "report-collection": r"bug ?bounty report|hackerone report|disclosed report #",
}


def _review_flags(text: str) -> list:
    low = text.lower()
    return sorted(k for k, rx in _REVIEW_MARKERS.items() if re.search(rx, low))


def build() -> dict:
    cfg = load_roots()
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import methodology as m
        _, skills, _ = m._load_all()
        host_ids = set(skills)
        host_modes = {sid: set(sk["meta"].get("modes") or []) for sid, sk in skills.items()}
    except Exception:  # noqa: BLE001
        host_ids, host_modes = set(HOST_FALLBACK_IDS()), {}
    all_skills: list[dict] = []
    per_repo: dict = {}
    for root in cfg.get("roots", []):
        got = discover(root)
        hint = [h for h in REPO_HOST_HINT.get(root["repository"], []) if h in host_ids]
        for s in got:
            s["hosts"] = (hint + [h for h in hosts_for(s["vuln_categories"], host_ids) if h not in hint]) \
                if hint else hosts_for(s["vuln_categories"], host_ids)
            if host_modes:  # intersect with host modes, but never EXPAND beyond the repo suggestion
                hm = {mm for h in s["hosts"] for mm in host_modes.get(h, set())}
                s["modes"] = sorted(set(s["modes"]) & hm) or s["modes"]
        per_repo[root["repository"]] = len(got)
        all_skills.extend(got)
    # dedupe by SKILL.md content hash (keep the first, record the rest as duplicates)
    by_hash: dict = {}
    duplicates = []
    for s in all_skills:
        h = s["source_sha256"]
        if h in by_hash:
            duplicates.append({"id": s["id"], "duplicate_of": by_hash[h], "sha256": h})
            s["duplicate_of"] = by_hash[h]
        else:
            by_hash[h] = s["id"]
    seen, idx = set(), []
    for s in all_skills:
        if s["id"] in seen:
            s["id"] = s["id"] + "-" + s["source_sha256"][:6]
        seen.add(s["id"])
        idx.append(s)
    return {"version": INDEX_VERSION, "config": str(CONFIG),
            "skills": idx, "per_repo": per_repo, "duplicates": duplicates}


def HOST_FALLBACK_IDS():  # noqa: N802
    return [FALLBACK_HOST]


def catalog(index: dict) -> dict:
    sk = index["skills"]
    def tally(key):
        out: dict = {}
        for s in sk:
            vals = s.get(key) or []
            vals = vals if isinstance(vals, list) else [vals]
            for v in (vals or ["(none)"]):
                out[v] = out.get(v, 0) + 1
        return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))
    refs = sum(len(s.get("supporting_refs") or []) for s in sk)
    assets = sum(len(s.get("non_loadable_assets") or []) for s in sk)
    return {
        "total_skills": len(sk),
        "by_repository": index["per_repo"],
        "by_vuln_category": tally("vuln_categories"),
        "by_technology": tally("technologies"),
        "by_mode": tally("modes"),
        "by_license": tally("license"),
        "by_status": tally("status"),
        "needs_review": [s["id"] for s in sk if s["status"] == "needs_review"],
        "by_review_flag": tally("review_flags"),
        "flagged_for_review": [s["id"] for s in sk if s.get("review_flags")],
        "quarantined": [s["id"] for s in sk if s.get("quarantine")],
        "duplicates": index["duplicates"],
        "supporting_references": refs,
        "non_loadable_assets": assets,
        "missing_metadata": [s["id"] for s in sk if not s.get("description") or not s.get("vuln_categories")],
    }


def write_catalog_md(cat: dict) -> str:
    L = ["# EngramSec private skill catalog (LOCAL ONLY — not in git)", "",
         f"Total skills: **{cat['total_skills']}**  ·  supporting references: {cat['supporting_references']}"
         f"  ·  non-loadable assets: {cat['non_loadable_assets']}  ·  duplicates: {len(cat['duplicates'])}", ""]
    for title, key in (("By repository", "by_repository"), ("By vulnerability category", "by_vuln_category"),
                       ("By technology", "by_technology"), ("By mode", "by_mode"),
                       ("By licence status", "by_license"), ("By status", "by_status")):
        L.append(f"## {title}")
        for k, v in cat[key].items():
            L.append(f"- {k}: {v}")
        L.append("")
    L.append(f"## Needs manual review ({len(cat['needs_review'])})")
    L += [f"- {i}" for i in cat["needs_review"][:200]]
    return "\n".join(L) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="verify the live index matches disk, build nothing")
    args = ap.parse_args()
    if args.check:
        if not INDEX.exists():
            print("no index; run without --check first")
            return 1
        live = json.loads(INDEX.read_text())
        drift = []
        for s in live.get("skills", []):
            p = Path(s["abs_dir"]) / "SKILL.md"
            if not p.is_file():
                drift.append(f"{s['id']}: source gone ({p})")
            elif sha(p.read_bytes()) != s["source_sha256"]:
                drift.append(f"{s['id']}: source changed since indexing")
        print("drift:", len(drift))
        for d in drift[:20]:
            print("  -", d)
        return 1 if drift else 0
    STATE.mkdir(parents=True, exist_ok=True)
    index = build()
    cat = catalog(index)
    INDEX.write_text(json.dumps(index, indent=1, sort_keys=True))
    CATALOG_JSON.write_text(json.dumps(cat, indent=1, sort_keys=True))
    CATALOG_MD.write_text(write_catalog_md(cat))
    print(f"indexed {cat['total_skills']} skills -> {INDEX}")
    print("by repo:", json.dumps(cat["by_repository"]))
    print("status:", json.dumps(cat["by_status"]), "| needs_review:", len(cat["needs_review"]),
          "| duplicates:", len(cat["duplicates"]))
    print("vuln categories:", len(cat["by_vuln_category"]), "| refs:", cat["supporting_references"],
          "| inert assets:", cat["non_loadable_assets"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
