"""Wordlist Intelligence Manager (EngramSec V2).

Local-first discovery, cataloguing and deterministic selection of wordlists.

* Discovery is read-only and bounded: only the configured roots are walked,
  never the whole filesystem; no root privileges are needed. Default roots:
  /usr/share/seclists, /usr/share/wordlists, /usr/share/wordlists/seclists,
  /usr/share/dirb/wordlists, /usr/share/dirbuster/wordlists, the bundled
  ``wordlists/`` directory, PENTEST_MCP_WORDLIST_ROOTS (os.pathsep-separated)
  and roots the operator added explicitly (wordlist_catalog action=add_root).
* Symlinks are never followed out of the configured roots: a file or directory
  whose resolved path leaves every root is skipped with reason
  ``symlink_escape`` unless that resolved location is itself a configured root.
  Overlapping roots are deduplicated by resolved path.
* Wordlist content is never logged or returned. Counting and hashing stream
  the file; large files are hashed/counted lazily (on selection or show).
* Selection is deterministic: a profile (small | medium | large | api |
  technology:<tech> | custom) plus a purpose (web_content, dns, parameters,
  backup_config, extensions) maps to an ordered list of rules; the first
  usable candidate wins and the result explains why. An explicit wordlist
  (path or ``wl-`` id) always overrides a profile.
* Nothing is downloaded implicitly. ``install_collection`` is an explicit,
  operator-invoked workflow: pinned ref, operator-supplied SHA-256, temporary
  download, verification, atomic move, never overwrites an existing directory.

Selecting a wordlist never authorizes anything: the tools that use it still
pass the central scope, rate and execution policy.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

ROOT = Path(__file__).resolve().parent
BUNDLED_DIR = ROOT / "wordlists"
DEFAULT_ROOTS = [
    "/usr/share/seclists",
    "/usr/share/wordlists",
    "/usr/share/wordlists/seclists",
    "/usr/share/dirb/wordlists",
    "/usr/share/dirbuster/wordlists",
]
CATALOG_VERSION = 1
WORDLIST_EXTS = {"", ".txt", ".lst", ".dic", ".list", ".fuzz", ".wordlist"}
MAX_DEPTH = 10
MAX_FILES = 60000
EAGER_BYTES = 8 * 1024 * 1024        # hash/count eagerly up to this size
MAX_SELECT_BYTES = 4 * 1024 ** 3     # refuse to use larger files
MAX_LINE = 2048                      # longer lines are not usable entries
SNIFF_BYTES = 65536

# collection metadata keyed by the first path component under a root (or the root name)
KNOWN_COLLECTIONS = {
    "seclists": {"source": "SecLists (danielmiessler/SecLists)", "license": "MIT",
                 "url": "https://github.com/danielmiessler/SecLists"},
    "dirb": {"source": "DIRB wordlists", "license": "GPL-2.0-only (DIRB package)",
             "url": "https://dirb.sourceforge.net/"},
    "dirbuster": {"source": "OWASP DirBuster lists", "license": "CC-BY-SA-3.0 (per file headers)",
                  "url": "https://wiki.owasp.org/index.php/Category:OWASP_DirBuster_Project"},
    "amass": {"source": "OWASP Amass wordlists", "license": "Apache-2.0 (Amass package)",
              "url": "https://github.com/owasp-amass/amass"},
    "bundled": {"source": "EngramSec bundled fallback", "license": "LicenseRef-EngramSec (PolyForm Shield 1.0.0)",
                "url": None},
}

# explicit, pinned collections for the OPTIONAL install workflow. `ref` and
# `sha256` must be supplied by the operator (verified out of band): nothing is
# trusted implicitly and nothing is fetched unless install_collection() is called.
COLLECTIONS = {
    "seclists": {"archive_url": "https://codeload.github.com/danielmiessler/SecLists/tar.gz/{ref}",
                 "license": "MIT", "source": "https://github.com/danielmiessler/SecLists",
                 "approx_size": "~1.2 GB unpacked"},
}

PURPOSES = ("web_content", "dns", "parameters", "backup_config", "extensions", "api", "technology",
            "fuzzing_payloads", "credentials", "misc")
PROFILES = ("default", "small", "medium", "large", "api", "technology", "custom")

TECH_TAGS = {
    "php": r"php", "wordpress": r"wordpress|\bwp[-_]|wp-", "java": r"java|jsp|tomcat|spring|struts|jboss",
    "python": r"python|django|flask", "aspnet": r"asp\.?net|aspx|\basp\b|iis", "ruby": r"ruby|rails",
    "nodejs": r"node|express", "drupal": r"drupal", "joomla": r"joomla", "coldfusion": r"coldfusion|cfm",
    "apache": r"apache", "nginx": r"nginx", "laravel": r"laravel", "graphql": r"graphql",
}

# ordered selection rules: (profile, purpose) -> candidate relative paths, matched
# against "<collection>/<relative path>" case-insensitively. First usable wins.
RULES: dict[tuple, list[str]] = {
    ("default", "web_content"): ["bundled/web-small.txt"],  # after V1_DEFAULT_PATHS (exact, below)
    ("small", "web_content"): [
        "seclists/Discovery/Web-Content/common.txt", "wordlists/dirb/common.txt", "dirb/common.txt",
        "bundled/web-small.txt"],
    ("medium", "web_content"): [
        "seclists/Discovery/Web-Content/raft-medium-directories.txt",
        "seclists/Discovery/Web-Content/directory-list-2.3-small.txt",
        "wordlists/dirbuster/directory-list-2.3-small.txt", "dirbuster/directory-list-2.3-small.txt",
        "wordlists/dirb/big.txt", "dirb/big.txt"],
    ("large", "web_content"): [
        "seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
        "seclists/Discovery/Web-Content/raft-large-directories.txt",
        "wordlists/dirbuster/directory-list-2.3-medium.txt", "dirbuster/directory-list-2.3-medium.txt"],
    ("api", "web_content"): [
        "seclists/Discovery/Web-Content/api/api-endpoints.txt",
        "seclists/Discovery/Web-Content/common-api-endpoints-mazen160.txt",
        "seclists/Discovery/Web-Content/api/objects.txt", "bundled/api-small.txt"],
    ("small", "dns"): ["seclists/Discovery/DNS/subdomains-top1million-5000.txt", "bundled/vhosts-small.txt"],
    ("medium", "dns"): ["seclists/Discovery/DNS/subdomains-top1million-20000.txt",
                        "seclists/Discovery/DNS/subdomains-top1million-5000.txt"],
    ("large", "dns"): ["seclists/Discovery/DNS/subdomains-top1million-110000.txt"],
    ("default", "dns"): ["bundled/vhosts-small.txt"],
    ("small", "parameters"): ["seclists/Discovery/Web-Content/burp-parameter-names.txt",
                              "bundled/params-small.txt"],
    ("default", "parameters"): ["seclists/Discovery/Web-Content/burp-parameter-names.txt",
                                "bundled/params-small.txt"],
    ("small", "backup_config"): ["seclists/Discovery/Web-Content/Common-DB-Backups.txt",
                                 "seclists/Discovery/Web-Content/quickhits.txt"],
    ("small", "extensions"): ["seclists/Discovery/Web-Content/web-extensions.txt"],
    ("technology:wordpress", "web_content"): ["seclists/Discovery/Web-Content/CMS/wordpress.fuzz.txt"],
    ("technology:java", "web_content"): ["seclists/Discovery/Web-Content/JavaServlets-Common.fuzz.txt"],
    ("technology:python", "web_content"): ["seclists/Discovery/Web-Content/CMS/Django.txt"],
    ("technology:drupal", "web_content"): ["seclists/Discovery/Web-Content/CMS/Drupal.txt"],
    ("technology:coldfusion", "web_content"): ["seclists/Discovery/Web-Content/CMS/ColdFusion.fuzz.txt"],
    ("technology:graphql", "web_content"): ["seclists/Discovery/Web-Content/graphql.txt"],
    ("technology:php", "web_content"): ["seclists/Discovery/Web-Content/Common-PHP-Filenames.txt",
                                        "seclists/Discovery/Web-Content/File-Extensions-Universal-SVNDigger-Project/cat/Language/php.txt"],
}
# v1.0.1 behaviour preserved: with no wordlist and no profile, web content
# discovery uses exactly these absolute paths in this order, then the bundled list.
V1_DEFAULT_PATHS = [
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
]
# size bands (usable entries) used when no explicit rule matched
BANDS = {"small": (1, 5000), "medium": (1, 60000), "large": (1, 10 ** 9), "default": (1, 60000),
         "api": (1, 60000), "technology": (20, 60000)}
# purposes a profile may NEVER select (catalogued, but not offered)
NEVER_SELECT = {"credentials", "fuzzing_payloads"}

# ---- private local wordlist roots (operator-only; never committed / shipped) ----
PRIVATE_WL_CONFIG = Path(os.environ.get("ENGRAMSEC_PRIVATE_WORDLIST_CONFIG")
                         or os.path.expanduser("~/.config/engramsec/private-wordlist-roots.yaml"))
PRIVATE_WL_INDEX = Path(os.environ.get("ENGRAMSEC_PRIVATE_WORDLIST_INDEX")
                        or os.path.expanduser("~/.local/share/engramsec/private-wordlist-index.json"))
# vuln/phase category (from the private skill resolver) -> wordlist purposes to recommend
CATEGORY_WORDLISTS = {
    "recon": ["dns"], "tls-network": ["dns"], "shadow-api": ["api", "web_content"],
    "graphql": ["api"], "grpc": ["api"], "websocket": ["api"],
    "idor": ["parameters", "api"], "access-control": ["parameters", "web_content"],
    "auth": ["parameters"], "business-logic": ["parameters"],
    "source-leak": ["backup_config", "web_content"], "path-traversal": ["web_content", "backup_config"],
    "file-upload": ["extensions"], "cicd": ["web_content"], "cloud-misconfig": ["web_content"],
}


def _private_wl_roots() -> list[dict]:
    """Roots declared in ~/.config/engramsec/private-wordlist-roots.yaml, with provenance. Empty if absent."""
    if not PRIVATE_WL_CONFIG.exists():
        return []
    try:
        import yaml
        cfg = yaml.safe_load(PRIVATE_WL_CONFIG.read_text()) or {}
    except Exception:  # noqa: BLE001
        return []
    out = []
    for r in cfg.get("roots", []):
        if r.get("path"):
            out.append({"path": os.path.expanduser(r["path"]),
                        "repository": r.get("repository"), "license": r.get("license"),
                        "provenance": r.get("provenance"), "commit": r.get("commit")})
    return out


class WordlistError(RuntimeError):
    pass


# ====================================================================== storage


def _state_dir() -> Path:
    import session as sessionmod
    d = sessionmod.SESSIONS_DIR / "_wordlists"
    d.mkdir(parents=True, exist_ok=True)
    return d


@contextmanager
def _locked(name: str, write: bool = True):
    d = _state_dir()
    lock = open(d / f"{name}.lock", "w")
    path = d / f"{name}.json"
    try:
        fcntl.flock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        try:
            data = json.loads(path.read_text()) if path.exists() else {}
        except (json.JSONDecodeError, OSError):
            data = {}
        yield data
        if write:
            tmp = path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, indent=1, sort_keys=True))
            tmp.replace(path)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


# ====================================================================== roots


def configured_roots() -> list[dict]:
    """Roots in priority order. `explicit` roots were added by the operator
    (or via env) and may also legitimise symlink targets inside them."""
    out, seen = [], set()

    def add(p: str, origin: str, label: Optional[str] = None, meta: Optional[dict] = None):
        try:
            raw = Path(p).expanduser()
        except RuntimeError:
            return
        key = str(raw)
        if key in seen:
            return
        seen.add(key)
        out.append({"path": key, "origin": origin, "label": label or raw.name.lower(),
                    "explicit": origin != "default", **{k: v for k, v in (meta or {}).items() if v is not None}})

    add(str(BUNDLED_DIR), "bundled", "bundled")
    for p in DEFAULT_ROOTS:
        add(p, "default")
    for p in (os.environ.get("PENTEST_MCP_WORDLIST_ROOTS") or "").split(os.pathsep):
        if p.strip():
            add(p.strip(), "env")
    with _locked("roots", write=False) as d:
        for p in d.get("roots", []):
            add(p, "operator")
    for pr in _private_wl_roots():
        add(pr["path"], "private", meta={k: pr.get(k) for k in ("repository", "license", "provenance", "commit")})
    for r in out:
        rp = Path(r["path"])
        r["exists"] = rp.is_dir()
        try:
            r["resolved"] = str(rp.resolve()) if r["exists"] else None
        except OSError:
            r["resolved"] = None
        r["readable"] = bool(r["exists"] and os.access(rp, os.R_OK | os.X_OK))
    return out


def add_root(path: str) -> dict:
    p = Path(path).expanduser()
    if not p.is_absolute():
        return {"status": "error", "message": "root must be an absolute path"}
    if not p.is_dir():
        return {"status": "error", "message": f"{p} is not a directory"}
    if str(p.resolve()) == "/":
        return {"status": "error", "message": "the filesystem root cannot be a wordlist root"}
    with _locked("roots") as d:
        roots = d.setdefault("roots", [])
        if str(p) not in roots:
            roots.append(str(p))
    return {"status": "ok", "added": str(p), "note": "run wordlist_catalog(action='refresh') to index it"}


def remove_root(path: str) -> dict:
    with _locked("roots") as d:
        roots = d.setdefault("roots", [])
        if path not in roots:
            return {"status": "error", "message": f"{path} is not an operator-added root"}
        roots.remove(path)
    return {"status": "ok", "removed": path}


# ====================================================================== inspection


def iter_entries(path: str | Path) -> Iterator[str]:
    """Stream usable entries: stripped, non-blank, not '#' comments, no NUL,
    bounded length. Never loads the whole file."""
    with open(path, "rb") as fh:
        for raw in fh:
            if b"\x00" in raw:
                continue
            ln = raw.decode("utf-8", errors="replace").strip()
            if not ln or ln.startswith("#") or len(ln) > MAX_LINE:
                continue
            yield ln


def _sniff(p: Path) -> dict:
    with open(p, "rb") as fh:
        head = fh.read(SNIFF_BYTES)
    if b"\x00" in head:
        return {"format": "binary", "encoding": None}
    try:
        head.decode("utf-8")
        enc = "ascii" if head.isascii() else "utf-8"
    except UnicodeDecodeError as e:
        # a multi-byte sequence cut at the sniff boundary is still utf-8
        enc = "utf-8" if e.start >= len(head) - 4 else "non-utf8"
    lic = None
    for ln in head.decode("utf-8", errors="replace").splitlines()[:15]:
        if ln.startswith("#") and re.search(r"(?i)licen[cs]e|copyright|creative commons", ln):
            lic = ln.lstrip("# ").strip()[:160]
            break
    crlf = b"\r\n" in head
    return {"format": "text", "encoding": enc, "line_endings": "crlf" if crlf else "lf", "license_hint": lic}


def deep_inspect(path: str | Path) -> dict:
    """Streaming SHA-256 + usable-entry count + comment/blank counts."""
    h = hashlib.sha256()
    entries = comments = blanks = overlong = nul = untrimmed = 0
    with open(path, "rb") as fh:
        for raw in fh:
            h.update(raw)
            if b"\x00" in raw:
                nul += 1
                continue
            s = raw.strip()
            if s and raw.rstrip(b"\n") != s:  # CR or surrounding whitespace
                untrimmed += 1
            if not s:
                blanks += 1
            elif s.startswith(b"#"):
                comments += 1
            elif len(s) > MAX_LINE:
                overlong += 1
            else:
                entries += 1
    return {"sha256": h.hexdigest(), "entries": entries, "comments": comments, "blank": blanks,
            "overlong": overlong, "nul_lines": nul, "untrimmed": untrimmed,
            "clean": not (comments or blanks or overlong or nul or untrimmed)}


def wordlist_id(resolved: str) -> str:
    return "wl-" + hashlib.sha256(resolved.encode()).hexdigest()[:12]


def classify(rel: str) -> dict:
    """Purpose classification from the path (deterministic, explainable)."""
    low = rel.lower().replace("\\", "/")
    name = low.rsplit("/", 1)[-1]
    rules = [
        ("credentials", 0.95, r"/passwords?/|/usernames?/|rockyou|john\.lst|fasttrack|darkweb|leaked|"
                              r"default-creds|/credentials?/|passlist|userlist|"
                              # filename-based naming: passwords-common.txt, usernames_top.txt, creds.txt
                              r"(^|/)(passwords?|usernames?|creds|credentials?)[-_.]"),
        ("fuzzing_payloads", 0.9, r"/fuzzing/|/payloads?/|xss|sqli|sql-injection|lfi|rfi|traversal|"
                                  r"command-injection|ssti|xxe|polyglot|/web-shells?/|/pattern-matching/"),
        ("dns", 0.9, r"/dns/|subdomain|vhost|hostnames?|/vhosts"),
        ("parameters", 0.9, r"param"),
        ("api", 0.85, r"/api/|api[-_]|[-_]api|swagger|openapi|graphql|endpoints"),
        ("backup_config", 0.8, r"backup|\.bak|config|sensitive|dotfiles|quickhits|db-backups|/logins?\.fuzz"),
        ("extensions", 0.8, r"extension|/ext[-_]|web-extensions"),
        ("technology", 0.75, r"/cms/|" + "|".join(TECH_TAGS.values())),
        ("web_content", 0.8, r"web-content|/dirb/|/dirbuster/|directory-list|raft-|common\.txt|big\.txt|"
                             r"small\.txt|/discovery/|dirs?[-_]|web-small"),
    ]
    purposes, conf = [], 0.3
    for purpose, c, rx in rules:
        if re.search(rx, low):
            purposes.append(purpose)
            conf = max(conf, c) if len(purposes) == 1 else conf
    if not purposes:
        purposes = ["misc"]
    tags = sorted(t for t, rx in TECH_TAGS.items() if re.search(rx, low))
    kind = "directories" if re.search(r"director|dirs?\b|dirs[-_.]", name) else \
        "files" if re.search(r"files?\b|filenames", name) else None
    return {"purposes": purposes, "primary": purposes[0], "confidence": round(conf, 2), "tech_tags": tags,
            "content_kind": kind}


def _collection(root_label: str, rel: str) -> dict:
    first = rel.split("/", 1)[0].lower()
    for key in (root_label, first):
        if key in KNOWN_COLLECTIONS:
            return {"collection": key, **KNOWN_COLLECTIONS[key]}
    return {"collection": root_label, "source": f"local root {root_label}", "license": "unknown", "url": None}


def _within(p: str, roots: list[str]) -> Optional[str]:
    for r in roots:
        if r and (p == r or p.startswith(r.rstrip("/") + "/")):
            return r
    return None


def _entry(p: Path, root: dict, root_paths: list[str], cached: Optional[dict]) -> dict:
    """Metadata for one candidate file (no content). Reuses cached deep data
    when (resolved path, size, mtime_ns, inode) are unchanged."""
    rel = str(p.relative_to(root["path"]))
    try:
        resolved = str(p.resolve(strict=True))
    except (OSError, RuntimeError):
        return {"path": str(p), "status": "broken_symlink" if p.is_symlink() else "unreadable", "rel": rel}
    if p.is_symlink() and not _within(resolved, root_paths):
        return {"path": str(p), "status": "symlink_escape", "resolved": resolved, "rel": rel}
    st = os.stat(resolved)
    if not stat.S_ISREG(st.st_mode):
        return {"path": str(p), "status": "not_regular", "rel": rel}
    label = root["label"]
    cls = classify(f"{label}/{rel}")
    rec = {"id": wordlist_id(resolved), "path": str(p), "resolved": resolved, "root": root["path"],
           "root_origin": root["origin"], "rel": rel, "match_key": f"{label}/{rel}".lower(),
           "size": st.st_size, "mtime": int(st.st_mtime), "mtime_ns": st.st_mtime_ns, "inode": st.st_ino,
           **_collection(label, rel), **cls}
    if root.get("origin") == "private":  # carry provenance so the private index can record it
        for k in ("repository", "license", "provenance", "commit"):
            if root.get(k) is not None:
                rec[k] = root[k]
    if not os.access(resolved, os.R_OK):
        rec["status"] = "unreadable"
        return rec
    rec["status"] = "ok"
    try:
        rec.update(_sniff(Path(resolved)))
    except OSError as e:
        rec.update({"status": "unreadable", "error": type(e).__name__})
        return rec
    if rec.get("format") == "binary":
        rec["status"] = "binary"
        return rec
    same = cached and all(cached.get(k) == rec[k] for k in ("resolved", "size", "mtime_ns", "inode"))
    if same and cached.get("sha256"):
        for k in ("sha256", "entries", "comments", "blank", "overlong", "nul_lines"):
            rec[k] = cached.get(k)
        rec["deep"] = "cached"
    elif st.st_size <= EAGER_BYTES:
        rec.update(deep_inspect(resolved))
        rec["deep"] = "computed"
    else:
        rec["deep"] = "pending"
    if rec.get("entries") == 0:
        rec["status"] = "empty"
    return rec


def scan(refresh: bool = False) -> dict:
    """(Re)build the catalog. Bounded walk of configured roots only."""
    t0 = time.monotonic()
    roots = configured_roots()
    root_paths = [r["resolved"] for r in roots if r.get("resolved")]
    with _locked("catalog", write=False) as old:
        prev = {e["resolved"]: e for e in (old.get("entries") or []) if e.get("resolved")}
        if old and not refresh and old.get("version") == CATALOG_VERSION and \
                old.get("roots_key") == _roots_key(roots) and \
                time.time() - float(old.get("built_at") or 0) < CATALOG_TTL:
            return old
    entries, skipped, seen = [], [], set()
    files_seen = 0
    for root in roots:
        if not root.get("exists") or not root.get("readable"):
            continue
        rres = root["resolved"]
        # a root that is itself (or lies inside) an earlier root is walked once
        outer = _within(rres, [r["resolved"] for r in roots if r is not root and r.get("resolved")
                               and roots.index(r) < roots.index(root)])
        if outer:
            skipped.append({"path": root["path"], "status": "overlapping_root", "covered_by": outer})
            continue
        for dirpath, dirnames, filenames in os.walk(root["path"], followlinks=False, onerror=lambda e: None):
            depth = len(Path(dirpath).relative_to(root["path"]).parts)
            keep = []
            for dn in sorted(dirnames):
                dp = Path(dirpath) / dn
                if dp.is_symlink():
                    try:
                        tgt = str(dp.resolve(strict=True))
                    except (OSError, RuntimeError):
                        skipped.append({"path": str(dp), "status": "broken_symlink"})
                        continue
                    if not _within(tgt, root_paths):
                        skipped.append({"path": str(dp), "status": "symlink_escape", "resolved": tgt})
                    # in-root targets are walked from their real location
                    continue
                if not dn.startswith(".") and depth < MAX_DEPTH:
                    keep.append(dn)
            dirnames[:] = keep
            for fn in sorted(filenames):
                if fn.startswith(".") or Path(fn).suffix.lower() not in WORDLIST_EXTS:
                    continue
                if files_seen >= MAX_FILES:
                    break
                files_seen += 1
                p = Path(dirpath) / fn
                try:
                    rec = _entry(p, root, root_paths, None)
                    if rec.get("resolved") in prev:
                        rec = _entry(p, root, root_paths, prev[rec["resolved"]])
                except OSError as e:
                    skipped.append({"path": str(p), "status": "error", "error": type(e).__name__})
                    continue
                if rec.get("status") in ("ok", "empty", "binary", "unreadable") and rec.get("resolved"):
                    if rec["resolved"] in seen:
                        continue
                    seen.add(rec["resolved"])
                    entries.append(rec)
                else:
                    skipped.append({k: rec.get(k) for k in ("path", "status", "resolved") if rec.get(k)})
    groups: dict = {}
    for e in entries:  # identical content under different paths (only where the SHA-256 is known)
        if e.get("sha256"):
            groups.setdefault(e["sha256"], []).append(e["id"])
    for e in entries:
        same = [i for i in groups.get(e.get("sha256") or "", []) if i != e["id"]]
        if same:
            e["same_content_as"] = same[:10]
        else:
            e.pop("same_content_as", None)
    cat = {"version": CATALOG_VERSION, "built_at": time.time(), "roots_key": _roots_key(roots),
           "duplicate_groups": sum(1 for v in groups.values() if len(v) > 1),
           "roots": [{k: r[k] for k in ("path", "origin", "exists", "readable", "resolved")} for r in roots],
           "entries": entries, "skipped": skipped[:500], "skipped_total": len(skipped),
           "truncated": files_seen >= MAX_FILES, "seconds": round(time.monotonic() - t0, 2)}
    with _locked("catalog") as d:
        d.clear()
        d.update(cat)
    return cat


def private_wordlist_index(refresh: bool = True) -> dict:
    """Build the catalog and write the PRIVATE subset (origin=private) with provenance + restriction
    flags to ~/.local/share/engramsec/private-wordlist-index.json. Nothing is copied into the repo;
    the index records source paths, hashes, categories and whether a list is restricted (never auto-run)."""
    cat = scan(refresh=refresh)
    priv = [e for e in cat.get("entries", []) if e.get("root_origin") == "private"]
    by_cat: dict = {}
    for e in priv:
        for p in (e.get("purposes") or ["(unclassified)"]):
            by_cat[p] = by_cat.get(p, 0) + 1
    index = {
        "version": CATALOG_VERSION, "built_at": time.time(),
        "total": len(priv),
        "by_category": dict(sorted(by_cat.items(), key=lambda kv: (-kv[1], kv[0]))),
        "restricted": [e["id"] for e in priv if set(e.get("purposes") or []) & NEVER_SELECT],
        "duplicates": [{"id": e["id"], "same_content_as": e["same_content_as"]}
                       for e in priv if e.get("same_content_as")],
        "entries": [{k: e.get(k) for k in (
            "id", "rel", "resolved", "repository", "license", "provenance", "commit",
            "purposes", "purpose", "size", "entries", "sha256", "encoding", "status",
            "same_content_as", "collection")} for e in priv],
    }
    for e in index["entries"]:
        e["restricted"] = bool(set(e.get("purposes") or []) & NEVER_SELECT)
        e["auto_selectable"] = e["status"] == "ok" and not e["restricted"]
    PRIVATE_WL_INDEX.parent.mkdir(parents=True, exist_ok=True)
    PRIVATE_WL_INDEX.write_text(json.dumps(index, indent=1, sort_keys=True))
    return index


def recommend_for_category(category: Optional[str], mode: Optional[str] = None,
                           include_restricted: bool = False, limit: int = 6) -> dict:
    """Map a vuln/recon category (from the private skill resolver) to catalogued wordlists, private
    first. Restricted lists (credentials / payloads) are listed but marked not-auto-selectable and are
    excluded unless include_restricted=True. Returns ids + paths only — never wordlist contents."""
    purposes = CATEGORY_WORDLISTS.get(category or "", ["web_content"])
    cat = scan(refresh=False)
    recs = []
    for e in cat.get("entries", []):
        if e.get("status") != "ok":
            continue
        ps = set(e.get("purposes") or [])
        if not (ps & set(purposes)):
            continue
        restricted = bool(ps & NEVER_SELECT)
        if restricted and not include_restricted:
            continue
        recs.append({"id": e["id"], "rel": e.get("rel"), "path": e.get("resolved"),
                     "purposes": sorted(ps), "entries": e.get("entries"),
                     "private": e.get("root_origin") == "private", "repository": e.get("repository"),
                     "restricted": restricted, "auto_selectable": not restricted})
    recs.sort(key=lambda r: (not r["private"], -(r.get("entries") or 0)))
    return {"status": "ok", "category": category, "purposes": purposes,
            "note": "Pass a chosen path to the scanner/adapter; never load wordlist contents into context. "
                    "Scope and rate limits still apply; restricted lists need explicit authorisation.",
            "recommended": recs[:max(1, int(limit))]}


CATALOG_TTL = 6 * 3600


def _roots_key(roots: list[dict]) -> str:
    """Changes when a root appears/disappears/moves or its top directory changes
    (an installed or removed collection), so the catalog is rebuilt."""
    def mt(r):
        try:
            return Path(r["path"]).stat().st_mtime_ns if r.get("exists") else None
        except OSError:
            return None
    return hashlib.sha256(json.dumps([(r["path"], r.get("resolved"), r.get("exists"), mt(r)) for r in roots])
                          .encode()).hexdigest()[:16]


def _store_entry(rec: dict) -> None:
    with _locked("catalog") as d:
        for i, e in enumerate(d.get("entries") or []):
            if e.get("id") == rec["id"]:
                d["entries"][i] = rec
                return


def _fresh(rec: dict) -> dict:
    """Re-stat a catalog entry; recompute deep data if the file changed."""
    p = Path(rec["resolved"])
    try:
        st = p.stat()
    except OSError:
        return {**rec, "status": "missing"}
    if (st.st_size, st.st_mtime_ns, st.st_ino) != (rec.get("size"), rec.get("mtime_ns"), rec.get("inode")) \
            or not rec.get("sha256"):
        new = {**rec, "size": st.st_size, "mtime": int(st.st_mtime), "mtime_ns": st.st_mtime_ns,
               "inode": st.st_ino}
        if not os.access(p, os.R_OK):
            return {**new, "status": "unreadable"}
        new.update(_sniff(p))
        if new.get("format") == "binary":
            return {**new, "status": "binary"}
        new.update(deep_inspect(p))
        new["deep"] = "computed"
        new["status"] = "empty" if new["entries"] == 0 else "ok"
        if rec.get("id"):
            _store_entry(new)
        return new
    return rec


# ====================================================================== validation / selection


def inspect_path(path: str) -> dict:
    """Validate an explicit, operator-supplied wordlist path (any location)."""
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = Path.cwd() / p
    if not os.path.lexists(p):
        return {"status": "missing", "path": str(p), "message": f"wordlist {p} does not exist"}
    try:
        resolved = p.resolve(strict=True)
    except (OSError, RuntimeError):
        return {"status": "broken_symlink", "path": str(p), "message": f"{p} is a broken symlink"}
    st = resolved.stat()
    if not stat.S_ISREG(st.st_mode):
        return {"status": "not_regular", "path": str(p), "message": f"{p} is not a regular file"}
    if not os.access(resolved, os.R_OK):
        return {"status": "unreadable", "path": str(p), "message": f"{p} is not readable"}
    if st.st_size > MAX_SELECT_BYTES:
        return {"status": "too_large", "path": str(p), "message": f"{p} exceeds {MAX_SELECT_BYTES} bytes"}
    rec = {"id": wordlist_id(str(resolved)), "path": str(p), "resolved": str(resolved), "rel": p.name,
           "size": st.st_size, "mtime": int(st.st_mtime), "mtime_ns": st.st_mtime_ns, "inode": st.st_ino,
           "collection": "explicit", "source": "operator-supplied path", "license": "unknown",
           "symlink": p.is_symlink(), **classify(str(p))}
    rec.update(_sniff(resolved))
    if rec["format"] == "binary":
        return {**rec, "status": "binary", "message": f"{p} looks binary (NUL bytes) — not a wordlist"}
    rec.update(deep_inspect(resolved))
    if rec["entries"] == 0:
        return {**rec, "status": "empty", "message": f"{p} has no usable entries (only blanks/comments)"}
    rec["status"] = "ok"
    return rec


def get(wid: str) -> Optional[dict]:
    with _locked("catalog", write=False) as d:
        for e in d.get("entries") or []:
            if e.get("id") == wid:
                return e
    return None


def _band_ok(rec: dict, profile: str) -> bool:
    lo, hi = BANDS.get(profile, (1, 10 ** 9))
    n = rec.get("entries")
    if n is None:  # pending deep data: estimate ~12 bytes/entry
        n = rec["size"] // 12
    return lo <= n <= hi


def resolve(wordlist: Optional[str] = None, profile: Optional[str] = None, purpose: str = "web_content",
            tech: Optional[str] = None) -> dict:
    """Pick one wordlist. Explicit `wordlist` (path or wl- id) > profile rules >
    classification/size-band fallback. Returns a selection record with `why`,
    or status != ok with a reason (never raises for user errors)."""
    if wordlist:
        if str(wordlist).startswith("wl-"):
            rec = get(str(wordlist))
            if rec is None:
                scan()
                rec = get(str(wordlist))
            if rec is None:
                return {"status": "unknown_id", "message": f"no catalogued wordlist {wordlist}"}
            rec = _fresh(rec)
            if rec.get("status") != "ok":
                return {"status": rec.get("status"), "message": f"{wordlist} is {rec.get('status')}"}
            src = "explicit id"
        else:
            rec = inspect_path(str(wordlist))
            if rec["status"] != "ok":
                return rec
            src = "explicit path"
        warn = []
        if rec.get("primary") in NEVER_SELECT:
            warn.append(f"explicit wordlist classified as {rec['primary']}; EngramSec never uses wordlists "
                        "for credential attacks — it is only used as the operator's content-discovery list")
        return _selection(rec, profile or "custom", purpose, [f"{src} override by the operator"], warn)
    profile = (profile or "default").lower()
    if profile.startswith("technology:"):
        profile, tech = "technology", profile.split(":", 1)[1]
    if profile not in PROFILES:
        return {"status": "error", "message": f"profile must be one of {list(PROFILES)} or technology:<tech>"}
    if profile == "custom":
        return {"status": "error", "message": "profile 'custom' needs an explicit wordlist (path or wl- id)"}
    if purpose in NEVER_SELECT:
        return {"status": "refused", "message": f"purpose {purpose!r} is never selected by EngramSec "
                                                "(credential attacks / payload fuzzing are unsupported)"}
    why: list[str] = []
    if profile == "default" and purpose == "web_content":
        for vp in V1_DEFAULT_PATHS:
            if Path(vp).exists():
                rec = inspect_path(vp)
                if rec.get("status") == "ok":
                    return _selection(rec, profile, purpose, [f"v1.0.1 default order: first existing of "
                                                              f"{len(V1_DEFAULT_PATHS)} standard paths ({vp})"])
                why.append(f"{vp} present but {rec.get('status')}")
    cat = scan()
    entries = [e for e in cat.get("entries", []) if e.get("status") in ("ok",)]
    # 1) explicit rule order
    rule_key = (f"technology:{(tech or '').lower()}", purpose) if profile == "technology" else (profile, purpose)
    for pat in RULES.get(rule_key, []):
        for e in entries:
            if e["match_key"] == pat.lower() or e["match_key"].endswith("/" + pat.lower()):
                e2 = _fresh(e)
                if e2.get("status") == "ok":
                    return _selection(e2, rule_key[0], purpose, [f"rule {rule_key[0]}/{purpose}: preferred list {pat}"])
                why.append(f"{pat} present but {e2.get('status')}")
    # 2) technology tag match
    if profile == "technology":
        if not tech or tech.lower() not in TECH_TAGS:
            return {"status": "error", "message": f"technology profile needs one of {sorted(TECH_TAGS)}"}
        cands = [e for e in entries if tech.lower() in e.get("tech_tags", [])
                 and not set(e["purposes"]) & NEVER_SELECT and _band_ok(e, "technology")]
        cands.sort(key=lambda e: (-(e.get("confidence") or 0), -(e.get("entries") or e["size"] // 12),
                                  e["match_key"]))
        if cands:
            return _selection(_fresh(cands[0]), f"technology:{tech}", purpose,
                              [f"largest catalogued list tagged {tech!r} within the technology size band "
                               f"{BANDS['technology']} (highest classification confidence first)"])
        return {"status": "no_match", "message": f"no catalogued wordlist tagged {tech!r}; pass an explicit "
                                                 "wordlist or add a root", "considered": why}
    # 3) classification + size band fallback (deterministic ordering)
    want = "api" if profile == "api" else purpose
    cands = [e for e in entries if want in e["purposes"] and not set(e["purposes"]) & NEVER_SELECT
             and _band_ok(e, profile)]
    cands.sort(key=lambda e: (-(e.get("confidence") or 0), -(e.get("entries") or e["size"] // 12)
                              if profile == "large" else (e.get("entries") or e["size"] // 12), e["match_key"]))
    if cands:
        return _selection(_fresh(cands[0]), profile, purpose,
                          why + [f"no preferred list present; classification {want!r} within the "
                                 f"{profile} size band {BANDS.get(profile)}"])
    return {"status": "no_match", "message": f"no usable wordlist for profile={profile} purpose={purpose}",
            "considered": why, "hint": "pass wordlist=<path> or add a root (wordlist_catalog add_root)"}


def _selection(rec: dict, profile: str, purpose: str, why: list, warnings: Optional[list] = None) -> dict:
    if not rec.get("sha256"):
        rec = {**rec, **deep_inspect(rec["resolved"])}
    if rec.get("entries", 0) == 0:
        return {"status": "empty", "message": f"{rec['path']} has no usable entries"}
    out = {"status": "ok", "id": rec["id"], "path": rec["resolved"], "requested_path": rec["path"],
           "sha256": rec["sha256"], "entries": rec["entries"], "size": rec["size"],
           "profile": profile, "purpose": purpose, "collection": rec.get("collection"),
           "license": rec.get("license"), "classification": rec.get("primary"),
           "confidence": rec.get("confidence"), "why": why}
    if warnings:
        out["warnings"] = warnings
    return out


def selection_meta(sel: dict) -> dict:
    """Compact identity recorded in execution metadata / cache keys."""
    return {k: sel.get(k) for k in ("id", "path", "sha256", "entries", "profile", "purpose", "collection")}


def write_sanitized(sel_or_path, dest: Path, max_words: Optional[int] = None) -> int:
    """Stream usable entries into `dest` (comments/blank/NUL/overlong removed,
    CRLF normalised). Returns the entry count written."""
    src = sel_or_path["path"] if isinstance(sel_or_path, dict) else sel_or_path
    n = 0
    with open(dest, "w", encoding="utf-8") as out:
        for ln in iter_entries(src):
            out.write(ln + "\n")
            n += 1
            if max_words and n >= int(max_words):
                break
    return n


# ====================================================================== public API (MCP/CLI)


def catalog(action: str = "list", purpose: Optional[str] = None, query: Optional[str] = None,
            wordlist_id_: Optional[str] = None, path: Optional[str] = None, limit: int = 25,
            offset: int = 0) -> dict:
    if action == "roots":
        return {"status": "ok", "roots": configured_roots()}
    if action == "add_root":
        return add_root(path or "")
    if action == "remove_root":
        return remove_root(path or "")
    if action == "refresh":
        c = scan(refresh=True)
        return {"status": "ok", "entries": len(c["entries"]), "skipped": c["skipped_total"],
                "duplicate_content_groups": c.get("duplicate_groups", 0),
                "truncated": c["truncated"], "seconds": c["seconds"],
                "roots": [{"path": r["path"], "exists": r["exists"]} for r in c["roots"]]}
    if action == "show":
        rec = get(wordlist_id_ or "") if wordlist_id_ else None
        if rec is None and path:
            rec = inspect_path(path)
            return {"status": rec.get("status"), "wordlist": rec}
        if rec is None:
            return {"status": "error", "message": "pass wordlist_id (wl-…) or path"}
        return {"status": "ok", "wordlist": _fresh(rec)}
    if action != "list":
        return {"status": "error", "message": "action must be list|show|refresh|roots|add_root|remove_root"}
    c = scan()
    rows = c.get("entries", [])
    if purpose:
        rows = [e for e in rows if purpose in e.get("purposes", [])]
    if query:
        rows = [e for e in rows if query.lower() in e["match_key"]]
    rows.sort(key=lambda e: e["match_key"])
    page = rows[offset: offset + max(1, min(int(limit), 200))]
    by_purpose: dict = {}
    for e in c.get("entries", []):
        by_purpose[e["primary"]] = by_purpose.get(e["primary"], 0) + 1
    return {"status": "ok", "total": len(rows), "offset": offset, "by_purpose": by_purpose,
            "roots_present": [r["path"] for r in c["roots"] if r["exists"]],
            "wordlists": [{"id": e["id"], "path": e["path"], "purpose": e["primary"], "tags": e.get("tech_tags"),
                           "entries": e.get("entries"), "size": e["size"], "status": e["status"],
                           "collection": e.get("collection"), "confidence": e.get("confidence"),
                           **({"same_content_as": e["same_content_as"][:3]} if e.get("same_content_as") else {})}
                          for e in page],
            "next_offset": offset + len(page) if offset + len(page) < len(rows) else None}


def select(profile: Optional[str] = None, purpose: str = "web_content", tech: Optional[str] = None,
           wordlist: Optional[str] = None) -> dict:
    sel = resolve(wordlist, profile, purpose, tech)
    sel["executed"] = False
    sel["note"] = "Selection only — the scanning tool still applies scope, rate and execution policy."
    return sel


def install_collection(name: str, ref: str, expected_sha256: str, dest_root: str,
                       transport=None, timeout: float = 600.0, max_bytes: int = 2 * 1024 ** 3) -> dict:
    """Explicit, operator-invoked download of a pinned collection archive.

    Refuses without a pinned ref and an operator-supplied SHA-256. Downloads to
    a temporary file inside dest_root's parent, verifies the hash, extracts
    with path-traversal checks into a temporary directory, then atomically
    renames it to dest_root/<name>-<ref>. Never overwrites an existing
    directory and never modifies existing collections."""
    import httpx
    meta = COLLECTIONS.get(name)
    if meta is None:
        return {"status": "error", "message": f"unknown collection {name!r}; known: {sorted(COLLECTIONS)}"}
    if not ref or not re.fullmatch(r"[0-9a-f]{40}|v?\d+(\.\d+)*", ref):
        return {"status": "error", "message": "ref must be a full 40-hex commit or a version tag (pinned)"}
    if not expected_sha256 or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256.lower()):
        return {"status": "error", "message": "expected_sha256 (64 hex) is required — obtain it out of band"}
    root = Path(dest_root).expanduser()
    if not root.is_absolute() or not root.is_dir():
        return {"status": "error", "message": f"dest_root {root} must be an existing absolute directory"}
    final = root / f"{name}-{ref}"
    if os.path.lexists(final):
        return {"status": "exists", "message": f"{final} already exists — never overwritten", "path": str(final)}
    url = meta["archive_url"].format(ref=ref)
    tmpdir = Path(tempfile.mkdtemp(prefix=f".{name}-", dir=root))
    try:
        archive = tmpdir / "archive.tar.gz"
        h = hashlib.sha256()
        size = 0
        with httpx.Client(transport=transport, timeout=timeout, follow_redirects=True) as client:
            with client.stream("GET", url) as resp:
                if resp.status_code != 200:
                    return {"status": "error", "message": f"download failed: HTTP {resp.status_code}"}
                with open(archive, "wb") as fh:
                    for chunk in resp.iter_bytes():
                        size += len(chunk)
                        if size > max_bytes:
                            return {"status": "error", "message": f"archive exceeds {max_bytes} bytes"}
                        h.update(chunk)
                        fh.write(chunk)
        if h.hexdigest() != expected_sha256.lower():
            return {"status": "checksum_mismatch", "message": "SHA-256 mismatch — nothing installed",
                    "got": h.hexdigest()}
        stage = tmpdir / "stage"
        stage.mkdir()
        with tarfile.open(archive, "r:gz") as tf:
            for m in tf.getmembers():
                target = (stage / m.name).resolve()
                if not str(target).startswith(str(stage.resolve()) + os.sep) or m.issym() or m.islnk() \
                        or m.isdev():
                    return {"status": "error", "message": f"unsafe archive member {m.name!r} — refused"}
            tf.extractall(stage, filter="data")
        tops = [p for p in stage.iterdir()]
        src = tops[0] if len(tops) == 1 and tops[0].is_dir() else stage
        (src / ".engramsec-collection.json").write_text(json.dumps(
            {"name": name, "ref": ref, "sha256": expected_sha256.lower(), "url": url, "license": meta["license"],
             "source": meta["source"], "installed_at": time.time()}, indent=1))
        os.rename(src, final)  # atomic within one filesystem; fails if final appeared meanwhile
        return {"status": "ok", "path": str(final), "sha256": expected_sha256.lower(), "bytes": size,
                "license": meta["license"],
                "next": f"wordlist_catalog(action='add_root', path='{final}') then action='refresh'"}
    except (httpx.HTTPError, OSError, tarfile.TarError) as e:
        return {"status": "error", "message": f"install failed: {type(e).__name__}: {str(e)[:200]}"}
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
