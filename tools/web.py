"""Web recon wrappers: directory/file/extension discovery (ffuf/feroxbuster/
gobuster/dirsearch, P6-normalized), raw ffuf fuzzing, http probing and
nikto/whatweb scanning. P6 attack-surface tools live in tools/web_surface.py
and share tools/webcore.py."""
from __future__ import annotations

import json
import re
import shlex
import shutil
import uuid
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin

import evidence
import inventory
import ratelimit
import trace as tracemod
from tools import webcore
from dependency_manager import DependencyManager, ToolResolution
from tools.runner import log_dependency_event, run_command


def _final(tool: str, target: str, args: dict, out: dict, attach_to, observe, parent_run_id) -> dict:
    """Shared tail for the web tools: capture evidence/findings (P4) and record
    the execution trace (P5) exactly once, including denied/unavailable results."""
    return tracemod.finalize_tool(tool, target, args, out, attach_to=attach_to,
                                  observe=observe, parent_run_id=parent_run_id)

depman = DependencyManager()

_COMMON_WORDLISTS = [
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
]


def _default_wordlist() -> Optional[str]:
    for path in _COMMON_WORDLISTS:
        if Path(path).exists():
            return path
    return None


# ---- web_dir_scan (P6: ffuf / feroxbuster / gobuster, normalized + analysed) ----

_DIR_TOOL_ORDER = ["ffuf", "feroxbuster", "gobuster", "dirsearch"]
_DEFAULT_FILE_EXTS = "php,html,txt,bak,old,zip"
_DEFAULT_EXT_PROBE = ("php,php5,phtml,asp,aspx,jsp,do,action,cgi,pl,py,rb,html,htm,shtml,"
                      "txt,json,xml,bak,old,orig,swp,zip,tar.gz,sql,conf,config,ini,log")
_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(/\.git|/\.svn|/\.hg|/\.env|\.ds_store|/\.htpasswd|/\.htaccess|backup|\.bak$|\.old$|\.orig$|"
    r"\.swp$|~$|\.sql$|\.zip$|\.tar|\.gz$|\.7z$|\.rar$|config|/admin|phpinfo|server-status|"
    r"server-info|/wp-admin|/swagger|/api-docs|openapi|graphql|/actuator|/debug|/console|\.log$|/dump)")
_BUNDLED_WORDLIST = Path(__file__).resolve().parent.parent / "wordlists" / "web-small.txt"


def _pick_dir_tool(requested: str) -> tuple[Optional[str], list[str]]:
    """Return (tool, notes). An explicitly requested but missing tool is
    reported (with install hint) and the next available one is used."""
    notes = []
    order = list(_DIR_TOOL_ORDER)
    if requested and requested != "auto":
        if requested not in order:
            return None, [f"unsupported dir-scan tool {requested!r}; choose one of {order}"]
        order.remove(requested)
        order.insert(0, requested)
    for i, t in enumerate(order):
        if depman.is_available(t):
            log_dependency_event(t, "already-available", f"{t} found on PATH")
            return t, notes
        res = depman.resolve(t, attempt_install=False)
        if i == 0 or t == requested:
            notes.append(f"{t} not installed" + (f" (install: {res.install_hint})" if res.install_hint else ""))
    return None, notes


def _derived_wordlist(base_wl: Optional[str], mode: str, extensions: str, base_name: str,
                      max_words: Optional[int], workdir: Path) -> tuple[Optional[str], int]:
    """dir: wordlist as-is (optionally capped). file: word x extension only.
    ext: <base_name>.<ext> for extension discovery. Returns (path, size)."""
    exts = [e.strip().lstrip(".") for e in (extensions or "").split(",") if e.strip()]
    if mode == "ext":
        names = [b.strip() for b in (base_name or "index").split(",") if b.strip()]
        exts = exts or _DEFAULT_EXT_PROBE.split(",")
        words = [f"{n}.{e}" for n in names for e in exts]
        out = workdir / "ext-wordlist.txt"
        out.write_text("\n".join(words) + "\n")
        return str(out), len(words)
    if not base_wl:
        return None, 0
    import wordlist_manager as wlm
    # blank lines and '#' comments are never entries: a comment sent as a path
    # is cut at the fragment and requests '/', and extensions would be appended
    # to it (seen in the Step 7 real session). V2: streamed (huge lists are
    # never loaded into memory); NUL and over-long lines are dropped too.
    if mode == "file":
        exts = exts or _DEFAULT_FILE_EXTS.split(",")
        out = workdir / "file-wordlist.txt"
        n = 0
        with open(out, "w", encoding="utf-8") as fh:
            for i, w in enumerate(wlm.iter_entries(base_wl)):
                if max_words and i >= int(max_words):
                    break
                if "." in w:
                    continue
                for e in exts:
                    fh.write(f"{w}.{e}\n")
                    n += 1
        return str(out), n
    if not max_words:
        info = wlm.deep_inspect(base_wl)  # streamed; a clean list is used as-is (v1 contract, no copy)
        if info["clean"]:
            return base_wl, info["entries"]
    out = workdir / "dir-wordlist.txt"
    n = wlm.write_sanitized(base_wl, out, max_words)
    return str(out), n


def _filter_wordlist_by_scope(wl_path: str, base_url: str, extensions: str, mode: str,
                              work: Path) -> tuple[str, int, int]:
    """Keep only words whose resulting URLs (incl. appended extensions) are
    authorized by the central policy. Words with dot-segments are dropped."""
    exts = [e.strip().lstrip(".") for e in (extensions or "").split(",") if e.strip()] if mode == "dir" else []
    base = base_url if base_url.endswith("/") else base_url + "/"
    cfg = webcore.get_config()
    kept, dropped = [], 0
    for ln in Path(wl_path).read_text(errors="replace").splitlines():
        w = ln.strip()
        if not w or w.startswith("#"):
            continue
        if ".." in w or "%2e" in w.lower() or "\\" in w:
            dropped += 1
            continue
        urls = [base + w.lstrip("/")] + [base + w.lstrip("/") + "." + e for e in exts]
        if all(cfg.scope_check(u).allowed for u in urls):
            kept.append(w)
        else:
            dropped += 1
    out = work / "scope-filtered-wordlist.txt"
    out.write_text("\n".join(kept) + "\n")
    return str(out), len(kept), dropped


def _build_scan_cmd(tool: str, url: str, wl: str, mode: str, extensions: str, outfile: str,
                    threads: int, match_codes: Optional[str], filter_codes: Optional[str],
                    filter_sizes: Optional[str], filter_words: Optional[str], filter_lines: Optional[str],
                    recursion_depth: int, auto_calibrate: bool, req_timeout: int,
                    rate: Optional[float] = "config") -> list[str]:
    exts = ",".join(e.strip().lstrip(".") for e in (extensions or "").split(",") if e.strip()) \
        if mode == "dir" else ""
    base = url if url.endswith("/") else url + "/"
    if tool == "ffuf":
        # -json: one JSON record per result on stdout. ffuf 2.1.0's -o JSON file can lose a
        # result when worker threads report concurrently (unsynchronised result list); the
        # stdout stream is written per result and is merged in by _parse_scan_output.
        cmd = ["ffuf", "-u", base + "FUZZ", "-w", wl, "-ic", "-of", "json", "-o", outfile,
               "-noninteractive", "-s", "-json", "-timeout", str(req_timeout),
               *webcore.rate_flags("ffuf", threads, rate)]
        if exts:
            cmd += ["-e", ",".join("." + e for e in exts.split(","))]
        cmd += ["-mc", match_codes or "200-299,301,302,307,401,403,405,500"]
        for flag, val in (("-fc", filter_codes), ("-fs", filter_sizes), ("-fw", filter_words),
                          ("-fl", filter_lines)):
            if val:
                cmd += [flag, str(val)]
        if auto_calibrate:
            cmd.append("-ac")
        if recursion_depth:
            cmd += ["-recursion", "-recursion-depth", str(recursion_depth)]
        return cmd
    if tool == "feroxbuster":
        cmd = ["feroxbuster", "-u", url, "-w", wl, "--json", "-o", outfile, "--silent", "-k",
               "--dont-extract-links", "--timeout", str(req_timeout),
               *webcore.rate_flags("feroxbuster", threads, rate)]
        cmd += ["-d", str(recursion_depth)] if recursion_depth else ["-n"]
        if exts:  # feroxbuster takes space-separated values: -x php txt
            cmd += ["-x", *exts.split(",")]
        if match_codes:
            cmd += ["-s", *[c for c in match_codes.split(",") if c]]
        for flag, val in (("-C", filter_codes), ("-S", filter_sizes), ("-W", filter_words),
                          ("-N", filter_lines)):
            if val:
                cmd += [flag, *str(val).split(",")]
        # feroxbuster's own wildcard filtering is on by default; our native
        # baseline below handles soft-404 uniformly for every tool.
        return cmd
    if tool == "gobuster":
        cmd = ["gobuster", "dir", "-u", url, "-w", wl, "-q", "-o", outfile, "-k", "--no-error",
               "--no-progress", "--timeout", f"{req_timeout}s", *webcore.rate_flags("gobuster", threads, rate)]
        if exts:
            cmd += ["-x", exts]
        if match_codes:
            cmd += ["-s", match_codes, "-b", ""]
        else:
            cmd += ["-b", filter_codes or "404"]
        if filter_sizes:
            cmd += ["--exclude-length", str(filter_sizes)]
        return cmd
    # dirsearch (best effort)
    cmd = ["dirsearch", "-u", url, "-w", wl, "--format", "json", "-o", outfile, "-q",
           *webcore.rate_flags("dirsearch", threads, rate)]
    if exts:  # -f: append extensions to every word (dirsearch only expands %EXT% otherwise)
        cmd += ["-e", exts, "-f"]
    if filter_codes:
        cmd += ["-x", filter_codes]
    return cmd


_GOBUSTER_LINE = re.compile(
    r"^(\S+)\s+\(Status:\s*(\d+)\)\s*\[Size:\s*(\d+)\](?:\s*\[-->\s*(\S+)\])?")


def _parse_scan_output(tool: str, outfile: Path, stdout: str, url: str) -> list[dict]:
    """Normalize every tool's output into {url,status,length,words,lines,
    content_type,redirect_location}."""
    text = outfile.read_text(errors="replace") if outfile.exists() else ""
    base = url if url.endswith("/") else url + "/"
    rows: list[dict] = []
    if tool == "ffuf":
        try:
            data = json.loads(text) if text.strip() else {"results": []}
        except ValueError:
            data = {"results": []}
        records = list(data.get("results", []))
        seen = {r.get("url") for r in records}
        for ln in (stdout or "").splitlines():  # per-result -json stream: recovers rows the file lost
            try:
                r = json.loads(ln)
            except ValueError:
                continue
            if isinstance(r, dict) and r.get("url") and r["url"] not in seen:
                seen.add(r["url"])
                records.append(r)
        for r in records:
            rows.append({"url": r.get("url"), "status": r.get("status"), "length": r.get("length"),
                         "words": r.get("words"), "lines": r.get("lines"),
                         "content_type": r.get("content-type") or None,
                         "redirect_location": r.get("redirectlocation") or None})
    elif tool == "feroxbuster":
        for ln in text.splitlines():
            try:
                r = json.loads(ln)
            except ValueError:
                continue
            if r.get("type") != "response":
                continue
            hdrs = {k.lower(): v for k, v in (r.get("headers") or {}).items()}
            rows.append({"url": r.get("url"), "status": r.get("status"), "length": r.get("content_length"),
                         "words": r.get("word_count"), "lines": r.get("line_count"),
                         "content_type": hdrs.get("content-type"),
                         "redirect_location": hdrs.get("location")})
    elif tool == "gobuster":
        for ln in (text or stdout).splitlines():
            m = _GOBUSTER_LINE.match(ln.strip())
            if not m:
                continue
            path = m.group(1)
            rows.append({"url": base + path.lstrip("/"), "status": int(m.group(2)),
                         "length": int(m.group(3)), "words": None, "lines": None,
                         "content_type": None, "redirect_location": m.group(4)})
    else:
        try:
            data = json.loads(text) if text.strip() else {}
        except ValueError:
            data = {}
        for r in data.get("results", []) if isinstance(data, dict) else []:
            rows.append({"url": r.get("url"), "status": r.get("status"),
                         "length": r.get("content-length"), "words": None, "lines": None,
                         "content_type": r.get("content-type"), "redirect_location": r.get("redirect")})
    return [r for r in rows if r.get("url")]


def _length_analysis(rows: list[dict]) -> dict:
    groups: dict = {}
    for r in rows:
        groups.setdefault((r["status"], r["length"]), []).append(r)
    top = sorted(groups.items(), key=lambda kv: -len(kv[1]))[:5]
    wildcard = []
    for (st, ln), members in groups.items():
        if len(members) >= 10 and len(members) >= 0.5 * len(rows):
            wildcard.append({"status": st, "length": ln, "count": len(members)})
    return {"distinct_status_length_groups": len(groups),
            "top_groups": [{"status": k[0], "length": k[1], "count": len(v)} for k, v in top],
            "wildcard_suspected": wildcard}


async def web_dir_scan(
    url: str, wordlist: Optional[str] = None, extensions: str = "", timeout: int = 300,
    attach_to: Optional[str] = None, observe: bool = True, parent_run_id: Optional[str] = None,
    tool: str = "auto", mode: str = "dir", match_codes: Optional[str] = None,
    filter_codes: Optional[str] = None, filter_sizes: Optional[str] = None,
    filter_words: Optional[str] = None, filter_lines: Optional[str] = None,
    threads: Optional[int] = None, recursion_depth: int = 0, auto_calibrate: bool = True,
    base_name: str = "index", max_words: Optional[int] = None, force: bool = False,
    max_results: int = 25, wordlist_profile: Optional[str] = None,
) -> dict:
    """Directory / file / extension discovery with ffuf (preferred),
    feroxbuster, gobuster or dirsearch.

    mode: 'dir' (wordlist [+extensions]), 'file' (word x extension only),
    'ext' (extension discovery: <base_name>.<ext>). Response filtering via
    match/filter codes, sizes, words, lines; a native random-path baseline
    removes soft-404 noise; results get status-code and content-length analysis
    (wildcard detection). Full raw tool output is stored as immutable evidence;
    the return value is a concise summary with artifact references."""
    args = {"wordlist": wordlist, "extensions": extensions, "tool": tool, "mode": mode,
            "match_codes": match_codes, "filter_codes": filter_codes, "filter_sizes": filter_sizes,
            "filter_words": filter_words, "filter_lines": filter_lines,
            "recursion_depth": recursion_depth, "base_name": base_name if mode == "ext" else None,
            "max_words": max_words}
    if mode not in ("dir", "file", "ext"):
        return {"status": "error", "message": "mode must be one of dir|file|ext"}
    nurl = webcore.normalize_url(url) or url
    reason = await webcore.full_gate(nurl)
    if reason:
        return webcore.denied("web_dir_scan", nurl, args, reason, parent_run_id)

    # V2 Wordlist Manager: resolve BEFORE the cache key so the key carries the
    # resolved list's identity (path + SHA-256 via scan_cache) — a changed or
    # newly installed default list invalidates earlier cached results.
    sel = None
    if mode != "ext":
        import wordlist_manager as wlm
        sel = wlm.resolve(wordlist, wordlist_profile, "web_content")
        if sel.get("status") != "ok":
            return webcore.finalize("web_dir_scan", nurl, args, {
                "status": "no_wordlist", "wordlist_error": sel,
                "result": sel.get("message") or "No usable wordlist. Pass `wordlist=` (path or wl- id) or a "
                                                "`wordlist_profile` (small|medium|large|api|technology:<tech>)."},
                observe_flag=observe, attach_to=attach_to, parent_run_id=parent_run_id)
        args.update({"wordlist": sel["path"], "wordlist_id": sel["id"], "wordlist_profile": sel["profile"]})

    ckey = inventory.cache_key("web_dir_scan", nurl, args)
    if not force:
        hit = webcore.cached_result("web_dir_scan", nurl, ckey, args, parent_run_id)
        if hit:
            return hit

    def _f(out, **kw):
        return webcore.finalize("web_dir_scan", nurl, args, out, observe_flag=observe,
                                attach_to=attach_to, parent_run_id=parent_run_id, **kw)

    chosen, notes = _pick_dir_tool(tool)
    if chosen is None:
        return _f({"status": "unavailable", "dependency_message": "; ".join(notes) or
                   "none of ffuf/feroxbuster/gobuster/dirsearch is installed", "result": None})

    wl = sel["path"] if sel else None

    work = webcore.scratch_dir()
    try:
        derived, n_words = _derived_wordlist(wl, mode, extensions, base_name, max_words, work)
        # path-level scope (URL scopes / path exclusions): the scanner cannot be
        # asked per request, so the WORDLIST is filtered against the policy and
        # recursion is refused (it could walk into excluded paths)
        dec = webcore.scope_decision(nurl)
        scope_filtered = 0
        if dec.path_restricted and dec.status != "unscoped":
            if recursion_depth:
                return _f({"status": "denied", "policy": "scope",
                           "reason": "recursion is not allowed on a host with path-level scope rules "
                                     "(it could enter excluded paths); run without recursion_depth",
                           "result": {"denied": True}})
            derived, n_words, scope_filtered = _filter_wordlist_by_scope(derived, nurl, extensions, mode, work)
        # native soft-404 baseline (scope-checked, rate-limited, stored as evidence)
        baseline = []
        if auto_calibrate:
            for probe in (uuid.uuid4().hex[:12], uuid.uuid4().hex[:12] + ".php"):
                b = await webcore.fetch(nurl.rstrip("/") + "/" + probe, follow_redirects=False,
                                        tool="web_dir_scan")
                if b.get("status") == "ok":
                    baseline.append({"status": b["status_code"], "length": b["fingerprint"]["length"],
                                     "evidence_id": b["evidence_id"]})
        outfile = work / f"{chosen}-out.{'json' if chosen != 'gobuster' else 'txt'}"
        thr = webcore.effective_threads(threads)
        try:
            async with webcore.external_rate(chosen, timeout=timeout, target=nurl) as leased:
                cmd = _build_scan_cmd(chosen, nurl, derived, mode, extensions, str(outfile), thr, match_codes,
                                      filter_codes, filter_sizes, filter_words, filter_lines,
                                      int(recursion_depth or 0), auto_calibrate, 10, rate=leased)
                result = await run_command(cmd, timeout=timeout, target=nurl)
        except ratelimit.RateBudgetBusy as e:
            return _f({"status": "denied", "reason": str(e), "policy": "rate_budget",
                       "result": {"denied": True, "denied_reason": str(e)}})
        if result.get("denied"):
            return _f({"status": "denied", "reason": result["denied_reason"], "result": result})

        raw_ev = webcore.store_file(str(outfile), "command_output", "web_dir_scan", nurl,
                                    meta={"tool": chosen, "format": outfile.suffix.lstrip("."),
                                          "cmd": evidence.sanitize_cmd(cmd)})
        rows = _parse_scan_output(chosen, outfile, result.get("stdout", ""), nurl)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    total_raw = len(rows)
    base_keys = {(b["status"], b["length"]) for b in baseline}
    rows = [r for r in rows if (r["status"], r["length"]) not in base_keys]
    filtered_baseline = total_raw - len(rows)
    la = _length_analysis(rows)
    wild = {(w["status"], w["length"]) for w in la["wildcard_suspected"]}
    kept = [r for r in rows if (r["status"], r["length"]) not in wild]

    hist: dict = {}
    for r in kept:
        hist[str(r["status"])] = hist.get(str(r["status"]), 0) + 1

    discoveries, sensitive, offscope_redirects = [], [], []
    for r in kept:
        loc = r.get("redirect_location")
        abs_loc = urljoin(r["url"], loc) if loc else None
        kind = None
        if abs_loc and webcore.normalize_url(abs_loc) == webcore.normalize_url(r["url"].rstrip("/") + "/"):
            kind = "directory"
        d = webcore.discovery(r["url"], source=f"dirscan:{chosen}", tool="web_dir_scan", status=r["status"],
                              content_length=r["length"], content_type=r.get("content_type"),
                              words=r.get("words"), lines=r.get("lines"), redirect_location=loc,
                              kind=kind, evidence_ref=raw_ev)
        if not d:
            continue
        discoveries.append(d)
        if d["redirect_scope_status"] == "out_of_scope":
            offscope_redirects.append({"url": d["normalized_url"], "location": d["redirect_location"]})
        if _SENSITIVE_PATH_RE.search(d["path"]) and d["status"] not in (404,):
            sensitive.append(d)

    discoveries = webcore.dedup_discoveries(discoveries)
    norm_ev = webcore.store_json("web_results", "web_dir_scan", nurl, {
        "schema": webcore.DISCOVERY_SCHEMA, "engine": chosen, "mode": mode, "baseline": baseline,
        "raw_count": total_raw, "discoveries": discoveries, "length_analysis": la})

    observations = [{"title": f"web_dir_scan surface on {nurl}: {len(discoveries)} paths",
                     "dedup_key": f"web_dir_scan|{nurl}|surface", "lead_priority": "low",
                     "evidence_ids": [raw_ev, norm_ev],
                     "notes": "Aggregate directory-discovery observation (candidate, unverified)."}]
    for d in sensitive[:20]:
        observations.append({"title": f"Potentially sensitive path {d['path']} ({d['status']})",
                             "dedup_key": f"web_dir_scan|{d['origin']}|{d['path']}|sensitive",
                             "lead_priority": "medium", "evidence_ids": [raw_ev, norm_ev],
                             "endpoint_urls": [d["normalized_url"]],
                             "notes": "Scanner hit on a sensitive-looking name. Candidate only — "
                                      "requires manual verification."})

    def _rank(d):
        return (0 if d in sensitive else 1, d["status"] or 999, d["path"])
    top = sorted(discoveries, key=_rank)[:max_results]
    trimmed = dict(result)
    out = {
        "status": "ran", "tool_used": chosen, "mode": mode,
        "wordlist_used": wl, "wordlist_size": n_words,
        "wordlist": __import__("wordlist_manager").selection_meta(sel) if sel else None,
        "wordlist_why": sel.get("why") if sel else None,
        "dependency_message": "; ".join(notes) or f"{chosen} available",
        "scope_filtered_words": scope_filtered,
        "counts": {"raw": total_raw, "filtered_baseline": filtered_baseline,
                   "filtered_wildcard": len(rows) - len(kept), "kept": len(discoveries),
                   "sensitive": len(sensitive)},
        "status_histogram": hist, "length_analysis": la,
        "baseline": [{"status": b["status"], "length": b["length"]} for b in baseline],
        "redirects_out_of_scope": offscope_redirects[:10],
        "results": [{"url": d["normalized_url"], "status": d["status"], "length": d["content_length"],
                     "kind": d["kind"], "redirect": d["redirect_location"],
                     "sensitive": d in sensitive} for d in top],
        "results_truncated": len(discoveries) > max_results,
        "raw_evidence_id": raw_ev, "normalized_evidence_id": norm_ev,
        "result": trimmed,
    }
    out = _f(out, evidence_refs=[raw_ev, norm_ev] + [b["evidence_id"] for b in baseline],
             discoveries=discoveries, observations=observations, cache_key=ckey,
             service_origins=[discoveries[0]["origin"]] if discoveries else None)
    if isinstance(out.get("result"), dict):  # keep the response small; raw is in evidence
        out["result"] = {**out["result"], "stdout": str(out["result"].get("stdout", ""))[:1500]}
    return out


# ffuf flags that would bypass EngramSec policy (target/wordlist identity, rate
# budget, output location, proxies, arbitrary command input or request files)
_FFUF_DENY_FLAGS = {"-u", "-w", "-request", "-request-proto", "-x", "-replay-proxy", "-o", "-od", "-of",
                    "-debug-log", "-config", "-input-cmd", "-input-num", "-input-shell", "-scraperfile",
                    "-scrapers", "-rate", "-t", "-recursion", "-recursion-depth", "-mode", "-ic",
                    "-noninteractive", "-sni"}
_FFUF_STATE_FLAGS = {"-X", "-d", "-data", "-data-ascii", "-data-binary"}


def _ffuf_extra_violation(flags: list[str], approve_state_change: bool) -> Optional[str]:
    for i, f in enumerate(flags):
        name = f.split("=", 1)[0]
        if name in _FFUF_DENY_FLAGS:
            return (f"ffuf flag {name} is managed by EngramSec (target, wordlist, rate, output, proxy and "
                    "input-command handling) and cannot be passed in extra_args")
        if name == "-H":
            hv = f.split("=", 1)[1] if "=" in f else (flags[i + 1] if i + 1 < len(flags) else "")
            if hv.lower().replace(" ", "").startswith(("host:", "x-forwarded-host:")):
                return "Host/X-Forwarded-Host header fuzzing is not allowed here; use vhost_enum"
        if name in _FFUF_STATE_FLAGS:
            if name == "-X":
                m = (f.split("=", 1)[1] if "=" in f else (flags[i + 1] if i + 1 < len(flags) else "")).upper()
                if m in webcore.SAFE_METHODS:
                    continue
            if not approve_state_change:
                return (f"ffuf {name} sends a request body / non-safe method that can alter target state; "
                        "explicit approval required (approve_state_change=True)")
    return None


async def ffuf_fuzz(url_with_fuzz: str, wordlist: Optional[str] = None, extra_args: str = "", timeout: int = 300,
                    attach_to: Optional[str] = None, observe: bool = False,
                    parent_run_id: Optional[str] = None, wordlist_profile: Optional[str] = None,
                    wordlist_purpose: str = "web_content", approve_state_change: bool = False,
                    max_words: Optional[int] = None) -> dict:
    """Raw ffuf fuzzing — `url_with_fuzz` must contain the literal FUZZ keyword in
    its path or query, e.g. 'https://target/FUZZ' or 'https://target/api/x?id=FUZZ'.
    Falls back to wfuzz.

    V2: the wordlist comes from the Wordlist Manager (explicit `wordlist` path /
    wl- id, else `wordlist_profile` + `wordlist_purpose`, else the v1 default
    order); comments/blank lines are stripped before ffuf sees them. The URL is
    scope+CNAME gated like every web tool, the run holds a lease on the
    engagement rate budget, and extra_args may not override target, wordlist,
    rate, output, proxy or input-command handling."""
    import wordlist_manager as wlm
    args = {"extra_args": extra_args, "wordlist": wordlist, "wordlist_profile": wordlist_profile,
            "wordlist_purpose": wordlist_purpose, "approve_state_change": approve_state_change,
            "max_words": max_words}

    def _f(out):
        return _final("ffuf_fuzz", url_with_fuzz, args, out, attach_to, observe, parent_run_id)

    if "FUZZ" not in url_with_fuzz:
        return _f({"status": "error", "result": "url_with_fuzz must contain the FUZZ keyword"})
    from urllib.parse import urlsplit
    parts = urlsplit(url_with_fuzz)
    if "FUZZ" in (parts.scheme + parts.netloc):
        return _f({"status": "denied", "reason": "FUZZ in the scheme/host/port is not allowed: every generated "
                   "host would need its own scope decision — use vhost_enum / subdomain tools",
                   "result": {"denied": True}})
    probe_url = url_with_fuzz.replace("FUZZ", "engramsec-probe")
    reason = await webcore.full_gate(probe_url, tool="ffuf_fuzz")
    if reason:
        return _f({"status": "denied", "reason": reason, "policy": "scope",
                   "result": {"denied": True, "denied_reason": reason}})
    try:
        extra_flags = shlex.split(extra_args) if extra_args else []
    except ValueError as e:
        return _f({"status": "error", "result": f"cannot parse extra_args: {e}"})
    bad = _ffuf_extra_violation(extra_flags, approve_state_change)
    if bad:
        return _f({"status": "denied", "reason": bad, "policy": "ffuf_args", "result": {"denied": True}})
    if any("FUZZ" in f for f in extra_flags) and not approve_state_change:
        return _f({"status": "denied", "reason": "FUZZ outside the URL (headers/body) needs "
                   "approve_state_change=True", "result": {"denied": True}})

    resolution: ToolResolution = depman.resolve("ffuf")
    log_dependency_event("ffuf", resolution.source, resolution.message)
    if resolution.tool_to_use is None:
        return _f({"status": "unavailable", "dependency_message": resolution.message, "result": None})

    sel = wlm.resolve(wordlist, wordlist_profile, wordlist_purpose)
    if sel.get("status") != "ok":
        return _f({"status": "no_wordlist", "dependency_message": resolution.message, "wordlist_error": sel,
                   "result": sel.get("message") or "No usable wordlist. Pass `wordlist=` explicitly."})
    args.update({"wordlist": sel["path"], "wordlist_id": sel["id"], "wordlist_sha256": sel["sha256"],
                 "wordlist_profile": sel["profile"]})

    work = webcore.scratch_dir()
    try:
        clean = work / "ffuf-wordlist.txt"
        n_words = wlm.write_sanitized(sel, clean, max_words)
        thr = webcore.effective_threads(None)
        try:
            async with webcore.external_rate("ffuf", timeout=timeout, target=probe_url) as leased:
                if resolution.tool_to_use == "ffuf":
                    cmd = ["ffuf", "-u", url_with_fuzz, "-w", str(clean), "-ic", "-noninteractive",
                           *webcore.rate_flags("ffuf", thr, leased), *extra_flags]
                else:  # wfuzz fallback: FUZZ keyword works the same way
                    cmd = ["wfuzz", "-w", str(clean), *webcore.rate_flags("wfuzz", thr, leased), *extra_flags,
                           url_with_fuzz]
                result = await run_command(cmd, timeout=timeout, target=probe_url)
        except ratelimit.RateBudgetBusy as e:
            return _f({"status": "denied", "reason": str(e), "policy": "rate_budget",
                       "result": {"denied": True, "denied_reason": str(e)}})
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if result.get("denied"):
        return _f({"status": "denied", "reason": result["denied_reason"], "result": result})
    return _f({
        "status": "ran",
        "tool_used": resolution.tool_to_use,
        "wordlist_used": sel["path"],
        "wordlist_size": n_words,
        "wordlist": wlm.selection_meta(sel),
        "wordlist_why": sel.get("why"),
        "dependency_message": resolution.message,
        "result": result,
    })


async def http_probe(target: str, timeout: int = 120,
                     attach_to: Optional[str] = None, observe: bool = False,
                     parent_run_id: Optional[str] = None) -> dict:
    """HTTP probe: status code, page title, detected tech, and server header.
    Prefers ProjectDiscovery httpx (rich JSON); falls back to curl (headers
    only — no title/tech, reported in dependency_message). `target` may be a
    host, URL, or host:port."""
    def _f(out):
        return _final("http_probe", target, {}, out, attach_to, observe, parent_run_id)
    resolution: ToolResolution = depman.resolve("httpx")
    log_dependency_event("httpx", resolution.source, resolution.message)

    httpx_bin = "httpx"
    if resolution.tool_to_use == "httpx":
        # V2.1: a binary NAMED httpx is not trusted — the Python httpx CLI shares the name. Same
        # identity check as adapter_run; on failure fall back to curl (never run the impostor).
        import adapters
        ident = await adapters.identify(adapters.ADAPTERS["httpx"])
        if ident.get("ok"):
            httpx_bin = ident["realpath"]
        else:
            import shutil as _sh
            alt = "curl" if _sh.which("curl") else None
            resolution = ToolResolution("httpx", False, alt, "identity_failed",
                                        f"{ident.get('reason')}; " + ("using curl." if alt else "no fallback."))
    if resolution.tool_to_use is None:
        return _f({"status": "unavailable", "dependency_message": resolution.message, "result": None})

    if resolution.tool_to_use == "httpx":
        cmd = [
            httpx_bin, "-u", target, "-json", "-silent", "-no-color",
            "-title", "-tech-detect", "-status-code", "-web-server", "-content-length",
        ]
    else:  # curl fallback: HEAD request, headers only
        cmd = ["curl", "-sSkIL", "-m", "15", target]

    result = await run_command(cmd, timeout=timeout, target=target)
    if result.get("denied"):
        return _f({"status": "denied", "reason": result["denied_reason"], "result": result})
    return _f({
        "status": "ran",
        "tool_used": resolution.tool_to_use,
        "dependency_message": resolution.message,
        "result": result,
    })


async def nikto_scan(url: str, timeout: int = 300,
                     attach_to: Optional[str] = None, observe: bool = False,
                     parent_run_id: Optional[str] = None) -> dict:
    """Web server vuln/misconfig scan. Falls back to whatweb (fingerprinting only,
    not a full nikto substitute — reported in dependency_message)."""
    def _f(out):
        return _final("nikto_scan", url, {}, out, attach_to, observe, parent_run_id)
    resolution: ToolResolution = depman.resolve("nikto")
    log_dependency_event("nikto", resolution.source, resolution.message)

    if resolution.tool_to_use is None:
        return _f({"status": "unavailable", "dependency_message": resolution.message, "result": None})

    if resolution.tool_to_use == "nikto":
        cmd = ["nikto", "-h", url]
    else:  # whatweb
        cmd = ["whatweb", url]

    result = await run_command(cmd, timeout=timeout, target=url)
    if result.get("denied"):
        return _f({"status": "denied", "reason": result["denied_reason"], "result": result})
    return _f({
        "status": "ran",
        "tool_used": resolution.tool_to_use,
        "dependency_message": resolution.message,
        "result": result,
    })
