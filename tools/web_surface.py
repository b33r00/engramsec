"""P6 web attack-surface discovery tools (one core implementation each).

    vhost_enum          Host-header virtual-host discovery with fingerprint comparison
    sitemap_build       robots.txt + sitemap.xml + katana/builtin crawl + JS endpoints + gau
    endpoint_inventory  query / correlate / link the engagement's endpoint inventory
    http_repeat         controlled, sanitized, scope-revalidated replay of a captured request
    http_diff           structured comparison of two HTTP responses (stored as evidence)
    screenshot_capture  gowitness / headless chromium / firefox screenshot -> evidence

All network activity goes through tools/webcore.py (scope + CNAME gate on every
request and redirect hop, central rate limit / concurrency, safe methods by
default). Every tool ends in webcore.finalize(): inventory upsert, candidate
observations (P4), one trace event (P5). Standalone scripts, the ctf-recon CLI
and the MCP server are thin wrappers over these functions.
"""
from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import re
import shutil
import uuid
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

import evidence
import inventory
import trace as tracemod
from config import get_config
from dependency_manager import DependencyManager
from tools import webcore
from tools.runner import log_dependency_event, run_command

depman = DependencyManager()

_BUNDLED_VHOSTS = Path(__file__).resolve().parent.parent / "wordlists" / "vhosts-small.txt"
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def _available(tool: str) -> bool:
    ok = depman.is_available(tool)
    log_dependency_event(tool, "already-available" if ok else "missing",
                         f"{tool} {'found' if ok else 'not found'} on PATH")
    return ok


def _missing_note(tool: str) -> str:
    res = depman.resolve(tool, attempt_install=False)
    return f"{tool} not installed" + (f" (install: {res.install_hint})" if res.install_hint else "")


# =====================================================================
# vhost_enum
# =====================================================================


def _vhost_candidates(domain: Optional[str], wordlist: Optional[str], candidates: Optional[list],
                      max_candidates: int) -> list[str]:
    names: list[str] = []
    for c in candidates or []:
        names.append(c.strip().lower().rstrip("."))
    wl = wordlist or (str(_BUNDLED_VHOSTS) if domain else None)
    if wl and domain:
        for ln in Path(wl).read_text(errors="replace").splitlines():
            w = ln.strip().lower()
            if not w or w.startswith("#"):
                continue
            names.append(w if w.endswith("." + domain) or w == domain else f"{w}.{domain}")
    out = []
    for n in names:
        if _HOST_RE.match(n) and n not in out:
            out.append(n)
    return out[:max_candidates]


async def vhost_enum(url: str, domain: Optional[str] = None, wordlist: Optional[str] = None,
                     candidates: Optional[list] = None, max_candidates: int = 2000,
                     follow_redirects: bool = False, timeout: float = 10.0,
                     observe: bool = True, attach_to: Optional[str] = None,
                     parent_run_id: Optional[str] = None, force: bool = False,
                     max_results: int = 25) -> dict:
    """Virtual-host discovery by Host-header probing of `url`'s server.
    Each candidate's response fingerprint is compared against baselines (the
    default site and a random non-existent vhost); distinct responses are
    reported, identical clusters deduplicated (catch-all detection). Candidates
    out of scope are never probed; discovered vhosts are recorded with their
    scope status but never authorized."""
    tool = "vhost_enum"
    nurl = webcore.normalize_url(url) or url
    host = webcore.host_of(nurl) or ""
    domain = (domain or ("" if webcore._is_ip(host) else host)).lower().strip(".") or None
    args = {"domain": domain, "wordlist": wordlist, "candidates": len(candidates or []),
            "follow_redirects": follow_redirects}
    reason = await webcore.full_gate(nurl)
    if reason:
        return webcore.denied(tool, nurl, args, reason, parent_run_id)
    if not domain and not candidates:
        return {"status": "error", "message": "pass domain= (base domain for candidate names) "
                                              "or an explicit candidates= list"}
    ckey = inventory.cache_key(tool, nurl, {**args, "cand": sorted(candidates or [])})
    if not force:
        hit = webcore.cached_result(tool, nurl, ckey, args, parent_run_id)
        if hit:
            return hit

    cfg = get_config()
    names = _vhost_candidates(domain, wordlist, candidates, max_candidates)
    # CTF: candidate names are only Host headers sent to the already-gated,
    # in-scope address (the connection target is checked below); they are not
    # new targets and are never authorized for direct use.
    in_scope = [n for n in names if cfg.is_ctf or cfg.in_scope(n)]
    skipped = [n for n in names if n not in in_scope]

    # baselines: the default site and a random non-existent vhost
    rnd = f"ctfrecon-{uuid.uuid4().hex[:10]}.{domain or 'invalid'}"
    baselines = []
    for bh in (None, rnd):
        b = await webcore.fetch(nurl, follow_redirects=follow_redirects, host_header=bh, tool=tool,
                                timeout=timeout, strip=[bh] if bh else None)
        if b.get("status") == "ok":
            baselines.append({"host": bh or host, "fingerprint": b["fingerprint"],
                              "evidence_id": b["evidence_id"]})
    if not baselines:
        out = {"status": "ran", "error": "baseline request failed — target unreachable",
               "result": webcore.native_result(False, "baseline request failed")}
        return webcore.finalize(tool, nurl, args, out, observe_flag=observe, parent_run_id=parent_run_id)

    async def probe(name):
        r = await webcore.fetch(nurl, follow_redirects=follow_redirects, host_header=name, tool=tool,
                                timeout=timeout, store=False, strip=[name])
        return name, r

    probes = await asyncio.gather(*[probe(n) for n in in_scope])
    errors = 0
    distinct: list[tuple[str, dict]] = []
    for name, r in probes:
        if r.get("status") != "ok":
            errors += 1
            continue
        fp = r["fingerprint"]
        if any(webcore.same_response(fp, b["fingerprint"]) for b in baselines):
            continue
        distinct.append((name, r))

    # dedup: identical fingerprints across many names => catch-all cluster
    clusters: dict = {}
    for name, r in distinct:
        clusters.setdefault(r["fingerprint"]["norm_sha256"], []).append((name, r))
    found, catch_all = [], []
    threshold = max(5, int(0.3 * max(1, len(in_scope))))
    for key, members in clusters.items():
        if len(members) >= threshold:
            catch_all.append({"fingerprint": members[0][1]["fingerprint"], "count": len(members),
                              "sample": [m[0] for m in members[:5]]})
            continue
        for name, r in members:
            ev = webcore.store_exchange(r)
            fp = r["fingerprint"]
            st = cfg.scope_status(name)
            inventory.upsert_vhost(name, nurl.rstrip("/"), urlsplit(nurl).scheme, urlsplit(nurl).port,
                                   {k: fp[k] for k in ("status", "length", "title", "norm_sha256")},
                                   st, ev)
            found.append({"vhost": name, "status": fp["status"], "length": fp["length"],
                          "title": fp["title"], "location": fp["location"], "scope_status": st,
                          "evidence_id": ev})

    discoveries = []
    p = urlsplit(nurl)
    for f in found:
        vurl = f"{p.scheme}://{f['vhost']}" + (f":{p.port}" if p.port else "") + "/"
        d = webcore.discovery(vurl, source="vhost_enum", tool=tool, status=f["status"],
                              content_length=f["length"], kind="vhost", evidence_ref=f["evidence_id"],
                              found_on=nurl)
        if d:
            discoveries.append(d)
    norm_ev = webcore.store_json("web_results", tool, nurl, {
        "schema": webcore.DISCOVERY_SCHEMA, "baselines": baselines, "probed": len(in_scope),
        "skipped_out_of_scope": skipped, "found": found, "catch_all_clusters": catch_all,
        "all_fingerprints": {n: (r.get("fingerprint") if r.get("status") == "ok" else {"error": r.get("error")})
                             for n, r in probes}})
    observations = [{"title": f"vhost_enum on {nurl}: {len(found)} distinct virtual host(s)",
                     "dedup_key": f"vhost_enum|{nurl}|surface", "evidence_ids": [norm_ev]}]
    for f in found:
        vurl = f"{p.scheme}://{f['vhost']}" + (f":{p.port}" if p.port else "") + "/"
        observations.append({"title": f"Virtual host {f['vhost']} responds distinctly ({f['status']})",
                             "dedup_key": f"vhost_enum|{nurl}|{f['vhost']}", "lead_priority": "medium",
                             "evidence_ids": [f["evidence_id"], norm_ev],
                             "endpoint_urls": [webcore.normalize_url(vurl)],
                             "notes": f"scope_status={f['scope_status']}. Discovery does not authorize "
                                      "the host; candidate only."})
    out = {"status": "ran", "target": nurl, "domain": domain,
           "counts": {"candidates": len(names), "probed": len(in_scope),
                      "skipped_out_of_scope": len(skipped), "errors": errors,
                      "distinct": len(found), "catch_all_clusters": len(catch_all)},
           "baselines": [{"host": b["host"], "status": b["fingerprint"]["status"],
                          "length": b["fingerprint"]["length"], "title": b["fingerprint"]["title"]}
                         for b in baselines],
           "vhosts": found[:max_results], "vhosts_truncated": len(found) > max_results,
           "catch_all": catch_all[:3], "skipped_out_of_scope_sample": skipped[:10],
           "normalized_evidence_id": norm_ev,
           "result": webcore.native_result(True, requests=len(in_scope) + len(baselines))}
    return webcore.finalize(tool, nurl, args, out, evidence_refs=[norm_ev] + [b["evidence_id"] for b in baselines],
                            discoveries=discoveries, observations=observations, observe_flag=observe,
                            attach_to=attach_to, parent_run_id=parent_run_id, cache_key=ckey,
                            service_origins=[d["origin"] for d in discoveries])


# =====================================================================
# sitemap_build
# =====================================================================


async def _katana(url: str, depth: int, timeout: int, work: Path) -> tuple[list[dict], Optional[str], dict]:
    """katana crawl. Its traffic goes through the scope proxy (every request,
    redirect and JS-discovered URL gated) and it holds a lease on the shared
    engagement rate budget; -fs fqdn keeps the crawl on the target host."""
    from tools.scope_proxy import ScopeProxy
    import ratelimit
    outfile = work / "katana.jsonl"
    try:
        async with webcore.external_rate("katana", timeout=timeout, target=url) as leased:
            async with ScopeProxy(tool="katana", rate_mode="none") as proxy:
                cmd = ["katana", "-u", url, "-d", str(depth), "-jc", "-jsonl", "-silent", "-o", str(outfile),
                       "-fs", "fqdn", "-nc", "-proxy", proxy.url,
                       *webcore.rate_flags("katana", webcore.effective_threads(), leased)]
                result = await run_command(cmd, timeout=timeout, target=url)
            result["scope_proxy"] = proxy.summary()
    except ratelimit.RateBudgetBusy as e:
        return [], None, {"denied": True, "denied_reason": str(e)}
    if result.get("denied"):
        return [], None, result
    raw_ev = webcore.store_file(str(outfile), "command_output", "sitemap_build", url,
                                meta={"tool": "katana", "cmd": evidence.sanitize_cmd(cmd)})
    items = []
    text = outfile.read_text(errors="replace") if outfile.exists() else result.get("stdout", "")
    for ln in text.splitlines():
        try:
            obj = json.loads(ln)
        except ValueError:
            continue
        req = obj.get("request") or {}
        resp = obj.get("response") or {}
        ep = req.get("endpoint") or obj.get("endpoint")
        if ep:
            items.append({"url": ep, "method": req.get("method") or "GET",
                          "status": resp.get("status_code"), "source": req.get("source")})
    return items, raw_ev, result


async def sitemap_build(url: str, depth: int = 2, max_pages: int = 60, max_js: int = 25,
                        use_katana: str = "auto", passive: bool = False, include_js: bool = True,
                        timeout: int = 300, observe: bool = True, attach_to: Optional[str] = None,
                        parent_run_id: Optional[str] = None, force: bool = False,
                        max_results: int = 30) -> dict:
    """Build the site map of `url`: robots.txt, sitemap.xml (incl. indexes),
    crawl (katana if installed, else the built-in scope-aware crawler), JS
    endpoint extraction, optional passive gau URLs. Produces normalized,
    deduplicated endpoints with a parameter inventory. Off-scope references
    are recorded, never requested. Forms are inventoried, never submitted."""
    tool = "sitemap_build"
    nurl = webcore.normalize_url(url) or url
    args = {"depth": depth, "max_pages": max_pages, "max_js": max_js, "use_katana": use_katana,
            "passive": passive, "include_js": include_js}
    reason = await webcore.full_gate(nurl)
    if reason:
        return webcore.denied(tool, nurl, args, reason, parent_run_id)
    ckey = inventory.cache_key(tool, nurl, args)
    if not force:
        hit = webcore.cached_result(tool, nurl, ckey, args, parent_run_id)
        if hit:
            return hit

    p = urlsplit(nurl)
    origin = f"{p.scheme}://{p.netloc}"
    start_host = p.hostname
    discoveries: list[dict] = []
    ev_refs: list[str] = []
    notes: list[str] = []
    blocked: list[dict] = []
    sources_used: list[str] = []
    requests = 0

    def add(u, **kw):
        d = webcore.discovery(u, tool=tool, **kw)
        if d:
            discoveries.append(d)
        return d

    def note_block(r):
        if r.get("redirect_blocked"):
            blocked.append({"url": r["url"], **r["redirect_blocked"]})

    # ---- robots.txt ----
    robots = await webcore.fetch(origin + "/robots.txt", tool=tool)
    requests += 1
    sitemap_urls = []
    robots_info = {"disallow": [], "allow": [], "sitemaps": []}
    if robots.get("status") == "ok" and robots["status_code"] == 200:
        note_block(robots)
        sources_used.append("robots.txt")
        ev_refs.append(robots["evidence_id"])
        robots_info = webcore.parse_robots(robots["body_text"])
        for path in robots_info["disallow"] + robots_info["allow"]:
            add(path, base=origin + "/", source="robots", evidence_ref=robots["evidence_id"],
                found_on=origin + "/robots.txt")
        sitemap_urls += [webcore.normalize_url(s, origin + "/") for s in robots_info["sitemaps"]]

    # ---- sitemap.xml (+ indexes, bounded) ----
    sitemap_urls.append(origin + "/sitemap.xml")
    seen_sm, queue = set(), [u for u in sitemap_urls if u]
    while queue and len(seen_sm) < 20:
        sm = queue.pop(0)
        if sm in seen_sm:
            continue
        seen_sm.add(sm)
        if webcore.scope_gate(sm):
            add(sm, source="sitemap-ref", found_on=origin + "/robots.txt")
            continue
        r = await webcore.fetch(sm, tool=tool)
        requests += 1
        if r.get("status") != "ok" or r["status_code"] != 200:
            continue
        note_block(r)
        if "sitemap" not in sources_used:
            sources_used.append("sitemap")
        ev_refs.append(r["evidence_id"])
        parsed = webcore.parse_sitemap(r["body_text"])
        queue += [webcore.normalize_url(s, sm) for s in parsed["sitemaps"] if webcore.normalize_url(s, sm)]
        for loc in parsed["locs"]:
            add(loc, base=sm, source="sitemap", evidence_ref=r["evidence_id"], found_on=sm)

    # ---- crawl ----
    js_urls: list[str] = []
    inline_js: list[tuple[str, str]] = []
    crawler = None
    work = webcore.scratch_dir()
    try:
        if use_katana in ("auto", "always") and _available("katana"):
            crawler = "katana"
            items, kev, kres = await _katana(nurl, depth, timeout, work)
            if kres.get("denied"):
                notes.append(f"katana denied: {kres.get('denied_reason')}")
                crawler = None
            else:
                ev_refs.append(kev)
                for it in items:
                    d = add(it["url"], method=it["method"], status=it["status"],
                            source="katana", evidence_ref=kev)
                    if d and d["kind"] == "script":
                        js_urls.append(d["normalized_url"])
        elif use_katana in ("auto", "always"):
            notes.append(_missing_note("katana") + " — built-in crawler used")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    if crawler is None:
        crawler = "builtin"
        visited, frontier = set(), [(nurl, 0)]
        pages = 0
        while frontier and pages < max_pages:
            cur, dep = frontier.pop(0)
            if cur in visited:
                continue
            visited.add(cur)
            if webcore.scope_gate(cur) or webcore.host_of(cur) != start_host:
                continue
            r = await webcore.fetch(cur, tool=tool)
            requests += 1 + len(r.get("redirect_chain", []))
            pages += 1
            if r.get("status") != "ok":
                continue
            note_block(r)
            ev_refs.append(r["evidence_id"])
            fp = r["fingerprint"]
            add(cur, status=r["status_code"], content_length=fp["length"], content_type=fp["content_type"],
                words=fp["words"], lines=fp["lines"], source="crawl", evidence_ref=r["evidence_id"],
                redirect_location=(r["redirect_chain"][0]["location"] if r.get("redirect_chain") else None))
            if "html" not in (fp["content_type"] or "") or r["status_code"] >= 400:
                continue
            final = webcore.normalize_url(r["final_url"]) or cur
            links = webcore.extract_links(r["body_text"])
            base = webcore.normalize_url(links["base"], final) if links["base"] else final
            for href in links["links"]:
                d = add(href, base=base, source="crawl", found_on=final)
                if d and d["scope_status"] != "out_of_scope" and d["host"] == start_host \
                        and d["kind"] not in ("static",) and dep + 1 <= depth:
                    frontier.append((d["normalized_url"], dep + 1))
                if d and d["kind"] == "script":
                    js_urls.append(d["normalized_url"])
            for src in links["scripts"]:
                d = add(src, base=base, source="crawl", kind="script", found_on=final)
                if d:
                    js_urls.append(d["normalized_url"])
            for form in links["forms"]:
                add(form["action"] or final, base=base, method=form["method"], source="form",
                    form_params=form["inputs"], kind="form", found_on=final,
                    evidence_ref=r["evidence_id"])
            for js in links["inline_js"]:
                inline_js.append((final, js))
        if crawler == "builtin":
            sources_used.append("crawl:builtin")
    else:
        sources_used.append("crawl:katana")

    # ---- JavaScript endpoint extraction ----
    js_endpoints = 0
    if include_js:
        for page, js in inline_js:
            for ref in webcore.extract_js_endpoints(js):
                n = webcore.resolve_js_reference(ref, page)
                if n and add(n, source="js:inline", found_on=page):
                    js_endpoints += 1
        for ju in list(dict.fromkeys(js_urls))[:max_js]:
            if webcore.scope_gate(ju):
                continue
            r = await webcore.fetch(ju, tool=tool)
            requests += 1
            if r.get("status") != "ok" or r["status_code"] != 200:
                continue
            note_block(r)
            ev_refs.append(r["evidence_id"])
            add(ju, status=200, content_type=r["fingerprint"]["content_type"],
                content_length=r["fingerprint"]["length"], source="crawl", kind="script",
                evidence_ref=r["evidence_id"])
            for ref in webcore.extract_js_endpoints(r["body_text"]):
                n = webcore.resolve_js_reference(ref, ju)
                if n and add(n, source=f"js:{urlsplit(ju).path}", found_on=ju, evidence_ref=r["evidence_id"]):
                    js_endpoints += 1
        if js_endpoints:
            sources_used.append("js")

    # ---- gau (optional passive source; queries archives, not the target) ----
    if passive:
        if _available("gau"):
            gdom = start_host
            gres = await run_command(["gau", "--threads", "2", gdom],
                                     timeout=timeout, target=gdom)
            if gres.get("denied"):
                notes.append(f"gau denied: {gres.get('denied_reason')}")
            else:
                gev = webcore.store_json("command_output", tool, gdom,
                                         {"command": gres.get("cmd"), "stdout": gres.get("stdout", ""),
                                          "returncode": gres.get("returncode")})
                ev_refs.append(gev)
                for ln in gres.get("stdout", "").splitlines()[:5000]:
                    add(ln.strip(), source="gau", evidence_ref=gev)
                sources_used.append("gau")
        else:
            notes.append(_missing_note("gau") + " — passive source skipped")

    discoveries = webcore.dedup_discoveries(discoveries)
    in_scope = [d for d in discoveries if d["scope_status"] != "out_of_scope"]
    external = [d for d in discoveries if d["scope_status"] == "out_of_scope"]
    by_source: dict = {}
    for d in discoveries:
        by_source[d["source"].split(":")[0]] = by_source.get(d["source"].split(":")[0], 0) + 1
    params: dict = {}
    for d in in_scope:
        for name in list(d["query_params"]) + list(d["form_params"]) + d["path_params"]:
            params[name] = params.get(name, 0) + 1
    unique_eps = {(d["method"], d["origin"], d["path_template"]) for d in in_scope}

    norm_ev = webcore.store_json("web_results", tool, nurl, {
        "schema": webcore.DISCOVERY_SCHEMA, "robots": robots_info, "sitemaps": sorted(seen_sm),
        "crawler": crawler, "discoveries": discoveries, "redirects_blocked": blocked})
    observations = [{"title": f"sitemap_build on {nurl}: {len(unique_eps)} endpoints, {len(params)} params",
                     "dedup_key": f"sitemap_build|{nurl}|surface", "evidence_ids": [norm_ev]}]
    if robots_info["disallow"]:
        observations.append({"title": f"robots.txt disallows {len(robots_info['disallow'])} path(s) on {origin}",
                             "dedup_key": f"sitemap_build|{origin}|robots-disallow", "lead_priority": "low",
                             "evidence_ids": [robots.get("evidence_id"), norm_ev],
                             "endpoint_urls": [d["normalized_url"] for d in in_scope if d["source"] == "robots"],
                             "notes": "Disallowed paths: " + ", ".join(robots_info["disallow"][:20])})
    if blocked:
        observations.append({"title": f"Redirect(s) leaving scope from {origin}",
                             "dedup_key": f"sitemap_build|{origin}|redirect-offscope", "lead_priority": "low",
                             "evidence_ids": [norm_ev],
                             "notes": "Off-scope redirect targets were not requested: "
                                      + ", ".join(b["location"] for b in blocked[:10])})

    grouped = webcore.group_endpoints(in_scope)

    def rank(g):
        return (0 if g["params"] else 1, 0 if "js" in g["sources"] else 1, g["template"])
    top = sorted(grouped, key=rank)
    out = {
        "status": "ran", "target": nurl, "crawler": crawler, "sources_used": sources_used,
        "dependency_notes": notes,
        "counts": {"discoveries": len(discoveries), "unique_endpoints": len(unique_eps),
                   "in_scope": len(in_scope), "external_refs": len(external),
                   "js_endpoints": js_endpoints, "parameters": len(params),
                   "redirects_blocked": len(blocked), "requests": requests},
        "by_source": by_source,
        "robots": {"disallow": robots_info["disallow"][:20], "sitemaps": robots_info["sitemaps"][:5]},
        "parameters": dict(sorted(params.items(), key=lambda kv: -kv[1])[:25]),
        "endpoints": top[:max_results],
        "endpoints_truncated": len(top) > max_results,
        "external_refs_sample": [d["normalized_url"] for d in external[:5]],
        "redirects_blocked": blocked[:5],
        "normalized_evidence_id": norm_ev,
        "hint": "Use endpoint_inventory(action='query'|'params'|'show') to read more without re-crawling.",
        "result": webcore.native_result(True, requests=requests),
    }
    return webcore.finalize(tool, nurl, args, out, evidence_refs=[norm_ev] + ev_refs,
                            discoveries=discoveries, observations=observations, observe_flag=observe,
                            attach_to=attach_to, parent_run_id=parent_run_id, cache_key=ckey,
                            service_origins=[origin])


# =====================================================================
# endpoint_inventory
# =====================================================================


def endpoint_inventory(action: str = "query", host: Optional[str] = None, path_contains: Optional[str] = None,
                       param: Optional[str] = None, status: Optional[int] = None, source: Optional[str] = None,
                       method: Optional[str] = None, content_type: Optional[str] = None,
                       kind: Optional[str] = None, has_findings: Optional[bool] = None,
                       endpoint_id: Optional[str] = None, finding_id: Optional[str] = None,
                       url: Optional[str] = None, limit: int = 50, offset: int = 0, full: bool = False) -> dict:
    """Structured endpoint inventory of the current engagement.
    action: query (filtered, paginated) | show (one endpoint + full correlation
    chain) | stats | params (parameter inventory) | externals (out-of-scope
    references) | vhosts | link (endpoint_id <-> finding_id) | add (register a
    URL manually; scope-tagged, never authorizes)."""
    eng = None
    if action == "query":
        out = inventory.query(host=host, path_contains=path_contains, param=param, status=status,
                              source=source, method=method, content_type=content_type, kind=kind,
                              has_findings=has_findings, limit=limit, offset=offset, full=full)
    elif action == "show":
        if not endpoint_id:
            return {"status": "error", "message": "endpoint_id required"}
        ep = inventory.get_endpoint(endpoint_id)
        if ep is None:
            return {"status": "error", "message": f"no such endpoint: {endpoint_id}"}
        out = {"status": "ok", "endpoint": ep, **inventory.correlate(endpoint_id)}
    elif action == "stats":
        out = inventory.stats()
    elif action == "params":
        out = inventory.parameters(host=host, limit=limit)
    elif action == "externals":
        out = inventory.externals(limit=limit)
    elif action == "vhosts":
        out = {"status": "ok", "vhosts": inventory.vhosts()}
    elif action == "link":
        if not (endpoint_id and finding_id):
            return {"status": "error", "message": "endpoint_id and finding_id required"}
        if evidence.get_finding(finding_id) is None:
            return {"status": "error", "message": f"no such finding: {finding_id}"}
        n = inventory.link([endpoint_id], finding_id=finding_id)
        evidence.link_endpoint(finding_id, endpoint_id)
        out = {"status": "ok", "linked": n, "endpoint_id": endpoint_id, "finding_id": finding_id}
    elif action == "add":
        if not url:
            return {"status": "error", "message": "url required"}
        d = webcore.discovery(url, source="manual", tool="endpoint_inventory", method=method or "GET")
        if not d:
            return {"status": "error", "message": "not an http(s) URL"}
        res = inventory.upsert_discoveries([d], "endpoint_inventory")
        out = {"status": "ok", "scope_status": d["scope_status"], "result": res,
               "note": "Recorded only — adding to the inventory never authorizes a host."}
    else:
        return {"status": "error", "message": "action must be query|show|stats|params|externals|vhosts|link|add"}
    # P5: inventory operations are investigation ops (not executions)
    tracemod.record_op("endpoint_inventory", "ran",
                       {"action": action, "endpoint_id": endpoint_id, "finding_id": finding_id,
                        "host": host, "param": param}, finding_refs=[finding_id] if finding_id else [],
                       engagement=eng)
    return out


# =====================================================================
# http_repeat
# =====================================================================

_HOP_BY_HOP = {"content-length", "connection", "keep-alive", "transfer-encoding", "te", "trailer",
               "upgrade", "proxy-connection", "accept-encoding"}


def _parse_raw_request(raw: str, base_url: Optional[str]) -> dict:
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = head.strip().splitlines()
    if not lines:
        raise ValueError("empty raw request")
    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError("malformed request line")
    method, target = parts[0].upper(), parts[1]
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, _, v = ln.partition(":")
            headers[k.strip()] = v.strip()
    if target.startswith(("http://", "https://")):
        url = target
    else:
        host = headers.get("Host") or headers.get("host")
        if base_url:
            bp = urlsplit(base_url)
            url = f"{bp.scheme}://{bp.netloc}{target}"
        elif host:
            url = f"http://{host}{target}"
        else:
            raise ValueError("relative request target needs a Host header or base_url")
    return {"method": method, "url": url, "headers": headers, "body": body or None}


def _find_run_for_evidence(eid: str) -> Optional[str]:
    for e in reversed(tracemod.list_events()):
        if eid in (e.get("evidence_refs") or []):
            return e.get("run_id")
    return None


async def http_repeat(evidence_id: Optional[str] = None, raw_request: Optional[str] = None,
                      base_url: Optional[str] = None, method: Optional[str] = None,
                      include_credentials: bool = False, approve_state_change: bool = False,
                      follow_redirects: bool = False, extra_headers: Optional[dict] = None,
                      timeout: float = 15.0, observe: bool = True, attach_to: Optional[str] = None,
                      parent_run_id: Optional[str] = None) -> dict:
    """Controlled replay of a captured request (an 'http' evidence id) or a
    pasted raw HTTP request. Provenance is preserved (source evidence, source
    run). Credentials (Authorization/Cookie/API-key/token headers) are stripped
    unless include_credentials=True; everything returned/traced is sanitized.
    GET/HEAD/OPTIONS only unless approve_state_change=True. Scope is checked
    against the CURRENT config before the replay and on every redirect hop."""
    tool = "http_repeat"
    if not (evidence_id or raw_request):
        return {"status": "error", "message": "pass evidence_id (http evidence) or raw_request"}
    provenance: dict = {}
    if evidence_id:
        src = evidence.load_evidence(evidence_id)
        if not src or not src.get("request"):
            return {"status": "error", "message": f"{evidence_id} is not an http evidence record with a request"}
        req = dict(src["request"])
        provenance = {"source": "evidence", "source_evidence_id": evidence_id, "source_tool": src.get("tool"),
                      "source_created_at": src.get("created_at"),
                      "source_run_id": _find_run_for_evidence(evidence_id),
                      "original_status": (src.get("response") or {}).get("status"),
                      "original_body_sha256": (src.get("response") or {}).get("body_sha256")}
    else:
        try:
            req = _parse_raw_request(raw_request, base_url)
        except ValueError as e:
            return {"status": "error", "message": str(e)}
        imp = webcore.store_json("http_request_import", tool, req["url"], {"request": req})
        provenance = {"source": "raw_request", "source_evidence_id": imp}
    target_url = req["url"]
    m = (method or req.get("method") or "GET").upper()
    args = {"evidence_id": evidence_id, "method": m, "include_credentials": include_credentials,
            "approve_state_change": approve_state_change, "source": provenance.get("source")}
    parent_run_id = parent_run_id or provenance.get("source_run_id")

    reason = webcore.method_gate(m, approve_state_change)
    if reason:
        return webcore.denied(tool, target_url, args, reason, parent_run_id,
                              extra={"provenance": provenance, "policy": "method"})
    reason = await webcore.full_gate(target_url)
    if reason:
        return webcore.denied(tool, target_url, args, reason, parent_run_id,
                              extra={"provenance": provenance, "policy": "scope"})

    headers, stripped = {}, []
    orig_host = None
    for k, v in (req.get("headers") or {}).items():
        lk = k.lower()
        if lk in _HOP_BY_HOP:
            continue
        if lk == "host":
            if v.split(":")[0].lower() != (webcore.host_of(target_url) or ""):
                orig_host = v
            continue
        if not include_credentials and (lk in evidence._SENSITIVE_HEADERS or webcore._SENSITIVE_HEADER_RE.search(k)):
            stripped.append(k)
            continue
        headers[k] = v
    headers.update(extra_headers or {})
    body = req.get("body") if m not in ("GET", "HEAD", "OPTIONS") else None

    r = await webcore.fetch(target_url, method=m, headers=headers, body=body, follow_redirects=follow_redirects,
                            host_header=orig_host, approve_state_change=approve_state_change, tool=tool,
                            timeout=timeout, extra_meta={"replay_of": provenance,
                                                         "credentials_included": include_credentials,
                                                         "stripped_headers": stripped})
    if r.get("status") == "denied":
        return webcore.denied(tool, target_url, args, r["denied_reason"], parent_run_id,
                              extra={"provenance": provenance})
    ok = r.get("status") == "ok"
    comparison = None
    if ok and provenance.get("original_status") is not None:
        comparison = {"status_same": provenance["original_status"] == r["status_code"],
                      "body_same": provenance.get("original_body_sha256") ==
                      hashlib.sha256(r["body_bytes"]).hexdigest()}
    disc = []
    if ok:
        fp = r["fingerprint"]
        disc.append(webcore.discovery(target_url, method=m, source="http_repeat", tool=tool,
                                      status=r["status_code"], content_length=fp["length"],
                                      content_type=fp["content_type"], evidence_ref=r["evidence_id"]))
    out = {"status": "ran", "provenance": provenance, "method": m,
           "credentials_included": include_credentials, "stripped_headers": stripped,
           "request": r.get("request") or webcore.sanitize_request({"method": m, "url": target_url,
                                                                     "headers": headers}),
           "response": webcore.public_response(r) if ok else {"error": r.get("error")},
           "comparison_with_original": comparison,
           "evidence_id": r.get("evidence_id"),
           "result": webcore.native_result(ok, r.get("error"), requests=1 + len(r.get("redirect_chain", [])))}
    obs = [{"title": f"http_repeat {m} {webcore.sanitize_url(target_url)}",
            "dedup_key": f"http_repeat|{m}|{webcore.normalize_url(target_url)}",
            "evidence_ids": [r.get("evidence_id"), provenance.get("source_evidence_id")],
            "endpoint_urls": [d["normalized_url"] for d in disc if d]}]
    return webcore.finalize(tool, target_url, args, out,
                            evidence_refs=[r.get("evidence_id"), provenance.get("source_evidence_id")],
                            discoveries=disc, observations=obs, observe_flag=observe, attach_to=attach_to,
                            parent_run_id=parent_run_id)


# =====================================================================
# http_diff
# =====================================================================

_VOLATILE_HEADERS = {"date", "expires", "age", "etag", "last-modified", "x-request-id", "x-amzn-requestid",
                     "x-amz-cf-id", "cf-ray", "x-runtime", "x-response-time", "server-timing",
                     "report-to", "nel", "content-length", "connection", "keep-alive"}


def _side_from_evidence(eid: str) -> Optional[dict]:
    ev = evidence.load_evidence(eid)
    if not ev or not ev.get("response"):
        return None
    resp = ev["response"]
    body = resp.get("body") or ""
    return {"source": "evidence", "evidence_id": eid, "url": webcore.sanitize_url(ev["request"]["url"]),
            "status": resp.get("status"), "headers": resp.get("headers") or {}, "body": body,
            "body_sha256": resp.get("body_sha256"), "length": resp.get("body_length", len(body)),
            "redirect_chain": ev.get("redirect_chain") or []}


async def _side_from_url(url: str, headers: Optional[dict], method: str, follow: bool) -> dict:
    r = await webcore.fetch(url, method=method, headers=headers, follow_redirects=follow, tool="http_diff")
    if r.get("status") != "ok":
        return {"error": r.get("denied_reason") or r.get("error"), "status_flag": r.get("status"),
                "url": webcore.sanitize_url(url)}
    return {"source": "live", "evidence_id": r["evidence_id"], "url": r["url"], "final_url": r["final_url"],
            "status": r["status_code"], "headers": dict(r["headers"]), "body": r["body_text"],
            "body_sha256": hashlib.sha256(r["body_bytes"]).hexdigest(),
            "length": len(r["body_bytes"]), "redirect_chain": r.get("redirect_chain", []),
            "redirect_blocked": r.get("redirect_blocked")}


async def http_diff(a_evidence_id: Optional[str] = None, b_evidence_id: Optional[str] = None,
                    url_a: Optional[str] = None, url_b: Optional[str] = None,
                    headers_a: Optional[dict] = None, headers_b: Optional[dict] = None,
                    method: str = "GET", follow_redirects: bool = True, ignore_volatile: bool = True,
                    max_diff_lines: int = 60, observe: bool = True, attach_to: Optional[str] = None,
                    parent_run_id: Optional[str] = None) -> dict:
    """Compare two HTTP responses — each side is an 'http' evidence id or a live
    URL (+ optional headers; url_b defaults to url_a so header variants can be
    compared). Reports status, header (added/removed/changed), content length,
    body (unified diff + similarity), redirect behaviour and fingerprints. The
    full comparison is stored as immutable evidence."""
    tool = "http_diff"
    args = {"a": a_evidence_id or webcore.sanitize_url(url_a or ""), "b": b_evidence_id or
            webcore.sanitize_url(url_b or url_a or ""), "method": method}
    if not ((a_evidence_id or url_a) and (b_evidence_id or url_b or url_a)):
        return {"status": "error", "message": "need side A (a_evidence_id|url_a) and side B (b_evidence_id|url_b)"}
    reason = webcore.method_gate(method, False)
    if reason:
        return webcore.denied(tool, url_a or a_evidence_id, args, reason, parent_run_id)
    url_b = url_b or (url_a if not b_evidence_id else None)
    sides = []
    for eid, url, hdrs in ((a_evidence_id, url_a, headers_a), (b_evidence_id, url_b, headers_b)):
        if eid:
            s = _side_from_evidence(eid)
            if s is None:
                return {"status": "error", "message": f"{eid} is not an http evidence record with a response"}
        else:
            reason = await webcore.full_gate(url)
            if reason:
                return webcore.denied(tool, url, args, reason, parent_run_id)
            s = await _side_from_url(url, hdrs, method, follow_redirects)
            if s.get("error"):
                out = {"status": "ran", "error": s["error"], "side": s,
                       "result": webcore.native_result(False, s["error"])}
                return webcore.finalize(tool, url, args, out, observe_flag=False, parent_run_id=parent_run_id)
        sides.append(s)
    a, b = sides

    def hnorm(h):
        return {k.lower(): str(v) for k, v in h.items()
                if not (ignore_volatile and k.lower() in _VOLATILE_HEADERS)}
    ha, hb = hnorm(a["headers"]), hnorm(b["headers"])
    hdiff = {"added": {k: hb[k] for k in hb if k not in ha},
             "removed": {k: ha[k] for k in ha if k not in hb},
             "changed": {k: {"a": ha[k], "b": hb[k]} for k in ha if k in hb and ha[k] != hb[k]}}
    hdiff = {sec: webcore.sanitize_headers(v) if sec != "changed" else
             {k: {"a": webcore.sanitize_headers({k: x["a"]})[k], "b": webcore.sanitize_headers({k: x["b"]})[k]}
              for k, x in v.items()} for sec, v in hdiff.items()}
    body_a, body_b = a.get("body") or "", b.get("body") or ""
    udiff = list(difflib.unified_diff(body_a.splitlines(), body_b.splitlines(), "A", "B", lineterm="", n=2))
    sim = difflib.SequenceMatcher(None, body_a[:200_000], body_b[:200_000]).ratio() if (body_a or body_b) else 1.0
    fa = webcore.fingerprint(a["status"], a["headers"], body_a.encode())
    fb = webcore.fingerprint(b["status"], b["headers"], body_b.encode())
    redir = {"a": [c.get("location") for c in a.get("redirect_chain", [])],
             "b": [c.get("location") for c in b.get("redirect_chain", [])],
             "a_blocked": a.get("redirect_blocked"), "b_blocked": b.get("redirect_blocked")}
    redir["same"] = redir["a"] == redir["b"]
    identical = a.get("body_sha256") == b.get("body_sha256") and a["status"] == b["status"] \
        and not any(hdiff.values())
    verdict = "identical" if identical else ("equivalent" if webcore.same_response(fa, fb) else "different")
    comparison = {
        "verdict": verdict,
        "status_code": {"a": a["status"], "b": b["status"], "same": a["status"] == b["status"]},
        "length": {"a": a["length"], "b": b["length"], "delta": (b["length"] or 0) - (a["length"] or 0)},
        "headers": hdiff, "redirects": redir,
        "body": {"same": a.get("body_sha256") == b.get("body_sha256"), "similarity": round(sim, 4),
                 "diff_lines": len(udiff)},
        "fingerprints": {"a": fa, "b": fb},
    }
    diff_ev = webcore.store_json("http_diff", tool, a.get("url") or "", {
        "a": {k: a.get(k) for k in ("source", "evidence_id", "url", "status")},
        "b": {k: b.get(k) for k in ("source", "evidence_id", "url", "status")},
        "comparison": comparison, "unified_diff": "\n".join(udiff)})
    out = {"status": "ran", "a": {k: a.get(k) for k in ("source", "evidence_id", "url")},
           "b": {k: b.get(k) for k in ("source", "evidence_id", "url")}, **comparison,
           "diff_preview": [webcore.sanitize_body(ln) for ln in udiff[:max_diff_lines]],
           "diff_truncated": len(udiff) > max_diff_lines, "diff_evidence_id": diff_ev,
           "result": webcore.native_result(True)}
    disc = [webcore.discovery(s["url"], source="http_diff", tool=tool, status=s["status"],
                              content_length=s["length"], evidence_ref=s.get("evidence_id"))
            for s in (a, b) if s.get("url")]
    obs = [{"title": f"http_diff {verdict}: {a.get('url')} vs {b.get('url')}",
            "dedup_key": f"http_diff|{a.get('evidence_id') or a.get('url')}|{b.get('evidence_id') or b.get('url')}",
            "evidence_ids": [diff_ev, a.get("evidence_id"), b.get("evidence_id")],
            "endpoint_urls": [d["normalized_url"] for d in disc if d]}]
    return webcore.finalize(tool, a.get("url") or "", args, out,
                            evidence_refs=[diff_ev, a.get("evidence_id"), b.get("evidence_id")],
                            discoveries=disc, observations=obs, observe_flag=observe, attach_to=attach_to,
                            parent_run_id=parent_run_id)


# =====================================================================
# screenshot_capture
# =====================================================================

_CHROMES = ["chromium", "google-chrome", "google-chrome-stable", "chromium-browser"]
# gowitness drives Chrome itself and cannot remove Chrome's implicit loopback
# proxy bypass, so it is only used when scope is not enforced (CTF mode).
_ENGINE_ORDER = ["gowitness", *_CHROMES, "firefox", "brave", "brave-browser"]


def _screenshot_engines(preferred: str = "auto") -> tuple[list[str], list[str]]:
    """Available engines in preference order. In bugbounty mode only engines
    whose EVERY request can be forced through the scope proxy are allowed."""
    notes = []
    order = list(_ENGINE_ORDER)
    if preferred != "auto":
        order = [preferred] + [o for o in order if o != preferred]
    avail = []
    for t in order:
        if t == "gowitness" and get_config().is_bugbounty:
            if depman.is_available(t):
                notes.append("gowitness skipped in bugbounty mode: its Chrome bypasses the proxy for "
                             "loopback; using a fully proxy-enforced browser instead")
            continue
        if depman.is_available(t):
            avail.append(t)
        elif t in ("gowitness", preferred):
            notes.append(_missing_note(t))
    return avail, notes


def _shot_cmd(eng: str, url: str, work: Path, png: Path, width: int, height: int, proxy_port: int) -> list[str]:
    from tools.scope_proxy import chromium_args, firefox_prefs
    if eng == "gowitness":
        return ["gowitness", "scan", "single", "--url", url, "--screenshot-path", str(work),
                "--write-none", "--screenshot-format", "png",
                "--chrome-proxy", f"http://127.0.0.1:{proxy_port}"]
    if eng == "firefox":
        prof = work / "ffprofile"
        prof.mkdir(exist_ok=True)
        (prof / "user.js").write_text(firefox_prefs(proxy_port))
        return ["firefox", "--headless", "--no-remote", "--profile", str(prof),
                "--window-size", f"{width},{height}", "--screenshot", str(png), url]
    return [eng, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
            *chromium_args(proxy_port),
            f"--user-data-dir={work / 'chrome-profile'}", f"--window-size={width},{height}",
            f"--screenshot={png}", url]


async def screenshot_capture(url: str, engine: str = "auto", width: int = 1280, height: int = 800,
                             timeout: int = 45, observe: bool = True, attach_to: Optional[str] = None,
                             parent_run_id: Optional[str] = None) -> dict:
    """Screenshot `url` into the engagement's immutable evidence store.

    EVERY browser request — the page, subresources, iframes, redirects,
    fetch/XHR, JavaScript navigation, WebSockets — is forced through a local
    scope-enforcing proxy (tools/scope_proxy.py) that applies the current scope
    + CNAME gate per request and blocks out-of-scope hosts. Fail-closed: if the
    proxy never saw the target request (possible bypass) the image is discarded.
    Engines: gowitness (CTF only), headless chromium/chrome, firefox, brave; the
    next engine is tried if one produces no image."""
    from tools.scope_proxy import ScopeProxy
    tool = "screenshot_capture"
    nurl = webcore.normalize_url(url) or url
    args = {"engine": engine, "width": width, "height": height}
    reason = await webcore.full_gate(nurl)
    if reason:
        return webcore.denied(tool, nurl, args, reason, parent_run_id)
    engines, notes = _screenshot_engines(engine)
    if not engines:
        out = {"status": "unavailable", "dependency_message": "; ".join(notes) +
               "; no headless browser (chromium/chrome/firefox/brave) found", "result": None}
        return webcore.finalize(tool, nurl, args, out, parent_run_id=parent_run_id)

    pre = await webcore.fetch(nurl, tool=tool)
    if pre.get("redirect_blocked"):
        return webcore.denied(tool, nurl, args, "redirect leaves scope: " + pre["redirect_blocked"]["reason"],
                              parent_run_id, extra={"preflight_evidence_id": pre.get("evidence_id")})
    final = pre.get("final_url") if pre.get("status") == "ok" else nurl
    if webcore.scope_gate(final):
        return webcore.denied(tool, final, args, webcore.scope_gate(final), parent_run_id)
    target_host = webcore.host_of(final)

    ev = blob = None
    eng = engines[0]
    attempts = []
    result: dict = {}
    proxy_logs = []
    for eng in engines[:3]:
        work = webcore.scratch_dir()
        png = work / "shot.png"
        try:
            async with ScopeProxy(tool=tool, rate_mode="native") as proxy:
                result = await run_command(_shot_cmd(eng, final, work, png, width, height, proxy.port),
                                           timeout=timeout, target=final)
                if result.get("denied"):
                    return webcore.denied(tool, final, args, result["denied_reason"], parent_run_id)
                if eng == "gowitness" and not any(work.glob("*.png")):  # gowitness v2 syntax
                    result = await run_command(["gowitness", "single", "--screenshot-path", str(work),
                                                "--chrome-proxy", proxy.url, final],
                                               timeout=timeout, target=final)
            proxy_logs.append({"engine": eng, "log": proxy.log})
            psum = proxy.summary()
            shots = [png] if png.exists() else sorted(work.glob("*.png"))
            bypass = bool(shots) and not proxy.saw_host(target_host)
            if shots and not bypass:
                ev = webcore.store_file(str(shots[0]), "screenshot", tool, final,
                                        meta={"engine": eng, "url": webcore.sanitize_url(final),
                                              "width": width, "height": height, "proxy": psum})
                blob = evidence.load_evidence(ev).get("blob_path") if ev else None
        finally:
            shutil.rmtree(work, ignore_errors=True)
        attempts.append({"engine": eng, "captured": bool(ev), "timed_out": result.get("timed_out"),
                         "returncode": result.get("returncode"), "proxy": psum,
                         "proxy_bypass_suspected": bypass})
        if ev:
            break
    plog_ev = webcore.store_json("proxy_log", tool, final, {"final_url": webcore.sanitize_url(final),
                                                            "attempts": proxy_logs})
    last_proxy = attempts[-1]["proxy"] if attempts else {}
    disc = [webcore.discovery(final, source="screenshot", tool=tool, status=pre.get("status_code"),
                              evidence_ref=ev or pre.get("evidence_id"))]
    out = {"status": "ran", "engine": eng, "attempts": attempts, "url": webcore.sanitize_url(final),
           "scope_proxy": {"enforced": True, **last_proxy, "log_evidence_id": plog_ev},
           "dependency_message": "; ".join(notes) or f"{eng} available",
           "screenshot_evidence_id": ev, "screenshot_path": blob,
           "preflight": {"status_code": pre.get("status_code"), "evidence_id": pre.get("evidence_id"),
                         "redirect_chain": pre.get("redirect_chain", [])},
           "captured": bool(ev),
           "note": None if ev else ("image discarded: target request never passed the scope proxy "
                                    "(bypass suspected)" if any(a["proxy_bypass_suspected"] for a in attempts)
                                    else "no engine produced an image (see attempts / result.stderr)"),
           "result": {**result, "stdout": str(result.get("stdout", ""))[:500],
                      "stderr": str(result.get("stderr", ""))[:500]}}
    obs = [{"title": f"screenshot of {webcore.sanitize_url(final)}",
            "dedup_key": f"screenshot|{webcore.normalize_url(final)}",
            "evidence_ids": [ev, pre.get("evidence_id")],
            "endpoint_urls": [d["normalized_url"] for d in disc if d]}] if ev else []
    if ev and last_proxy.get("blocked"):
        obs.append({"title": f"Page {webcore.sanitize_url(final)} attempts out-of-scope requests "
                             f"({last_proxy['blocked']} blocked)",
                    "dedup_key": f"screenshot|{webcore.normalize_url(final)}|offscope-requests",
                    "evidence_ids": [plog_ev], "endpoint_urls": [d["normalized_url"] for d in disc if d],
                    "notes": "Blocked by the scope proxy, never sent: " + ", ".join(
                        b["target"] for b in last_proxy.get("blocked_sample", []))})
    return webcore.finalize(tool, final, args, out, evidence_refs=[ev, pre.get("evidence_id"), plog_ev],
                            discoveries=disc, observations=obs, observe_flag=observe, attach_to=attach_to,
                            parent_run_id=parent_run_id)
