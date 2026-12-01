"""Suspicious-output detection (core architecture Step 3, "output-quality flag").

Annotates tool results with structured, review-only flags. A flag is a hint
that the OUTPUT may be misleading (wildcards, soft-404s, malformed or huge
output, identical responses, odd HTTP patterns, scope anomalies). It is never
a finding and never verifies anything: flags do not create or change findings,
do not change scope decisions and do not alter execution.

Each flag: id, type, reason (no raw output), tool, target, source_artifact
(evidence id), run_id, ts, requires_review, status.

Store: sessions/<slug>/metrics/flags.ndjson (append-only). Review decisions are
appended as update records; the current state is folded on read. A flag type
+ signature that an analyst marked false_positive is recorded as
`suppressed` (requires_review=false, linked to the decision) on later
occurrences instead of nagging again.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import re
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import session as sessionmod

FLAG_TYPES = ("wildcard_response", "fake_404", "malformed_output", "large_output", "repeated_identical",
              "unusual_http", "scope_anomaly")
REVIEW_STATUSES = ("open", "acknowledged", "false_positive", "resolved", "suppressed")
LARGE_OUTPUT_CHARS = 1_000_000
MIN_ROWS = 10                 # never judge distributions on fewer rows (false-positive guard)
_NOT_FOUND_TITLE = re.compile(r"\b(404|not\s+found|page\s+not\s+found|does\s+not\s+exist)\b", re.I)
_NMAP_TOOLS = {"nmap_scan", "scan_quick", "scan_tcp", "scan_udp"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _path(slug: str) -> Path:
    d = sessionmod.SESSIONS_DIR / slug / "metrics"
    d.mkdir(parents=True, exist_ok=True)
    return d / "flags.ndjson"


@contextmanager
def _locked(slug: str):
    lock = open(_path(slug).with_suffix(".lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def _inner(out: dict) -> dict:
    r = out.get("result") if isinstance(out, dict) else None
    return r if isinstance(r, dict) else {}


def _rows(out: dict) -> list[dict]:
    for k in ("results", "rows", "hits", "discoveries"):
        v = out.get(k)
        if isinstance(v, list) and v and isinstance(v[0], dict) and "status" in v[0]:
            return v
    return []


# ====================================================================== detectors (pure)


def detect(tool: str, target: str, out: dict, history: Optional[list] = None) -> list[dict]:
    """Return [{type, reason, signature}] for one tool result. Pure function of
    the structured result (and optionally prior trace events for the same tool);
    reasons carry counts/ids only, never response bodies."""
    if not isinstance(out, dict):
        return []
    flags = []

    def add(t, reason, sig):
        flags.append({"type": t, "reason": reason[:300], "signature": sig})

    inner = _inner(out)
    status = out.get("status")

    # --- scope anomalies (also on denied runs)
    if status == "denied" or inner.get("denied"):
        why = str(inner.get("denied_reason") or out.get("reason") or "")
        if re.search(r"scope|exclu|unscoped|out[_ ]of[_ ]scope", why, re.I):
            add("scope_anomaly", f"execution denied by scope policy: {why[:160]}", "denied")
        return flags
    roos = out.get("redirects_out_of_scope") or []
    if roos:
        add("scope_anomaly", f"{len(roos)} discovered path(s) redirect OUT of scope (not followed)", "redirect_oos")
    if isinstance(out.get("scope_filtered_words"), int) and out["scope_filtered_words"] > 0:
        add("scope_anomaly", f"{out['scope_filtered_words']} wordlist entries removed by path-restricted scope; "
                             "coverage is intentionally partial", "wordlist_filtered")
    rb = (out.get("counts") or {}).get("redirects_blocked") if isinstance(out.get("counts"), dict) else None
    if isinstance(rb, int) and rb > 0:
        add("scope_anomaly", f"{rb} redirect(s) toward out-of-scope locations were blocked", "redirects_blocked")
    blocked = out.get("blocked_out_of_scope") or out.get("offscope_blocked")
    if isinstance(blocked, (int, list)) and (blocked if isinstance(blocked, int) else len(blocked)):
        n = blocked if isinstance(blocked, int) else len(blocked)
        add("scope_anomaly", f"{n} out-of-scope request(s) were blocked during the run", "blocked")

    # --- wildcard responses (web length analysis / DNS wildcard)
    la = out.get("length_analysis") or {}
    for w in la.get("wildcard_suspected") or []:
        add("wildcard_response", f"{w.get('count')} responses share status {w.get('status')} and length "
                                 f"{w.get('length')} — catch-all behaviour; those rows were filtered",
            f"web|{w.get('status')}|{w.get('length')}")
    if out.get("catch_all"):
        add("wildcard_response", f"{len(out['catch_all'])} catch-all virtual-host cluster(s): many Host "
                                 "values return the same page", "vhost_catch_all")
    wd = out.get("wildcard_dns")
    if isinstance(wd, dict) and wd.get("detected"):
        add("wildcard_response", "wildcard DNS detected: random labels resolve, bulk subdomain A-records "
                                 "cannot be trusted", "dns")

    # --- fake 404 (soft-404): calibration probes for random paths did not return 404
    base = out.get("baseline") or []
    soft = [b for b in base if isinstance(b, dict) and b.get("status") not in (None, 404, 410)]
    if base and len(soft) == len(base):
        sts = sorted({str(b.get("status")) for b in soft})
        add("fake_404", f"random non-existent paths returned {', '.join(sts)} instead of 404 — soft-404; "
                        "hits matching the baseline were filtered, remaining hits need manual review",
            "baseline|" + ",".join(sts))
    fpr = out.get("fingerprint") if isinstance(out.get("fingerprint"), dict) else {}
    title = out.get("title") or fpr.get("title")
    code = out.get("status_code") or out.get("http_status") or fpr.get("status")
    if code == 200 and isinstance(title, str) and _NOT_FOUND_TITLE.search(title):
        add("fake_404", "HTTP 200 response whose page title says 'not found' — soft-404 page", "title")

    # --- malformed scanner output
    for k in ("parse_error", "parse_errors"):
        v = out.get(k) or inner.get(k)
        if v:
            n = len(v) if isinstance(v, list) else 1
            add("malformed_output", f"parser reported {n} error(s) while reading tool output", "parse_error")
    stdout = inner.get("stdout")
    if isinstance(stdout, str):
        if "\x00" in stdout:
            add("malformed_output", "tool output contains NUL bytes (binary or corrupted output)", "nul")
        if tool in _NMAP_TOOLS and inner.get("returncode") == 0 and stdout.strip() \
                and "Nmap done" not in stdout and "context_compacted" not in inner:
            add("malformed_output", "nmap exited 0 but output lacks the 'Nmap done' trailer — possibly "
                                    "truncated or interrupted", "nmap_trailer")

    # --- unexpectedly large output
    total = 0
    for key in ("stdout", "stderr"):
        cc = (inner.get("context_compacted") or {}).get(key)
        if isinstance(cc, dict):
            total += int(cc.get("total_chars") or 0)
        elif isinstance(inner.get(key), str):
            total += len(inner[key])
    if total > LARGE_OUTPUT_CHARS:
        add("large_output", f"{total} characters of raw output — kept in evidence, not in context; "
                            "check for error loops or catch-all responses", "size")

    # --- repeated identical responses + unusual HTTP patterns (row distributions)
    rows = _rows(out)
    if len(rows) >= MIN_ROWS:
        grp = Counter((r.get("status"), r.get("length")) for r in rows)
        (st, ln), c = grp.most_common(1)[0]
        if c >= MIN_ROWS and c >= 0.8 * len(rows) and not la.get("wildcard_suspected"):
            add("repeated_identical", f"{c}/{len(rows)} returned responses are identical "
                                      f"(status {st}, length {ln})", f"rows|{st}|{ln}")
        locs = Counter(r.get("redirect") or r.get("redirect_location") for r in rows
                       if r.get("redirect") or r.get("redirect_location"))
        if locs:
            loc, lc = locs.most_common(1)[0]
            if lc >= MIN_ROWS and lc >= 0.8 * len(rows):
                add("unusual_http", f"{lc}/{len(rows)} responses redirect to the same location "
                                    "(login wall or catch-all redirect)", "same_redirect")
    hist = out.get("status_histogram") or {}
    if hist:
        tot = sum(int(v) for v in hist.values())
        if tot >= MIN_ROWS:
            def share(pred):
                return sum(int(v) for k, v in hist.items() if pred(str(k))) / tot
            if share(lambda k: k in ("429", "503")) >= 0.2:
                add("unusual_http", "≥20% of responses are 429/503 — target is rate limiting or "
                                    "overloaded; results are incomplete (no evasion attempted)", "throttle")
            if share(lambda k: k.startswith("5")) >= 0.5:
                add("unusual_http", "≥50% of responses are 5xx — server errors dominate; results unreliable",
                    "5xx")
            if share(lambda k: k == "403") >= 0.9:
                add("unusual_http", "≥90% of responses are 403 — blanket deny (WAF/ACL); discovered paths "
                                    "may not exist", "403")

    # --- the same output on several different targets (cross-run, catch-all infrastructure)
    if history:
        cur = out.get("_output_sha256")
        same = {e.get("target") for e in history if cur and e.get("output_sha256") == cur
                and e.get("target") != target and e.get("tool") == tool}
        if cur and len(same) >= 2 and len(str((inner.get("stdout") or ""))) > 200:
            add("repeated_identical", f"byte-identical output already produced for {len(same)} other target(s) "
                                      "with this tool — shared catch-all/proxy response?", "cross_target")
    return flags


# ====================================================================== persistence


def _fid(slug, t, run_id, sig) -> str:
    return "flg-" + hashlib.sha1(f"{slug}|{t}|{run_id}|{sig}".encode()).hexdigest()[:12]


def _fp(t: str, tool: str, target: str, sig: str) -> str:
    return hashlib.sha1(f"{t}|{tool}|{target}|{sig}".encode()).hexdigest()[:16]


def _fold(slug: str) -> dict:
    p = _path(slug)
    flags: dict = {}
    if not p.exists():
        return flags
    for ln in p.read_text().splitlines():
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if r.get("record") == "flag":
            flags[r["id"]] = r
        elif r.get("record") == "review" and r.get("id") in flags:
            f = flags[r["id"]]
            f["status"] = r["status"]
            f["requires_review"] = r["status"] == "open"
            f.setdefault("reviews", []).append({k: r[k] for k in ("ts", "status", "note") if k in r})
    return flags


def annotate(tool: str, target: str, out: dict, run_id: Optional[str], evidence_id: Optional[str],
             engagement: Optional[str] = None) -> list[dict]:
    """Detect, persist and return compact flags for one finished tool run.
    Never raises; never touches findings/scope/execution."""
    try:
        slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
        if not slug:
            return []
        history = None
        if isinstance(out, dict) and out.get("_output_sha256"):
            import trace as tracemod
            history = [e for e in tracemod.list_events(engagement=slug, tool=tool)
                       if e.get("kind") == "execution" and e.get("run_id") != run_id][-200:]
        found = detect(tool, target, out, history)
        if not found:
            return []
        import evidence
        import metrics
        with _locked(slug):
            existing = _fold(slug)
            dismissed = {f["fingerprint"]: f["id"] for f in existing.values() if f.get("status") == "false_positive"}
            lines, compact = [], []
            for f in found:
                fid = _fid(slug, f["type"], run_id, f["signature"])
                if fid in existing:
                    continue
                fp = _fp(f["type"], tool, str(target), f["signature"])
                sup = dismissed.get(fp)
                rec = {"record": "flag", "id": fid, "type": f["type"], "reason": evidence.sanitize_text(f["reason"]),
                       "tool": tool, "target": evidence.sanitize_text(str(target))[:200],
                       "source_artifact": evidence_id, "run_id": run_id, "ts": _now(),
                       "requires_review": sup is None, "status": "suppressed" if sup else "open",
                       "fingerprint": fp, "suppressed_by": sup, "verified_vulnerability": False}
                lines.append(json.dumps(rec, separators=(",", ":")) + "\n")
                compact.append({"id": fid, "type": f["type"], "reason": rec["reason"],
                                "requires_review": rec["requires_review"]})
            if lines:
                with open(_path(slug), "a") as fh:
                    fh.writelines(lines)
        for c in compact:
            metrics.record("output_flag", slug, type=c["type"], tool=tool)
        return compact
    except Exception:  # noqa: BLE001 - flagging must never break a tool
        return []


# ====================================================================== query API


def _slug(engagement):
    slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
    if not slug:
        raise ValueError("No active engagement. Call session_start() first.")
    return slug


def counts(engagement: Optional[str] = None) -> dict:
    flags = _fold(_slug(engagement))
    c = Counter(f["status"] for f in flags.values())
    return {"total": len(flags), **{s: c.get(s, 0) for s in REVIEW_STATUSES}}


def output_flags_list(status: Optional[str] = None, type: Optional[str] = None, tool: Optional[str] = None,
                      requires_review: Optional[bool] = None, limit: int = 20, offset: int = 0,
                      engagement: Optional[str] = None) -> dict:
    try:
        slug = _slug(engagement)
    except ValueError as e:
        return {"status": "error", "message": str(e)}
    rows = sorted(_fold(slug).values(), key=lambda f: f["ts"], reverse=True)
    if status:
        rows = [f for f in rows if f["status"] == status]
    if type:
        rows = [f for f in rows if f["type"] == type]
    if tool:
        rows = [f for f in rows if f["tool"] == tool]
    if requires_review is not None:
        rows = [f for f in rows if f["requires_review"] == requires_review]
    page = rows[offset: offset + max(1, min(int(limit), 200))]
    return {"status": "ok", "total": len(rows), "counts": counts(slug), "offset": offset,
            "flags": [{k: f.get(k) for k in ("id", "type", "tool", "target", "status", "requires_review",
                                             "source_artifact", "ts")} | {"reason": f["reason"][:140]}
                      for f in page],
            "note": "Flags describe output quality only; they are never verified vulnerabilities."}


def output_flags_show(flag_id: str, engagement: Optional[str] = None) -> dict:
    try:
        slug = _slug(engagement)
    except ValueError as e:
        return {"status": "error", "message": str(e)}
    f = _fold(slug).get(flag_id)
    if not f:
        return {"status": "error", "message": f"no such flag: {flag_id}"}
    out = {k: v for k, v in f.items() if k != "record"}
    out["read_source_with"] = f"artifact_read('{f['source_artifact']}')" if f.get("source_artifact") else None
    return {"status": "ok", "flag": out}


def output_flag_review(flag_id: str, status: str, note: Optional[str] = None,
                       engagement: Optional[str] = None) -> dict:
    """Record an analyst decision (acknowledged | false_positive | resolved | open).
    Append-only; false_positive suppresses identical future flags."""
    if status not in ("open", "acknowledged", "false_positive", "resolved"):
        return {"status": "error", "message": "status must be open|acknowledged|false_positive|resolved"}
    try:
        slug = _slug(engagement)
    except ValueError as e:
        return {"status": "error", "message": str(e)}
    import evidence
    with _locked(slug):
        if flag_id not in _fold(slug):
            return {"status": "error", "message": f"no such flag: {flag_id}"}
        rec = {"record": "review", "id": flag_id, "status": status, "ts": _now(),
               "note": evidence.sanitize_text(note)[:500] if note else None}
        with open(_path(slug), "a") as fh:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    return {"status": "ok", "flag": output_flags_show(flag_id, slug)["flag"]}
