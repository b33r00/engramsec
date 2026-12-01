"""Engagement state, summary & resume (core architecture §4/§8, Step 2).

Lets Claude Code continue an investigation in a new session without reloading
history or repeating work. Independent implementation; study notes in
references/audit/state-resume.md.

    sessions/<slug>/state/
        checkpoint.json   compact resume state (< 4 KB, compact JSON)
        resume.md         the same state for humans/Claude (< 4 KB)
        hypotheses.json   hypothesis store (source of truth; also mirrored in the trace)
        progress.json     larger derived progress snapshot (not loaded by default)

Principles
* The checkpoint is DERIVED, never authoritative: it is rebuilt
  deterministically from the P5 trace, P4 findings, P6/P7 inventories, P8
  methodology status and the hypothesis store. Full history stays in the trace.
* It references, never duplicates: finding/artifact/run ids, counts, one-liners.
* Hard 4 KB budget: lowest-priority lists are trimmed first and every trim is
  recorded in `omitted` (the data itself stays in its store).
* Freshness: the checkpoint records the trace sequence number; any read with a
  newer trace (or newer hypotheses) rebuilds it. Automatic updates are hooked
  into trace.record() (tool executions, finding/methodology/hypothesis ops) and
  debounced; explicit session start/resume/completion always rebuild.
* Recovery: missing, corrupt or foreign (other engagement) checkpoints are
  quarantined and rebuilt; a corrupt hypotheses.json is rebuilt from the
  hypothesis snapshots recorded in the trace.
* Resume never executes tools; recommendations carry executed=false.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import session as sessionmod
from config import get_config

SCHEMA = "pentest-mcp/checkpoint/v1"
MAX_BYTES = 4000                 # "below 4 KB" for checkpoint.json and resume.md
AUTO_MIN_INTERVAL = 1.0          # seconds between automatic rebuilds per engagement
HYP_STATUSES = ("proposed", "investigating", "supported", "rejected", "inconclusive")
OPEN_HYP = ("proposed", "investigating")
REF_PREFIXES = ("ev-", "cap-", "fnd-", "run-", "evt-", "ep-", "srv-", "svc-")
_LEAD_RANK = {"high": 0, "medium": 1, "low": 2, "dead_end": 9}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
_FAILED = {"failed", "denied", "timeout", "missing_dependency"}

_local = threading.local()
_last_auto: dict = {}


class EngagementError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _slug(engagement: Optional[str]) -> str:
    slug = sessionmod._slugify(engagement) if engagement else sessionmod.get_current_engagement()
    if not slug:
        raise EngagementError("No active engagement. Call session_start() first (or pass engagement=).")
    return slug


def _state_dir(slug: str) -> Path:
    d = sessionmod.SESSIONS_DIR / slug / "state"
    d.mkdir(parents=True, exist_ok=True)
    return d


@contextmanager
def _locked(slug: str):
    lock = open(_state_dir(slug) / "state.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def _atomic_write(path: Path, text: str) -> None:
    import redaction
    text = redaction.redact_text(text)  # v1.0.1: checkpoints/resume.md never carry a credential
    tmp = path.with_name(path.name + f".tmp{os.getpid()}")
    tmp.write_text(text)
    tmp.replace(path)


def _compact(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, default=str)


def _quarantine(path: Path) -> Optional[str]:
    if not path.exists():
        return None
    dst = path.with_name(f"corrupt-{int(time.time() * 1000)}-{path.name}")
    path.replace(dst)
    return str(dst)


# ====================================================================== scope reference


def scope_ref() -> dict:
    """Identity of the scope currently governing the engagement."""
    import scope as scopemod
    cfg = get_config()
    pol, origin = scopemod.active_policy(cfg)
    if pol is None:
        return {"origin": origin, "sha256": None, "rules": 0}
    out = {"origin": origin, "rules": len(pol.allow) + len(pol.deny), "integrity_error": pol.integrity_error}
    if pol.sha256:  # scope file: SHA-256 of the preserved original
        out["sha256"] = pol.sha256
        return out
    entries = scopemod.active_inline_entries(cfg)
    if entries is None:  # defensive: unknown inline source -> normalized rules
        out["sha256"] = hashlib.sha256(_compact(pol.to_normalized()).encode()).hexdigest()
        return out
    out.update(scopemod.scope_identity(entries, strict=cfg.is_ctf))
    return out


def scope_hash_equal(stored: Optional[str], cur: dict) -> bool:
    """Stored checkpoint hash vs the current scope identity. A v1.0.0 checkpoint
    stored the legacy normalized-rules hash of the SAME entry list: that is the
    same scope, not a change."""
    if stored is None or cur.get("sha256") is None:
        return stored == cur.get("sha256")
    return stored in (cur.get("sha256"), cur.get("legacy_sha256"))


# ====================================================================== hypotheses


def _hyp_path(slug: str) -> Path:
    return _state_dir(slug) / "hypotheses.json"


def _rebuild_hyps_from_trace(slug: str) -> dict:
    import trace as tracemod
    hyps = {}
    for e in tracemod.list_events(engagement=slug):
        if e.get("tool") in ("hypothesis_add", "hypothesis_update"):
            snap = (e.get("args") or {}).get("hypothesis")
            if isinstance(snap, dict) and snap.get("id"):
                hyps[snap["id"]] = snap
    return hyps


def _load_hyps(slug: str) -> tuple[dict, Optional[str]]:
    p = _hyp_path(slug)
    if not p.exists():
        rebuilt = _rebuild_hyps_from_trace(slug)
        return rebuilt, ("rebuilt_from_trace" if rebuilt else None)
    try:
        data = json.loads(p.read_text())
        if not isinstance(data, dict) or data.get("engagement") not in (None, slug):
            raise ValueError("foreign or malformed hypotheses file")
        return dict(data.get("hypotheses") or {}), None
    except (ValueError, OSError):
        _quarantine(p)
        return _rebuild_hyps_from_trace(slug), "recovered_from_trace"


def _save_hyps(slug: str, hyps: dict) -> None:
    _atomic_write(_hyp_path(slug), json.dumps({"schema": "pentest-mcp/hypotheses/v1", "engagement": slug,
                                               "hypotheses": hyps}, indent=1, ensure_ascii=False))
    try:  # Step 4: keep the artifact index current
        import artifact_index
        artifact_index.touch(_hyp_path(slug), slug)
    except Exception:  # noqa: BLE001
        pass


def _validate_refs(refs, slug: str) -> tuple[list, list]:
    import evidence
    import inventory
    import service_inventory as si
    import trace as tracemod
    ok, bad = [], []
    for r in refs or []:
        r = str(r).strip()
        exists = False
        if not r.startswith(REF_PREFIXES):
            bad.append(f"{r}: unknown reference type (expected {', '.join(REF_PREFIXES)})")
            continue
        try:
            if r.startswith("ev-"):
                exists = evidence.load_evidence(r, slug) is not None
            elif r.startswith("cap-"):
                exists = evidence.get_capsule(r, slug) is not None
            elif r.startswith("fnd-"):
                exists = evidence.get_finding(r, slug) is not None
            elif r.startswith(("run-", "evt-")):
                exists = tracemod.get_event(r, slug) is not None
            elif r.startswith("ep-"):
                exists = inventory.get_endpoint(r, slug) is not None
            elif r.startswith(("srv-", "svc-")):
                exists = si.get(r, slug) is not None or r.startswith("svc-")
        except Exception:  # noqa: BLE001
            exists = False
        (ok if exists else bad).append(r if exists else f"{r}: not found in this engagement")
    return list(dict.fromkeys(ok)), bad


def _hyp_id(title: str, target: Optional[str]) -> str:
    return "hyp-" + hashlib.sha1(f"{title.strip().lower()}|{(target or '').strip().lower()}".encode()).hexdigest()[:10]


def _trace_hyp(tool: str, snap: dict, slug: str) -> None:
    import trace as tracemod
    tracemod.record_op(tool, "ran", {"hypothesis": snap, "id": snap["id"], "status": snap["status"]},
                       finding_refs=snap.get("related_findings", []), engagement=slug)


def hypothesis_add(title: str, description: str = "", target: Optional[str] = None, status: str = "proposed",
                   supporting: Optional[list] = None, contradicting: Optional[list] = None,
                   findings: Optional[list] = None, notes: Optional[str] = None,
                   engagement: Optional[str] = None) -> dict:
    """Record an investigation hypothesis (stable id from title+target; a
    duplicate merges). 'supported' requires at least one supporting evidence
    reference — scanner output never confirms a hypothesis by itself."""
    slug = _slug(engagement)
    if not title or not title.strip():
        return {"status": "error", "message": "title required"}
    if status not in HYP_STATUSES:
        return {"status": "error", "message": f"status must be one of {list(HYP_STATUSES)}"}
    sup, b1 = _validate_refs(supporting, slug)
    con, b2 = _validate_refs(contradicting, slug)
    fnd, b3 = _validate_refs(findings, slug)
    if b1 or b2 or b3:
        return {"status": "error", "message": "invalid references", "errors": b1 + b2 + b3}
    if any(not f.startswith("fnd-") for f in fnd):
        return {"status": "error", "message": "findings must be finding ids (fnd-...)"}
    hid = _hyp_id(title, target)
    with _locked(slug):
        hyps, _ = _load_hyps(slug)
        now = _now()
        h = hyps.get(hid)
        duplicate = h is not None
        if h is None:
            h = {"id": hid, "title": title.strip()[:200], "description": (description or "")[:2000],
                 "target": target, "status": "proposed", "supporting_refs": [], "contradicting_refs": [],
                 "related_findings": [], "notes": [], "history": [], "created_at": now, "updated_at": now}
            hyps[hid] = h
        h["supporting_refs"] = list(dict.fromkeys(h["supporting_refs"] + sup))
        h["contradicting_refs"] = list(dict.fromkeys(h["contradicting_refs"] + con))
        h["related_findings"] = list(dict.fromkeys(h["related_findings"] + fnd))
        if notes:
            h["notes"].append({"ts": now, "text": notes[:1000]})
        if status != h["status"] and (not duplicate or status != "proposed"):
            if status == "supported" and not h["supporting_refs"]:
                return {"status": "error", "message": "status 'supported' requires at least one supporting "
                                                      "evidence reference (ev-/fnd-/run-/...)"}
            h["history"].append({"ts": now, "from": h["status"], "to": status, "note": notes})
            h["status"] = status
        h["updated_at"] = now
        _save_hyps(slug, hyps)
        snap = dict(h)
    _trace_hyp("hypothesis_add", snap, slug)
    return {"status": "ok", "hypothesis": snap, "duplicate": duplicate}


def hypothesis_update(hypothesis_id: str, status: Optional[str] = None, add_supporting: Optional[list] = None,
                      add_contradicting: Optional[list] = None, add_findings: Optional[list] = None,
                      note: Optional[str] = None, description: Optional[str] = None,
                      engagement: Optional[str] = None) -> dict:
    """Change status / attach evidence / add a note. Every change is kept in
    the hypothesis history and mirrored to the trace."""
    slug = _slug(engagement)
    if status is not None and status not in HYP_STATUSES:
        return {"status": "error", "message": f"status must be one of {list(HYP_STATUSES)}"}
    sup, b1 = _validate_refs(add_supporting, slug)
    con, b2 = _validate_refs(add_contradicting, slug)
    fnd, b3 = _validate_refs(add_findings, slug)
    if b1 or b2 or b3:
        return {"status": "error", "message": "invalid references", "errors": b1 + b2 + b3}
    with _locked(slug):
        hyps, _ = _load_hyps(slug)
        h = hyps.get(hypothesis_id)
        if h is None:
            return {"status": "error", "message": f"no such hypothesis: {hypothesis_id}"}
        now = _now()
        h["supporting_refs"] = list(dict.fromkeys(h["supporting_refs"] + sup))
        h["contradicting_refs"] = list(dict.fromkeys(h["contradicting_refs"] + con))
        h["related_findings"] = list(dict.fromkeys(h["related_findings"] + [f for f in fnd if f.startswith("fnd-")]))
        if description is not None:
            h["description"] = description[:2000]
        if note:
            h["notes"].append({"ts": now, "text": note[:1000]})
        if status and status != h["status"]:
            if status == "supported" and not h["supporting_refs"]:
                return {"status": "error", "message": "status 'supported' requires at least one supporting "
                                                      "evidence reference (ev-/fnd-/run-/...)"}
            h["history"].append({"ts": now, "from": h["status"], "to": status, "note": note})
            h["status"] = status
        h["updated_at"] = now
        _save_hyps(slug, hyps)
        snap = dict(h)
    _trace_hyp("hypothesis_update", snap, slug)
    return {"status": "ok", "hypothesis": snap}


def hypothesis_list(status: Optional[str] = None, target: Optional[str] = None, open_only: bool = False,
                    limit: int = 50, full: bool = False, engagement: Optional[str] = None) -> dict:
    slug = _slug(engagement)
    hyps, recovered = _load_hyps(slug)
    if recovered and hyps:
        with _locked(slug):
            _save_hyps(slug, hyps)
    rows = list(hyps.values())
    if status:
        rows = [h for h in rows if h["status"] == status]
    if target:
        rows = [h for h in rows if target.lower() in (h.get("target") or "").lower()]
    if open_only:
        rows = [h for h in rows if h["status"] in OPEN_HYP]
    rows.sort(key=lambda h: h["updated_at"], reverse=True)
    counts = {s: sum(1 for h in hyps.values() if h["status"] == s) for s in HYP_STATUSES}
    page = rows[:max(1, int(limit))]
    out = {"status": "ok", "total": len(rows), "counts": counts,
           "hypotheses": page if full else [{"id": h["id"], "title": h["title"], "status": h["status"],
                                             "target": h.get("target"), "supporting": len(h["supporting_refs"]),
                                             "contradicting": len(h["contradicting_refs"]),
                                             "findings": h["related_findings"][:5], "updated_at": h["updated_at"]}
                                            for h in page]}
    if recovered:
        out["recovered"] = recovered
    return out


# ====================================================================== deterministic state build


def _trace_seq(slug: str) -> int:
    p = sessionmod.SESSIONS_DIR / slug / "trace.seq"
    try:
        return int(p.read_text() or "0")
    except (OSError, ValueError):
        return 0


def _hyp_mtime(slug: str) -> float:
    p = _hyp_path(slug)
    return p.stat().st_mtime if p.exists() else 0.0


def build_state(slug: str) -> tuple[dict, dict]:
    """(full checkpoint before size fitting, progress snapshot)."""
    import evidence
    import service_inventory as si
    import trace as tracemod
    cfg = get_config()
    state = sessionmod._load_state(slug) or {}
    events = tracemod.list_events(engagement=slug)
    # investigations: latest status per (tool, target) execution
    inv: dict = {}
    for e in events:
        if e.get("kind") != "execution":
            continue
        inv[(e.get("tool"), str(e.get("target")))] = e
    completed = [e for e in inv.values() if e.get("status") == "ran"]
    failed = [e for e in inv.values() if e.get("status") in _FAILED]
    completed.sort(key=lambda e: e.get("seq", 0), reverse=True)
    failed.sort(key=lambda e: e.get("seq", 0), reverse=True)
    last = events[-1] if events else None
    try:
        findings = evidence.list_findings(engagement=slug)
    except evidence.EvidenceError:
        findings = []
    live = [f for f in findings if f["lead_priority"] != "dead_end" and f["verification_status"] != "false_positive"]
    live.sort(key=lambda f: (_LEAD_RANK.get(f["lead_priority"], 5), _SEV_RANK.get(f["severity"], 5),
                             f.get("updated_at", "")))
    fcounts = {}
    for f in findings:
        fcounts[f["verification_status"]] = fcounts.get(f["verification_status"], 0) + 1
    hyps, _ = _load_hyps(slug)
    hopen = sorted([h for h in hyps.values() if h["status"] in OPEN_HYP],
                   key=lambda h: (h["status"] != "investigating", h["updated_at"]), reverse=False)
    hcounts = {s: sum(1 for h in hyps.values() if h["status"] == s) for s in HYP_STATUSES}
    svc_rows = si.query(limit=100000, full=True, engagement=slug).get("services", [])
    svc_top = [f"{s['host']}:{s['port']}/{s['proto']} {s.get('canonical') or s.get('name') or '?'}"
               f"{' ' + s['product'] if s.get('product') else ''}"
               f"{' ' + str(s['version'])[:20] if s.get('version') else ''}" for s in svc_rows]
    meth_summary, meth_next = None, []
    try:
        import methodology as methmod
        meth_summary = methmod.progress_summary(slug)
        nx = methmod.methodology_next(limit=3, engagement=slug, include_blocked=False, meter=False)
        meth_next = [{"skill": r["id"], "why": (r["why"] or [""])[0][:110],
                      "call": (r["actions"][0]["suggested_call"][:110] if r.get("actions") else None),
                      "done_before": bool(r.get("actions") and all(a.get("existing_artifacts") for a in r["actions"]))}
                     for r in nx.get("recommendations", [])]
        # prefer work that has not already produced artifacts (avoid repeating scans)
        meth_next.sort(key=lambda r: r["done_before"])
    except Exception:  # noqa: BLE001 - methodology is optional for the checkpoint
        pass
    svc_recs = [{"tool": r["tool"], "why": r["reason"][:110], "call": r["suggested_call"][:110]}
                for r in si.recommend(slug)["pending"][:3]]
    # relevant artifacts: evidence of key findings, hypotheses, latest completed runs
    arts: list[str] = []
    for f in live[:6]:
        arts += (f.get("evidence_ids") or [])[-1:]
    for h in hopen[:5]:
        arts += [r for r in h["supporting_refs"] if r.startswith("ev-")][-1:]
    for e in completed[:6]:
        arts += (e.get("evidence_refs") or [])[:1]
    arts = list(dict.fromkeys(a for a in arts if a))
    outstanding = []
    for h in hopen:
        outstanding.append(f"hypothesis {h['id']} ({h['status']}): {h['title'][:90]}")
    for sid in (meth_summary or {}).get("in_progress", []):
        outstanding.append(f"methodology in progress: {sid}")
    for r in meth_next:
        outstanding.append(f"methodology {r['skill']}: {r['why']}"
                           + (" (artifacts exist — review before re-running)" if r["done_before"] else ""))
    for r in svc_recs:
        outstanding.append(f"{r['tool']}: {r['why']}")
    n_cand = fcounts.get("candidate", 0) + fcounts.get("unverified", 0)
    if n_cand:
        outstanding.append(f"{n_cand} candidate/unverified finding(s) await verification")
    nxt = None
    inprog = (meth_summary or {}).get("in_progress", [])
    inv_h = [h for h in hopen if h["status"] == "investigating"]
    if inv_h:
        nxt = {"type": "hypothesis", "ref": inv_h[0]["id"], "text": f"continue investigating: {inv_h[0]['title'][:100]}"}
    elif inprog:
        nxt = {"type": "methodology", "ref": inprog[0], "text": f"continue skill {inprog[0]}"}
    elif meth_next:
        nxt = {"type": "methodology", "ref": meth_next[0]["skill"], "text": meth_next[0]["why"],
               "call": meth_next[0]["call"]}
    elif svc_recs:
        nxt = {"type": "service", "ref": svc_recs[0]["tool"], "text": svc_recs[0]["why"], "call": svc_recs[0]["call"]}
    elif n_cand:
        nxt = {"type": "verification", "text": "verify candidate findings (finding_list verification_status=candidate)"}
    cp = {
        "schema": SCHEMA, "engagement": slug, "target": state.get("target"), "mode": cfg.mode,
        "phase": state.get("phase"), "scope": scope_ref(), "updated_at": _now(),
        "trace_seq": _trace_seq(slug), "hyp_mtime": _hyp_mtime(slug),
        "last_activity": ({"ts": last.get("ts"), "tool": last.get("tool"), "status": last.get("status"),
                           "run_id": last.get("run_id")} if last else None),
        "counts": {"executions": sum(1 for e in events if e.get("kind") == "execution"),
                   "completed": len(completed), "failed": len(failed), "services": len(svc_rows),
                   "findings": fcounts, "hypotheses": hcounts,
                   "methodology": (meth_summary or {}).get("counts")},
        "next": nxt,
        "hypotheses_open": [{"id": h["id"], "s": h["status"], "t": h["title"][:80]} for h in hopen],
        "findings_key": [{"id": f["finding_id"], "p": f["lead_priority"], "v": f["verification_status"],
                          "t": f["title"][:80]} for f in live],
        "failed": [{"tool": e["tool"], "target": str(e.get("target"))[:60], "status": e["status"],
                    "run": e["run_id"]} for e in failed],
        "completed": [f"{e['tool']}@{str(e.get('target'))[:60]}" for e in completed],
        "outstanding": outstanding,
        "artifacts": arts,
        "services": svc_top,
        "omitted": {},
    }
    progress = {"schema": "pentest-mcp/progress/v1", "engagement": slug, "updated_at": cp["updated_at"],
                "trace_seq": cp["trace_seq"], "stages": tracemod.progress(slug).get("completed_stages"),
                "investigations": [{"tool": e["tool"], "target": e.get("target"), "status": e["status"],
                                    "run_id": e["run_id"], "ts": e.get("ts")}
                                   for e in sorted(inv.values(), key=lambda e: e.get("seq", 0))][-500:],
                "findings": fcounts, "hypotheses": hcounts, "methodology": meth_summary,
                "services": len(svc_rows)}
    return cp, progress


# order: first trimmed -> last trimmed (most important lists last)
_TRIM_ORDER = ["services", "completed", "artifacts", "failed", "findings_key", "outstanding", "hypotheses_open"]
_MIN_KEEP = {"services": 0, "completed": 0, "artifacts": 3, "failed": 2, "findings_key": 3, "outstanding": 3,
             "hypotheses_open": 3}


def fit(cp: dict, limit: int = MAX_BYTES) -> dict:
    """Trim lowest-priority lists until the compact JSON fits; record every
    omission so the reader knows where to look (the data stays in its store)."""
    cp = json.loads(_compact(cp))
    omitted = cp.setdefault("omitted", {})
    more_note = "omitted items remain in their stores: engagement_summary, hypothesis_list, finding_list, " \
                "trace_list, artifact_list, state/progress.json"
    cp["more"] = more_note  # reserve its space while trimming; removed again if nothing was omitted

    def size():
        return len(_compact(cp).encode())
    for field in _TRIM_ORDER:          # pass 1: down to the minimum per list
        while size() > limit and len(cp.get(field) or []) > _MIN_KEEP[field]:
            cp[field].pop()
            omitted[field] = omitted.get(field, 0) + 1
    for field in reversed(_TRIM_ORDER):  # pass 2: shorten long strings
        if size() <= limit:
            break
        for item in cp.get(field) or []:
            if isinstance(item, dict) and len(item.get("t", "")) > 40:
                item["t"] = item["t"][:40] + "…"
            elif isinstance(item, str) and len(item) > 60:
                idx = cp[field].index(item)
                cp[field][idx] = item[:60] + "…"
    for field in _TRIM_ORDER:          # pass 3: last resort, keep at least one
        while size() > limit and len(cp.get(field) or []) > 1:
            cp[field].pop()
            omitted[field] = omitted.get(field, 0) + 1
    if not omitted:
        cp.pop("more", None)
    return cp


def render_md(cp: dict, limit: int = MAX_BYTES) -> str:
    def make(c):
        L = [f"# Resume — {c['engagement']}",
             f"target `{c.get('target')}` · mode {c['mode']} · phase {c.get('phase')} · scope "
             f"{(c['scope'] or {}).get('origin')} `{str((c['scope'] or {}).get('sha256') or '-')[:12]}`",
             f"updated {c['updated_at'][:19]} · trace seq {c['trace_seq']}"]
        la = c.get("last_activity")
        if la:
            L.append(f"last activity: {la['tool']} ({la['status']}) {str(la.get('ts'))[:19]} `{la['run_id']}`")
        if c.get("next"):
            n = c["next"]
            L.append(f"\n**Next:** {n.get('text')}" + (f" → `{n['call']}`" if n.get("call") else "") + " *(not executed)*")
        cn = c["counts"]
        L.append(f"\n**Counts:** {cn['completed']} done, {cn['failed']} failed, {cn['services']} services, "
                 f"findings {cn['findings']}, hypotheses {cn['hypotheses']}")
        for title, field, fmt in [
            ("Open hypotheses", "hypotheses_open", lambda x: f"- `{x['id']}` [{x['s']}] {x['t']}"),
            ("Key findings", "findings_key", lambda x: f"- `{x['id']}` {x['p']}/{x['v']} {x['t']}"),
            ("Outstanding", "outstanding", lambda x: f"- {x}"),
            ("Failed", "failed", lambda x: f"- {x['tool']} @ {x['target']} — {x['status']} `{x['run']}`"),
            ("Completed", "completed", lambda x: f"- {x}"),
            ("Artifacts", "artifacts", lambda x: f"- `{x}`"),
            ("Services", "services", lambda x: f"- {x}")]:
            if c.get(field):
                L.append(f"\n## {title}")
                L += [fmt(x) for x in c[field]]
        if c.get("omitted"):
            L.append(f"\n_omitted (still stored): {c['omitted']}_")
        return "\n".join(L) + "\n"
    c = json.loads(_compact(cp))
    text = make(c)
    order = ["services", "completed", "artifacts", "failed", "findings_key", "outstanding", "hypotheses_open"]
    while len(text.encode()) > limit:
        field = next((f for f in order if len(c.get(f) or []) > 1), None)
        if field is None:
            text = text.encode()[:limit - 4].decode("utf-8", "ignore") + "…\n"
            break
        c[field].pop()
        c.setdefault("omitted", {})[field] = c["omitted"].get(field, 0) + 1
        text = make(c)
    return text


# ====================================================================== checkpoint API


def _previous(slug: str) -> Optional[dict]:
    p = _state_dir(slug) / "checkpoint.json"
    try:
        prev = json.loads(p.read_text())
        return prev if _verify(prev, slug) is None else None
    except (OSError, ValueError):
        return None


def checkpoint_create(engagement: Optional[str] = None, reason: str = "manual", note: Optional[str] = None,
                      acknowledge_scope_change: bool = False) -> dict:
    """Rebuild and atomically write checkpoint.json, resume.md, progress.json.
    A scope change since the previous checkpoint is recorded (scope_changed)
    and carried forward until a resume has presented it."""
    slug = _slug(engagement)
    with _locked(slug):
        prev = _previous(slug)
        cp, progress = build_state(slug)
        if prev is not None:
            ps, ns = (prev.get("scope") or {}).get("sha256"), cp["scope"].get("sha256")
            if scope_hash_equal(ps, cp["scope"]):
                if prev.get("scope_changed"):
                    cp["scope_changed"] = prev["scope_changed"]
                if prev.get("scope_established"):
                    cp["scope_established"] = prev["scope_established"]
            elif ps is None:
                # no scope before (fresh engagement / resume before session_start):
                # the FIRST scope is established, not changed
                cp["scope_established"] = {"to": ns, "at": _now()}
                if prev.get("scope_changed"):
                    cp["scope_changed"] = prev["scope_changed"]
            else:  # genuine change, incl. a scope that disappeared (ns None)
                cp["scope_changed"] = {"from": ps, "to": ns, "at": _now(), "acknowledged": False}
        if acknowledge_scope_change and cp.get("scope_changed"):
            cp["scope_changed"]["acknowledged"] = True
        cp["reason"] = reason
        if note:
            cp["note"] = note[:200]
        cp = fit(cp)
        md = render_md(cp)
        d = _state_dir(slug)
        _atomic_write(d / "checkpoint.json", _compact(cp))
        _atomic_write(d / "resume.md", md)
        _atomic_write(d / "progress.json", json.dumps(progress, indent=1, default=str))
    _last_auto[slug] = time.monotonic()
    if reason not in ("auto", "stale", "rebuild", "missing", "corrupted"):
        try:  # Step 6: explicit checkpoints are chained, with an append-only trace snapshot
            import evidence_integrity as ei
            ei._trace_snapshot(slug)
            ei.record_file("checkpoint", d / "checkpoint.json", slug, artifact_id="checkpoint",
                           meta={"reason": reason.split(":")[0]})
        except Exception:  # noqa: BLE001
            pass
    import metrics
    metrics.record("checkpoint", slug, bytes=len(_compact(cp).encode()), md_bytes=len(md.encode()),
                   reason=reason.split(":")[0])
    return {"status": "ok", "engagement": slug, "reason": reason,
            "checkpoint_bytes": len(_compact(cp).encode()), "resume_md_bytes": len(md.encode()),
            "omitted": cp.get("omitted", {}), "path": str(d / "checkpoint.json")}


def _verify(cp, slug: str) -> Optional[str]:
    if not isinstance(cp, dict) or cp.get("schema") != SCHEMA:
        return "corrupted"
    if cp.get("engagement") != slug:
        return "identity_mismatch"
    return None


def checkpoint_read(engagement: Optional[str] = None, markdown: bool = False) -> dict:
    """Load the checkpoint, rebuilding it when missing, corrupt, foreign or
    stale (trace advanced / hypotheses changed). Always < 4 KB."""
    slug = _slug(engagement)
    d = _state_dir(slug)
    p = d / "checkpoint.json"
    recovered = None
    cp = None
    if not p.exists():
        recovered = "missing"
    else:
        try:
            cp = json.loads(p.read_text())
            recovered = _verify(cp, slug)
        except (ValueError, OSError):
            recovered = "corrupted"
        if recovered:
            _quarantine(p)
            _quarantine(d / "resume.md") if recovered == "identity_mismatch" else None
            cp = None
    stale = cp is not None and (cp.get("trace_seq") != _trace_seq(slug) or cp.get("hyp_mtime") != _hyp_mtime(slug))
    if cp is None or stale or (markdown and not (d / "resume.md").exists()):
        checkpoint_create(slug, reason=recovered or ("stale" if stale else "rebuild"))
        cp = json.loads(p.read_text())
    out = {"status": "ok", "engagement": slug, "bytes": len(p.read_bytes())}
    if recovered:
        out["recovered"] = recovered
    if stale:
        out["refreshed"] = True
    if markdown:
        out["markdown"] = (d / "resume.md").read_text()
    else:
        out["checkpoint"] = cp
    return out


def on_trace_event(slug: Optional[str]) -> None:
    """Automatic, debounced checkpoint refresh after any trace event (tool
    execution, finding/methodology/hypothesis op). Never raises; reentrancy-safe."""
    if not slug or getattr(_local, "busy", False):
        return
    if time.monotonic() - _last_auto.get(slug, 0.0) < AUTO_MIN_INTERVAL:
        return  # a later read detects staleness through trace_seq and rebuilds
    _local.busy = True
    try:
        checkpoint_create(slug, reason="auto")
    except Exception:  # noqa: BLE001 - state upkeep must never break a tool
        pass
    finally:
        _local.busy = False


# ====================================================================== summary & resume


def _metrics_brief(slug: str) -> dict:
    try:
        import metrics
        m = metrics.metrics_summary(slug)
        e = m["efficiency"]
        return {"returned_via_mcp_bytes": m["measured_bytes"]["returned_via_mcp"],
                "stored_bytes": m["measured_bytes"]["stored_total"],
                "estimated_tokens_returned": m["estimated_tokens"]["returned_via_mcp"],
                "duplicate_scans_avoided": e["duplicate_scans_avoided"], "artifact_reads": m["artifacts"]["reads"],
                "output_flags_open": m["output_flags"]["open"], "executions": m["executions"]["by_status"],
                "detail": "metrics_summary"}
    except Exception:  # noqa: BLE001
        return {}


def engagement_summary(engagement: Optional[str] = None) -> dict:
    """Compact engagement overview (bounded): counts and top items, with ids
    to drill down via the existing tools."""
    import trace as tracemod
    slug = _slug(engagement)
    cp = checkpoint_read(slug)["checkpoint"]
    tsum = tracemod.summary(slug)
    raw = sessionmod.SESSIONS_DIR / slug / "raw"
    n_art = sum(1 for _ in raw.glob("ev-*.json")) if raw.exists() else 0
    import inventory
    st = inventory.stats(slug)
    return {"status": "ok", "engagement": slug, "target": cp.get("target"), "mode": cp["mode"],
            "phase": cp.get("phase"), "scope": cp["scope"], "last_activity": cp.get("last_activity"),
            "counts": {**cp["counts"], "artifacts": n_art,
                       "web_endpoints": st.get("endpoints") if st.get("status") == "ok" else 0,
                       "trace_events": tsum["total_events"], "trace_by_status": tsum["by_status"]},
            "metrics": _metrics_brief(slug),
            "next": cp.get("next"), "open_hypotheses": cp["hypotheses_open"][:10],
            "key_findings": cp["findings_key"][:10], "outstanding": cp["outstanding"][:10],
            "failed": cp["failed"][:10], "omitted_in_checkpoint": cp.get("omitted", {}),
            "drill_down": "hypothesis_list · finding_list · service_inventory · endpoint_inventory · "
                          "artifact_list · trace_list · methodology_status"}


def engagement_resume(engagement: Optional[str] = None) -> dict:
    """Resume workflow — read-only, never executes a tool:
    1 load checkpoint (recovering if needed) · 2 verify identity + scope hash ·
    3 compact findings/services · 4 outstanding hypotheses · 5 metadata of the
    relevant artifacts only · 6 present state · 7 recommend next actions."""
    import trace as tracemod
    slug = _slug(engagement)
    rd = checkpoint_read(slug)
    cp = rd["checkpoint"]
    cur = scope_ref()
    stored = cp.get("scope") or {}
    match = scope_hash_equal(stored.get("sha256"), cur)
    scope_check = {"stored_sha256": stored.get("sha256"), "current_sha256": cur.get("sha256"),
                   "match": match, "origin": cur.get("origin")}
    if match and stored.get("sha256") and stored.get("sha256") != cur.get("sha256"):
        scope_check["note"] = "checkpoint hash was in the v1.0.0 format for the same scope entries (no change)"
    warnings = []
    changed = cp.get("scope_changed") or {}
    pending = bool(changed) and not changed.get("acknowledged")
    if pending:  # a genuine change recorded between checkpoints, not yet presented
        scope_check["match"] = False
        scope_check.update({"pending_change": True, "changed_from": changed.get("from"),
                            "changed_to": changed.get("to"), "changed_at": changed.get("at")})
    if cp.get("scope_established"):
        scope_check["established"] = cp["scope_established"]
    if stored.get("sha256") and cur.get("sha256") is None:
        warnings.append("SCOPE MISSING — the checkpoint recorded a scope but none is active now; "
                        "nothing is authorized until it is restored (fail-closed).")
    elif not match or pending:
        warnings.append("SCOPE CHANGED since earlier work — previous work may no longer be authorized; "
                        "all recommendations below use the CURRENT scope.")
    if cur.get("integrity_error"):
        warnings.append(cur["integrity_error"])
    if rd.get("recovered"):
        warnings.append(f"checkpoint was {rd['recovered']} — rebuilt deterministically from the stores")
    hyps = hypothesis_list(open_only=True, limit=10, engagement=slug)
    arts = []
    try:
        import artifact_index as ai
        want = list(cp.get("artifacts", [])[:8])
        if want:
            rows = ai.get_docs(want, slug)
            arts = [{k: rows[i].get(k) for k in ("id", "name", "type", "tool", "target", "scope_status", "summary")}
                    for i in want if i in rows]
    except Exception:  # noqa: BLE001
        pass
    nxt = []
    try:
        import methodology as methmod
        r = methmod.methodology_next(limit=3, engagement=slug, include_blocked=False, meter=False)
        nxt = [{"skill": x["id"], "why": (x["why"] or [""])[0], "suggested_call":
                (x["actions"][0]["suggested_call"] if x.get("actions") else None),
                "existing_artifacts": bool(x.get("actions") and x["actions"][0].get("existing_artifacts"))}
               for x in r.get("recommendations", [])]
    except Exception:  # noqa: BLE001
        pass
    tracemod.record_op("engagement_resume", "ran", {"scope_match": scope_check["match"],
                                                     "recovered": rd.get("recovered")}, engagement=slug)
    checkpoint_create(slug, reason="resume", acknowledge_scope_change=True)
    res = {"status": "ok", "engagement": slug, "identity_verified": True, "scope_check": scope_check,
            "warnings": warnings, "target": cp.get("target"), "mode": cp["mode"], "phase": cp.get("phase"),
            "last_activity": cp.get("last_activity"), "counts": cp["counts"],
            "key_findings": cp["findings_key"][:8], "services": cp["services"][:10],
            "open_hypotheses": hyps["hypotheses"], "failed": cp["failed"][:5],
            "relevant_artifacts": arts, "outstanding": cp["outstanding"][:8],
            "recommended_next": nxt, "checkpoint_next": cp.get("next"),
            "executed": False,
            "policy": "Resume is read-only: nothing was executed. Read artifacts with artifact_read only when "
                      "needed; decide the next action yourself."}
    import metrics
    metrics.record("resume", slug, bytes=len(json.dumps(res, default=str).encode()))
    return res
