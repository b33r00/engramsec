"""Execution trace & investigation-state management (P5), built on P4 evidence.

An append-only, engagement-specific record of how an investigation progressed:
every tool execution attempt (ran / failed / denied / missing dependency /
timeout), with references to the evidence and findings it produced.

Design
------
* One trace event per logical tool call. Emission happens at the CORE TOOL
  layer (via finalize_tool), never inside the runner — the runner is too
  granular (a single dns_lookup fans out into many dig subqueries, plus tmux
  plumbing) and emitting there would duplicate/flood. Nested tools pass a label
  so only the outermost records (scan_quick -> nmap_scan emits once, as
  "scan_quick").
* Append-only NDJSON under the engagement dir, guarded by an flock so concurrent
  CLI/MCP processes stay ordered and atomic. Stable, monotonic event ids.
* Secrets are redacted (shared with evidence.py) before anything is written.
  Raw evidence stays immutable and separate; traces only REFERENCE it.
* Replay and resume are read-only: they reconstruct state and never re-run a
  command. Any explicit rerun goes back through the policy-enforced runner
  (evidence.verify_finding), never through replay.

If there is no active engagement, recording is a silent no-op so tools stay
usable stand-alone (consistent with the evidence module).
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import evidence
import session as sessionmod
from config import get_config

EXEC_STATUSES = {"ran", "failed", "denied", "missing_dependency", "timeout"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _paths(engagement: Optional[str]) -> Optional[dict]:
    base = sessionmod.engagement_dir(engagement)
    if base is None:
        return None
    return {"trace": base / "trace.ndjson", "seq": base / "trace.seq",
            "lock": base / "trace.lock", "progress": base / "progress.json"}


# ---- append-only, concurrency-safe event log ----


_NO_REDACT = {"event_id", "run_id", "seq", "ts", "parent_run_id", "output_sha256", "evidence_refs",
              "finding_refs", "started_at", "ended_at", "kind", "status", "tool", "mode", "engagement"}


def _redact_event(event: dict) -> dict:
    """v1.0.1: the final guard before a trace line is written — registered
    secrets and credential patterns are removed from every free-text field
    (args, command, target, policy reasons, notes)."""
    import redaction
    return {k: (v if k in _NO_REDACT else redaction.deep_redact(v)) for k, v in event.items()}


def record(event: dict, engagement: Optional[str] = None) -> Optional[dict]:
    """Append one event atomically under an exclusive lock. Assigns a stable,
    monotonic event_id and (if absent) a run_id. No-op without an engagement."""
    paths = _paths(engagement)
    if paths is None:
        return None
    lock = open(paths["lock"], "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        seq = 0
        if paths["seq"].exists():
            try:
                seq = int(paths["seq"].read_text() or "0")
            except ValueError:
                seq = 0
        seq += 1
        paths["seq"].write_text(str(seq))
        run_id = event.get("run_id") or f"run-{seq:06d}-{uuid.uuid4().hex[:6]}"
        full = {**_redact_event(event), "event_id": f"evt-{seq:06d}", "seq": seq,
                "run_id": run_id, "ts": _now()}
        with open(paths["trace"], "a") as f:
            f.write(json.dumps(full, default=str) + "\n")
            f.flush()
            os.fsync(f.fileno())
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    try:  # Step 2: keep the compact engagement checkpoint fresh (debounced, never raises)
        import engagement as engmod
        engmod.on_trace_event(paths["trace"].parent.name)
    except Exception:  # noqa: BLE001
        pass
    return full


# ---- status / hash derivation from a standard tool result ----


def _inner(out: dict) -> dict:
    r = out.get("result") if isinstance(out, dict) else None
    return r if isinstance(r, dict) else {}


def derive_status(out: dict) -> tuple[str, Optional[str], str]:
    """Return (status, policy_reason, policy_decision) from a tool's result dict,
    covering ran/failed/denied/missing_dependency/timeout."""
    status = out.get("status") if isinstance(out, dict) else None
    inner = _inner(out)
    if status == "denied" or inner.get("denied"):
        reason = inner.get("denied_reason") or (out.get("reason") if isinstance(out, dict) else None)
        return "denied", reason, "denied"
    if status in ("unavailable",):
        return "missing_dependency", None, "allowed"
    if inner.get("timed_out"):
        return "timeout", None, "allowed"
    rc = inner.get("returncode")
    if rc is None and str(inner.get("stderr", "")).startswith("binary not found"):
        return "missing_dependency", None, "allowed"
    if rc is not None and rc != 0:
        return "failed", None, "allowed"
    # status 'ran' (command rc==0, or structured tools with no returncode)
    return "ran", None, "allowed"


def _output_hash(out: dict) -> str:
    inner = _inner(out)
    if "stdout" in inner or "stderr" in inner:
        blob = str(inner.get("stdout", "")) + str(inner.get("stderr", ""))
    else:
        # structured tool (e.g. dns): hash the meaningful output minus volatile ts
        clean = {k: v for k, v in out.items() if k not in ("timestamp", "run_id", "finding_id")} \
            if isinstance(out, dict) else out
        blob = json.dumps(clean, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def _sanitize_args(args: Optional[dict]) -> dict:
    out = {}
    for k, v in (args or {}).items():
        out[k] = evidence.sanitize_text(str(v)) if isinstance(v, str) else v
    return out


def record_tool_run(tool: str, target: str, args: Optional[dict], out: dict,
                    parent_run_id: Optional[str] = None, evidence_refs: Optional[list] = None,
                    finding_refs: Optional[list] = None, engagement: Optional[str] = None) -> Optional[dict]:
    """Build and append a trace event for one tool execution, deriving status,
    policy decision and the SHA-256 output hash from the result."""
    status, policy_reason, policy_decision = derive_status(out)
    inner = _inner(out)
    cfg = get_config()
    event = {
        "kind": "execution",
        "parent_run_id": parent_run_id,
        "engagement": sessionmod.get_current_engagement() if engagement is None else sessionmod._slugify(engagement),
        "target": target,
        "mode": cfg.mode,
        "tool": tool,
        "args": _sanitize_args(args),
        "command": evidence.sanitize_cmd(inner["cmd"]) if inner.get("cmd") else None,
        "started_at": inner.get("started_at"),
        "ended_at": _now(),
        "duration_s": inner.get("duration_s"),
        "exit_code": inner.get("returncode"),
        "status": status,
        "policy_decision": policy_decision,
        "policy_reason": policy_reason,
        "evidence_refs": list(evidence_refs or []),
        "finding_refs": list(finding_refs or []),
        "output_sha256": _output_hash(out),
    }
    ev = record(event, engagement)
    if ev:
        try:  # Step 3 metrics (observe only)
            import metrics
            metrics.record("tool_execution", engagement, tool=tool, status=status, run_id=ev.get("run_id"))
        except Exception:  # noqa: BLE001
            pass
    return ev


def record_shell(input_text: str, status: str, reason: Optional[str] = None,
                 session_id: Optional[str] = None, engagement: Optional[str] = None) -> Optional[dict]:
    """Trace a shell policy decision / send. Input is redacted (never store raw
    secrets). status is 'ran' (sent) or 'denied'."""
    cfg = get_config()
    event = {
        "kind": "shell",
        "engagement": sessionmod.get_current_engagement(),
        "mode": cfg.mode,
        "tool": "shell_send",
        "args": {"session_id": session_id, "input": evidence.sanitize_text(input_text)},
        "status": status,
        "policy_decision": "denied" if status == "denied" else "allowed",
        "policy_reason": reason,
        "output_sha256": hashlib.sha256(evidence.sanitize_text(input_text).encode()).hexdigest(),
    }
    return record(event, engagement)


def record_op(tool: str, status: str, args: Optional[dict] = None,
              finding_refs: Optional[list] = None, engagement: Optional[str] = None) -> Optional[dict]:
    """Trace a non-execution investigation op (finding/evidence management)."""
    cfg = get_config()
    event = {
        "kind": "op",
        "engagement": sessionmod.get_current_engagement(),
        "mode": cfg.mode,
        "tool": tool,
        "args": _sanitize_args(args),
        "status": status,
        "policy_decision": "allowed",
        "finding_refs": list(finding_refs or []),
    }
    return record(event, engagement)


# ---- context compaction (large raw output never auto-loaded into the model) ----

CONTEXT_TEXT_LIMIT = 6000      # stdout/stderr longer than this are previewed
CONTEXT_HEAD, CONTEXT_TAIL = 3500, 1500
CONTEXT_LIST_LIMIT = 100       # top-level lists longer than this are cut to CONTEXT_LIST_KEEP
CONTEXT_LIST_KEEP = 50


def _spill(text: str) -> str:
    """No engagement => no evidence store; keep the full text in output_dir so
    compaction never loses data."""
    d = Path(get_config().output_dir).resolve() / "untracked-output"
    d.mkdir(parents=True, exist_ok=True)
    p = d / (hashlib.sha256(text.encode()).hexdigest()[:16] + ".txt")
    if not p.exists():
        p.write_text(text)
    return str(p)


def compact_for_context(out: dict, evidence_id: Optional[str]) -> dict:
    """Replace oversized stdout/stderr with head+tail and an artifact pointer,
    and cut oversized top-level lists. The full data is already in immutable
    evidence (or spilled to a local file without an engagement)."""
    if not isinstance(out, dict):
        return out
    inner = out.get("result") if isinstance(out.get("result"), dict) else None
    if inner is not None:
        for key in ("stdout", "stderr"):
            txt = inner.get(key)
            if isinstance(txt, str) and len(txt) > CONTEXT_TEXT_LIMIT:
                where = {"evidence_id": evidence_id,
                         "read_with": f"artifact_read('{evidence_id}', field='{key}', offset={CONTEXT_HEAD})"} \
                    if evidence_id else {"path": _spill(txt)}
                omitted = len(txt) - CONTEXT_HEAD - CONTEXT_TAIL
                inner[key] = (txt[:CONTEXT_HEAD] + f"\n... [{omitted} chars omitted from context; full "
                              f"output: {where.get('evidence_id') or where.get('path')}] ...\n"
                              + txt[-CONTEXT_TAIL:])
                inner.setdefault("context_compacted", {})[key] = {"total_chars": len(txt), **where}
    for k, v in list(out.items()):
        if isinstance(v, list) and len(v) > CONTEXT_LIST_LIMIT:
            out[k] = v[:CONTEXT_LIST_KEEP]
            out[f"{k}_compacted"] = {"total": len(v), "returned": CONTEXT_LIST_KEEP,
                                     "evidence_id": evidence_id,
                                     "read_with": f"artifact_read('{evidence_id}', field='output.{k}')"
                                     if evidence_id else None}
    return out


# ---- the single tail shared by every core tool ----


def finalize_tool(tool: str, target: str, args: Optional[dict], out: dict,
                  attach_to: Optional[str] = None, observe: bool = False,
                  parent_run_id: Optional[str] = None, engagement: Optional[str] = None,
                  extra_evidence_refs: Optional[list] = None,
                  extra_finding_refs: Optional[list] = None) -> dict:
    """One place that both (P4) captures evidence/findings and (P5) records the
    execution trace, then annotates `out` with run_id / finding_id. Core tools
    call this instead of hand-rolling their tail, so emission happens exactly
    once per tool call.

    extra_evidence_refs / extra_finding_refs let richer tools (P6 web
    enumeration) attach the raw artifacts and observations they created
    themselves to the same single trace event."""
    exec_ev = evidence.record_execution_evidence(tool, target, out, engagement=engagement)
    finding = evidence.capture_tool_output(tool, target, out, attach_to, observe, engagement=engagement)
    finding_id = finding["finding_id"] if finding else None
    if exec_ev:
        ev_refs = [exec_ev["evidence_id"]]
    elif finding and finding.get("evidence_ids"):
        ev_refs = [finding["evidence_ids"][-1]]
    else:
        ev_refs = []
    ev_refs = list(dict.fromkeys(ev_refs + list(extra_evidence_refs or [])))
    f_refs = list(dict.fromkeys(([finding_id] if finding_id else []) + list(extra_finding_refs or [])))
    ev = record_tool_run(tool, target, args, out,
                         parent_run_id=parent_run_id,
                         evidence_refs=ev_refs,
                         finding_refs=f_refs,
                         engagement=engagement)
    if ev:
        out["run_id"] = ev["run_id"]
        for fid in f_refs:
            evidence.link_run(fid, ev["run_id"], engagement)
    if finding_id:
        out["finding_id"] = finding_id
    try:  # Step 3: review-only output-quality flags (never findings, never affect execution/scope)
        import output_flags
        probe = dict(out)
        probe["_output_sha256"] = ev.get("output_sha256") if ev else None
        flags = output_flags.annotate(tool, target, probe, ev.get("run_id") if ev else None,
                                      ev_refs[0] if ev_refs else None, engagement)
        if flags:
            out["output_flags"] = flags
    except Exception:  # noqa: BLE001
        pass
    return compact_for_context(out, exec_ev["evidence_id"] if exec_ev else None)


# ---- read-only queries ----


def _read_events(engagement: Optional[str]) -> list[dict]:
    paths = _paths(engagement)
    if paths is None or not paths["trace"].exists():
        return []
    events = []
    for line in paths["trace"].read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    events.sort(key=lambda e: e.get("seq", 0))
    return events


def list_events(engagement: Optional[str] = None, status: Optional[str] = None,
                tool: Optional[str] = None, limit: Optional[int] = None) -> list[dict]:
    events = _read_events(engagement)
    if status:
        events = [e for e in events if e.get("status") == status]
    if tool:
        events = [e for e in events if e.get("tool") == tool]
    if limit:
        events = events[-limit:]
    return events


def get_event(run_id_or_event_id: str, engagement: Optional[str] = None) -> Optional[dict]:
    for e in _read_events(engagement):
        if e.get("run_id") == run_id_or_event_id or e.get("event_id") == run_id_or_event_id:
            return e
    return None


_SCAN_TOOLS = {"scan_quick", "scan_tcp", "scan_udp", "nmap"}
_DNS_TOOLS = {"dns_lookup", "dns_resolve", "subdomain_enum", "dns_zone_transfer"}
_WEB_TOOLS = {"http_probe", "web_dir_scan", "ffuf_fuzz", "nikto_scan",
              # P6 web enumeration & attack-surface discovery
              "vhost_enum", "sitemap_build", "http_repeat", "http_diff",
              "screenshot_capture"}
_SVC_TOOLS = {"smb_enum", "ftp_enum", "snmp_enum", "ssh_enum", "smtp_enum", "ldap_enum", "rdp_enum"}
_FAILED_STATUSES = {"failed", "denied", "timeout", "missing_dependency"}
_OPEN_PORT_RE = re.compile(r"(\d{1,5})/(tcp|udp)\s+open\s+(\S+)")


def replay(engagement: Optional[str] = None, run_id: Optional[str] = None,
           include_output: bool = False) -> dict:
    """Read-only reconstruction of the investigation. Rebuilds the execution
    sequence, tool calls, targets, statuses, evidence/finding references and
    failed/denied operations from the append-only trace. NEVER re-runs a
    command. With include_output, loads referenced evidence stdout (read-only)."""
    events = _read_events(engagement)
    if run_id:
        events = [e for e in events if e.get("run_id") == run_id
                  or e.get("parent_run_id") == run_id]
    steps = []
    for e in events:
        step = {
            "seq": e.get("seq"),
            "run_id": e.get("run_id"),
            "parent_run_id": e.get("parent_run_id"),
            "ts": e.get("ts"),
            "tool": e.get("tool"),
            "target": e.get("target"),
            "status": e.get("status"),
            "policy_decision": e.get("policy_decision"),
            "command": e.get("command"),
            "output_sha256": e.get("output_sha256"),
            "evidence_refs": e.get("evidence_refs", []),
            "finding_refs": e.get("finding_refs", []),
            "failed_or_denied": e.get("status") in _FAILED_STATUSES,
        }
        if include_output and e.get("evidence_refs"):
            ev = evidence.load_evidence(e["evidence_refs"][0], engagement)
            if ev:
                step["output_preview"] = str(ev.get("stdout", ""))[:2000]
        steps.append(step)
    return {
        "status": "ok",
        "engagement": sessionmod.get_current_engagement() if engagement is None else engagement,
        "read_only": True,
        "note": "Reconstruction only — no commands were re-run. Use finding_verify "
                "for an explicit, policy-enforced rerun.",
        "count": len(steps),
        "replay": steps,
    }


def _discovered_from_evidence(events: list[dict], engagement: Optional[str]) -> tuple[list, list]:
    """Best-effort extraction of discovered services (from scan output) and
    subdomains (from DNS output) by reading referenced immutable evidence."""
    services, subdomains = {}, set()
    for e in events:
        if e.get("status") != "ran":
            continue
        for eid in e.get("evidence_refs", []):
            ev = evidence.load_evidence(eid, engagement)
            if not ev:
                continue
            if e.get("tool") in _SCAN_TOOLS:
                for m in _OPEN_PORT_RE.finditer(str(ev.get("stdout", ""))):
                    port, proto, svc = m.group(1), m.group(2), m.group(3)
                    services[f"{port}/{proto}"] = {"port": int(port), "proto": proto, "service": svc}
            if e.get("tool") in _DNS_TOOLS:
                out = ev.get("output", {})
                for rec in out.get("hosts", []) if isinstance(out, dict) else []:
                    if isinstance(rec, dict) and rec.get("hostname"):
                        subdomains.add(rec["hostname"])
    return sorted(services.values(), key=lambda s: s["port"]), sorted(subdomains)


def progress(engagement: Optional[str] = None) -> dict:
    """Investigation-state snapshot: completed stages, discovered services /
    subdomains, findings, failed investigations and outstanding tasks —
    computed from the append-only trace + evidence + findings. Read-only."""
    events = _read_events(engagement)
    ran_tools = {e["tool"] for e in events if e.get("status") == "ran"}
    stages = {
        "network_scan": bool(ran_tools & _SCAN_TOOLS),
        "dns_enumeration": bool(ran_tools & _DNS_TOOLS),
        "web_enumeration": bool(ran_tools & _WEB_TOOLS),
        "service_enumeration": bool(ran_tools & _SVC_TOOLS),
    }
    services, subdomains = _discovered_from_evidence(events, engagement)
    failed = [{"run_id": e["run_id"], "tool": e["tool"], "target": e.get("target"),
               "status": e["status"], "policy_reason": e.get("policy_reason")}
              for e in events if e.get("status") in _FAILED_STATUSES]

    findings = evidence.list_findings(engagement=engagement)
    candidates = [f for f in findings if f["verification_status"] == "candidate"]
    dead_ends = [f for f in findings if f["lead_priority"] == "dead_end"]
    high = [f for f in findings if f["lead_priority"] == "high"]
    outstanding = [
        {"finding_id": f["finding_id"], "title": f["title"], "target": f["target"],
         "lead_priority": f["lead_priority"], "verification_status": f["verification_status"]}
        for f in findings
        if f["lead_priority"] != "dead_end" and f["verification_status"] in ("candidate", "unverified")
    ]
    web_inv = None
    try:  # P6 attack-surface inventory (counts only — query endpoint_inventory for details)
        import inventory as invmod  # lazy: optional module, no load-time coupling
        st = invmod.stats(engagement)
        if st.get("status") == "ok":
            web_inv = {k: st[k] for k in ("services", "endpoints", "vhosts", "external_refs", "cached_runs")}
    except Exception:  # noqa: BLE001 - progress must never fail on an optional view
        web_inv = None
    svc = None
    try:  # P7 service inventory (counts + pending recommendations, compact)
        import service_inventory as simod
        st = simod.stats(engagement)
        if st.get("status") == "ok":
            pend = simod.recommend(engagement)["pending"]
            svc = {"services": st["services"], "hosts": st["hosts"], "enumerated": st["enumerated"],
                   "with_cves": st["with_cves"],
                   "pending_recommendations": [{"tool": r["tool"], "reason": r["reason"],
                                                "suggested_call": r["suggested_call"]} for r in pend[:10]]}
    except Exception:  # noqa: BLE001
        svc = None
    meth = None
    try:  # P8 methodology progress (persisted per engagement)
        import methodology as methmod
        meth = methmod.progress_summary(engagement)
    except Exception:  # noqa: BLE001
        meth = None
    return {
        "status": "ok",
        "engagement": sessionmod.get_current_engagement() if engagement is None else engagement,
        "methodology": meth,
        "web_inventory": web_inv,
        "service_inventory": svc,
        "completed_stages": stages,
        "discovered_services": services,
        "discovered_subdomains": subdomains,
        "findings_total": len(findings),
        "findings_high_priority": len(high),
        "findings_candidate": len(candidates),
        "dead_ends": [{"finding_id": f["finding_id"], "title": f["title"]} for f in dead_ends],
        "failed_investigations": failed,
        "outstanding_tasks": outstanding,
        "total_executions": len(events),
    }


def resume(engagement: Optional[str] = None) -> dict:
    """Reconstruct the investigation context for Claude Code to continue from.
    Read-only: presents state and suggested-but-not-executed next angles. Never
    runs any tool just because a session is resumed."""
    prog = progress(engagement)
    state = sessionmod.get_current_session() if engagement is None else sessionmod._load_state(
        sessionmod._slugify(engagement))
    suggestions = []
    if not prog["completed_stages"]["network_scan"]:
        suggestions.append("No network scan recorded yet — scan_quick is a sensible first step.")
    if prog["completed_stages"]["network_scan"] and not prog["completed_stages"]["web_enumeration"] \
            and any(s["service"].startswith("http") or s["port"] in (80, 443, 8080, 8443)
                    for s in prog["discovered_services"]):
        suggestions.append("HTTP service(s) discovered but no web enumeration recorded yet.")
    meth = prog.get("methodology") or {}
    if meth.get("in_progress"):
        suggestions.append("Methodology in progress: " + ", ".join(meth["in_progress"][:5])
                           + " — methodology_status / methodology_next to continue.")
    elif not meth:
        suggestions.append("No methodology progress recorded — methodology_next() gives context-aware next steps.")
    for r in ((prog.get("service_inventory") or {}).get("pending_recommendations") or [])[:5]:
        suggestions.append(f"{r['reason']} -> {r['suggested_call']} recommended (not executed).")
    wi = prog.get("web_inventory") or {}
    if wi.get("endpoints"):
        suggestions.append(f"{wi['endpoints']} web endpoint(s) already inventoried across "
                           f"{wi['services']} service(s) — query endpoint_inventory before re-scanning.")
    if prog["findings_candidate"]:
        suggestions.append(f"{prog['findings_candidate']} candidate finding(s) await verification "
                           "(finding_verify — explicit, policy-enforced).")
    return {
        "status": "ok",
        "read_only": True,
        "note": "Resumed context only — nothing was executed. Decide the next action from this state.",
        "engagement": prog["engagement"],
        "target": (state or {}).get("target"),
        "mode": get_config().mode,
        "scope": (state or {}).get("scope", []),
        "phase": (state or {}).get("phase"),
        "progress": prog,
        "suggested_next_angles": suggestions,
    }


def summary(engagement: Optional[str] = None) -> dict:
    events = _read_events(engagement)
    by_status, by_tool = {}, {}
    for e in events:
        by_status[e.get("status", "?")] = by_status.get(e.get("status", "?"), 0) + 1
        by_tool[e.get("tool", "?")] = by_tool.get(e.get("tool", "?"), 0) + 1
    return {
        "status": "ok",
        "engagement": sessionmod.get_current_engagement() if engagement is None else engagement,
        "total_events": len(events),
        "by_status": by_status,
        "by_tool": by_tool,
        "first_ts": events[0]["ts"] if events else None,
        "last_ts": events[-1]["ts"] if events else None,
    }
