"""pentest-mcp: adaptive MCP server for authorized HackTheBox engagements.

Scope reminder: every tool here runs real scanners/brute-forcers against
whatever target string it's given. Only point it at hosts you're authorized
to test — an HTB VPN target you've spawned, or a box/challenge you own.

Dependency handling: each scan tool asks DependencyManager whether the
preferred binary is available before running anything. By default this is
report-only (PENTEST_MCP_AUTO_INSTALL=0) — a missing tool is reported with
an install hint and, where configured, a working alternative is used instead.
See dependency_manager.py and tools_config.yml.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")  # must run before DependencyManager()/HTBClient() read os.environ

from mcp.server import MCPServer

import artifacts as artifactsmod
import methodology as methmod
import scope as scopemod
import engagement as engmod
import config as configmod
import evidence as evidencemod
import session as sessionmod
import trace as tracemod
import shell as shellmod
import writeup as writeupmod
from dependency_manager import DependencyManager
from htb_api import HTBAuthError, HTBClient
from tools import dns as dnsmod
from tools import jwt_analyze as jwtmod
from tools import recon, web
from tools import web_surface
import cve as cvemod
from tools.services import ftp as svc_ftp, ldap as svc_ldap, rdp as svc_rdp, smb as svc_smb
from tools.services import smtp as svc_smtp, snmp as svc_snmp, ssh as svc_ssh
from tools.services.inventory_api import service_inventory as _service_inventory

mcp = MCPServer("pentest-mcp")
depman = DependencyManager()

# ---- v1.0.1: secret-safe tool boundary ----
# Every MCP tool is wrapped ONCE at registration: credential arguments are
# registered in the ephemeral redaction registry BEFORE the tool body runs (so
# no trace/evidence/log write can see them), responses never echo a registered
# secret or an operator command-line credential, and exception text is
# redacted (the exception chain, which may hold argv, is not propagated).
import functools as _functools
import inspect as _inspect

import redaction as _redaction

SECRET_ARGS = {"password", "community", "v3_auth_pass", "v3_priv_pass", "passphrase"}
_mcp_tool = mcp.tool


def _register_call_secrets(fn, args, kwargs) -> None:
    try:
        bound = _inspect.signature(fn).bind_partial(*args, **kwargs).arguments
    except TypeError:
        bound = kwargs
    user = bound.get("username")
    for k, v in bound.items():
        if k in SECRET_ARGS and v:
            _redaction.register_secret(v, user)


def _safe_response(r):
    r = _redaction.deep_redact_registered(r)
    if isinstance(r, dict):
        for holder in (r, r.get("result") if isinstance(r.get("result"), dict) else None):
            if holder is not None and isinstance(holder.get("cmd"), list):
                holder["cmd"] = _redaction.redact_argv(holder["cmd"])
    return r


def _secret_safe(fn):
    if _inspect.iscoroutinefunction(fn):
        @_functools.wraps(fn)
        async def aw(*args, **kwargs):
            _register_call_secrets(fn, args, kwargs)
            try:
                return _safe_response(await fn(*args, **kwargs))
            except Exception as e:  # noqa: BLE001
                raise RuntimeError(_redaction.safe_error(e)) from None
        return aw

    @_functools.wraps(fn)
    def sw(*args, **kwargs):
        _register_call_secrets(fn, args, kwargs)
        try:
            return _safe_response(fn(*args, **kwargs))
        except Exception as e:  # noqa: BLE001
            raise RuntimeError(_redaction.safe_error(e)) from None
    return sw


def _tool(*dargs, **dkwargs):
    deco = _mcp_tool(*dargs, **dkwargs)

    def register(fn):
        deco(_secret_safe(fn))
        return fn
    return register


mcp.tool = _tool

# ---- Step 5: optional tool groups (off by default; enable explicitly) ----
# PENTEST_MCP_TOOL_GROUPS=htb,writeup (or 'all'); PENTEST_MCP_ENABLE_HTB=1 enables 'htb'.
# Disabled groups are not registered (no names/schemas in Claude's context); the
# functions stay intact and core/local CTF operation never depends on them.
import os as _os

TOOL_GROUPS = {g.strip().lower() for g in _os.environ.get("PENTEST_MCP_TOOL_GROUPS", "").split(",") if g.strip()}
if _os.environ.get("PENTEST_MCP_ENABLE_HTB", "").lower() in ("1", "true", "yes"):
    TOOL_GROUPS.add("htb")
OPTIONAL_TOOLS: dict = {}


def _optional_tool(group: str):
    def deco(fn):
        enabled = group in TOOL_GROUPS or "all" in TOOL_GROUPS
        OPTIONAL_TOOLS[fn.__name__] = {"group": group, "enabled": enabled}
        return mcp.tool()(fn) if enabled else fn
    return deco


def _install_response_meter() -> None:
    """Step 3: measure the bytes of every MCP tool response actually returned
    to Claude (serialized result), per tool. Observe-only; never alters it."""
    import metrics
    tm = mcp._tool_manager
    orig = tm.call_tool

    async def call_tool(name, arguments, *a, **kw):
        result = await orig(name, arguments, *a, **kw)
        try:
            if hasattr(result, "model_dump_json"):
                n = len(result.model_dump_json(exclude_none=True).encode())
            else:
                n = len(json.dumps(result, default=str).encode())
            metrics.record("mcp_response", tool=name, bytes=n)
        except Exception:  # noqa: BLE001
            pass
        return result
    tm.call_tool = call_tool


_install_response_meter()

_STATUS_TOOLS = [
    "nmap", "rustscan", "masscan",
    "gobuster", "feroxbuster", "ffuf", "wfuzz", "dirsearch",
    "nikto", "whatweb",
    "katana", "gau", "gowitness", "chromium", "firefox",
    "smbclient", "rpcclient", "enum4linux-ng", "snmpwalk", "snmpget", "ssh", "ssh-keyscan",
    "sqlmap", "hydra", "medusa", "john", "hashcat",
    "smbclient", "enum4linux", "netcat", "ncat", "socat",
]


# ---- mode / config ----


@mcp.tool()
def config_status() -> dict:
    """Show the effective recon config: mode (ctf/bugbounty), scope, whether
    intrusive enumeration is allowed, flag extraction state, rate limit, and
    flag patterns. Pull this to know what the current mode will and won't do."""
    out = configmod.get_config().summary()
    out["tool_groups"] = {"enabled": sorted(TOOL_GROUPS),
                          "optional": {g: sorted(n for n, v in OPTIONAL_TOOLS.items() if v["group"] == g)
                                       for g in sorted({v["group"] for v in OPTIONAL_TOOLS.values()})},
                          "enable_with": "PENTEST_MCP_TOOL_GROUPS=htb,writeup,shell (restart the MCP server)"}
    return out


@mcp.tool()
def set_mode(mode: str, scope: Optional[list[str]] = None) -> dict:
    """Switch mode: 'ctf' (lab; intrusive enumeration + flag extraction allowed) or 'bugbounty' (scope
    enforced, empty scope denies everything, enumeration only). Never exploits."""
    if mode not in configmod.VALID_MODES:
        return {"status": "error", "message": f"mode must be one of {sorted(configmod.VALID_MODES)}"}
    cur = configmod.get_config()
    overrides = {"mode": mode, "scope": scope}
    if scope is not None:  # an inline scope belongs to the current engagement only
        overrides["scope_owner"] = sessionmod.get_current_engagement()
    cfg = cur.with_overrides(**overrides)
    configmod.set_config(cfg)
    return {"status": "ok", "config": cfg.summary()}


@mcp.tool()
def dependency_status() -> dict:
    """Report the local environment (distro/init system) and availability of
    every configured pentest tool, without installing or modifying anything."""
    resolutions = depman.check_all(_STATUS_TOOLS)
    return {
        "environment": depman.environment_summary(),
        "tools": [
            {
                "tool": r.requested,
                "available": r.available,
                "usable_alternative": r.tool_to_use if not r.available else None,
                "message": r.message,
                "install_hint": r.install_hint,
            }
            for r in resolutions
        ],
    }


# ---- session / engagement state ----


@mcp.tool()
def session_start(engagement: str, target: str, phase: str = "recon",
                  scope: Optional[list[str]] = None, scope_file: Optional[str] = None) -> dict:
    """Start/resume a local engagement (no HTB API). CTF: scope defaults to the target host; pass `scope`
    to add. Bug bounty: scope REQUIRED (`scope` or `scope_file` YAML, stored with SHA-256); fails
    closed; discovered assets never auto-authorized."""
    return sessionmod.session_start(engagement, target, phase, scope, scope_file)


def _eng(fn, *a, **kw) -> dict:
    try:
        return fn(*a, **kw)
    except engmod.EngagementError as e:
        return {"status": "error", "message": str(e)}


def _ei(fn, *a, **kw) -> dict:
    import evidence_integrity as ei
    try:
        return fn(*a, **kw)
    except ei.IntegrityError as e:
        return {"status": "error", "message": str(e)}


@mcp.tool()
def evidence_verify(full: bool = False, anchor: Optional[str] = None, engagement: Optional[str] = None) -> dict:
    """Verify the SHA-256 hash chain, evidence/capsule/finding/trace hashes, references and ownership;
    anchor=<file> detects a rebuilt chain. Incremental (full=True re-hashes all). Report saved locally."""
    import evidence_integrity as ei
    return _ei(ei.evidence_verify, engagement, full, anchor)


@mcp.tool()
def evidence_integrity_status(engagement: Optional[str] = None) -> dict:
    """Integrity counts: evidence files verified/missing/modified, valid/invalid capsules, events, chain
    head, overall status."""
    import evidence_integrity as ei
    return _ei(ei.evidence_integrity_status, engagement)


@mcp.tool()
def evidence_manifest(export: bool = True, seq_from: Optional[int] = None, limit: int = 20,
                      event: Optional[str] = None, issues_only: bool = False,
                      engagement: Optional[str] = None) -> dict:
    """Export the integrity manifest to a local file (path returned, not content) and/or return a small
    filtered page of chain events (seq_from, event type, issues_only)."""
    import evidence_integrity as ei
    return _ei(ei.evidence_manifest, engagement, export, seq_from, limit, event, issues_only)


@mcp.tool()
def evidence_anchor(out_path: Optional[str] = None, engagement: Optional[str] = None) -> dict:
    """Export the current chain head (anchor). Keep a copy outside the engagement directory; only an
    independent anchor can reveal a fully rebuilt chain."""
    import evidence_integrity as ei
    return _ei(ei.evidence_anchor, engagement, out_path)


def _sk(fn, *a, **kw) -> dict:
    import skills as skillsmod
    try:
        return fn(*a, **kw)
    except skillsmod.SkillError as e:
        return {"status": "error", "message": str(e)}


@mcp.tool()
def skill_suggest(limit: int = 4, engagement: Optional[str] = None) -> dict:
    """Rank the native Claude Code skills (.claude/skills) for the current engagement state (services,
    endpoints, JWTs, findings, flags, mode, scope) and list reusable artifacts first. Executes nothing."""
    import skills as skillsmod
    return _sk(skillsmod.skill_suggest, engagement, limit)


@mcp.tool()
def skill_context(name: str, engagement: Optional[str] = None) -> dict:
    """First call of every native skill: mode-filtered methodology ids (+reference names), matching
    methodology_next steps, trees, reusable artifacts, relevant findings. Flags loads not justified now."""
    import skills as skillsmod
    return _sk(skillsmod.skill_context, name, engagement)


@mcp.tool()
async def context_report(engagement: Optional[str] = None) -> dict:
    """Measured context budget: CLAUDE.md, native skill metadata/bodies, methodology bytes, MCP tool
    metadata vs the pre-Step-5 baseline, engagement skill/methodology loads. Tokens are estimates."""
    import skills as skillsmod
    meta = skillsmod.tool_metadata(await mcp.list_tools())
    return _sk(skillsmod.context_report, engagement, meta)


@mcp.tool()
def metrics_summary(engagement: Optional[str] = None) -> dict:
    """Usage/token-efficiency metrics: measured bytes stored/returned, ESTIMATED tokens, executions by
    status, artifact reads/search/reuse, cache hits, skill/methodology/resume sizes, output flags."""
    import metrics
    return metrics.metrics_summary(engagement)


@mcp.tool()
def metrics_export(event: Optional[str] = None, since: Optional[str] = None, fmt: str = "ndjson",
                   limit: int = 0, engagement: Optional[str] = None) -> dict:
    """Write metric events (incl. rotated segments) to a local file
    (ndjson|json|csv); returns path + counts, not the events."""
    import metrics
    return metrics.metrics_export(engagement, event, since, fmt, limit)


@mcp.tool()
def output_flags_list(status: Optional[str] = None, type: Optional[str] = None, tool: Optional[str] = None,
                      requires_review: Optional[bool] = None, limit: int = 20, offset: int = 0,
                      engagement: Optional[str] = None) -> dict:
    """Suspicious-output flags (wildcard, fake_404, malformed_output, large_output, repeated_identical,
    unusual_http, scope_anomaly). Review hints only — never vulnerabilities."""
    import output_flags
    return output_flags.output_flags_list(status, type, tool, requires_review, limit, offset, engagement)


@mcp.tool()
def output_flags_show(flag_id: str, engagement: Optional[str] = None) -> dict:
    """One output flag with its source artifact and review history."""
    import output_flags
    return output_flags.output_flags_show(flag_id, engagement)


@mcp.tool()
def output_flag_review(flag_id: str, status: str, note: Optional[str] = None,
                       engagement: Optional[str] = None) -> dict:
    """Record a review decision: acknowledged | false_positive | resolved |
    open. false_positive suppresses identical future flags."""
    import output_flags
    return output_flags.output_flag_review(flag_id, status, note, engagement)


@mcp.tool()
def engagement_summary(engagement: Optional[str] = None) -> dict:
    """Compact engagement overview: counts, key findings, open hypotheses, failed work, metrics, next step
    — ids only; drill down with the specific tools."""
    return _eng(engmod.engagement_summary, engagement)


@mcp.tool()
def engagement_resume(engagement: Optional[str] = None) -> dict:
    """Resume in a new session: compact checkpoint (rebuilt if stale/corrupt), identity + scope-hash check,
    findings/services/open hypotheses, relevant artifact metadata, next steps. Executes NOTHING."""
    return _eng(engmod.engagement_resume, engagement)


@mcp.tool()
def checkpoint_create(reason: str = "manual", note: Optional[str] = None,
                      engagement: Optional[str] = None) -> dict:
    """Rebuild state/checkpoint.json + resume.md (< 4 KB each) + progress.json
    now (e.g. reason='completion' at the end of a session). Normally automatic."""
    return _eng(engmod.checkpoint_create, engagement, reason, note)


@mcp.tool()
def checkpoint_read(markdown: bool = False, engagement: Optional[str] = None) -> dict:
    """Read the compact checkpoint (JSON, or the Markdown resume). Refreshed
    automatically if the trace or hypotheses changed; recovered if corrupt."""
    return _eng(engmod.checkpoint_read, engagement, markdown)


@mcp.tool()
def hypothesis_add(title: str, description: str = "", target: Optional[str] = None, status: str = "proposed",
                   supporting: Optional[list[str]] = None, contradicting: Optional[list[str]] = None,
                   findings: Optional[list[str]] = None, notes: Optional[str] = None,
                   engagement: Optional[str] = None) -> dict:
    """Record a hypothesis (proposed|investigating|supported|rejected|inconclusive) with evidence refs
    (ev-/fnd-/run-/cap-/ep-/srv-) validated per engagement. 'supported' needs supporting evidence."""
    return _eng(engmod.hypothesis_add, title, description, target, status, supporting, contradicting, findings,
                notes, engagement)


@mcp.tool()
def hypothesis_update(hypothesis_id: str, status: Optional[str] = None,
                      add_supporting: Optional[list[str]] = None, add_contradicting: Optional[list[str]] = None,
                      add_findings: Optional[list[str]] = None, note: Optional[str] = None,
                      engagement: Optional[str] = None) -> dict:
    """Update a hypothesis: status, supporting/contradicting evidence, related
    findings, notes. History is kept and mirrored to the trace."""
    return _eng(engmod.hypothesis_update, hypothesis_id, status, add_supporting, add_contradicting, add_findings,
                note, None, engagement)


@mcp.tool()
def hypothesis_list(status: Optional[str] = None, target: Optional[str] = None, open_only: bool = False,
                    limit: int = 50, full: bool = False, engagement: Optional[str] = None) -> dict:
    """List hypotheses (compact rows; full=True for evidence/notes/history)."""
    return _eng(engmod.hypothesis_list, status, target, open_only, limit, full, engagement)


@mcp.tool()
def scope_validate(path: str) -> dict:
    """Validate a YAML scope file without applying it (all errors/warnings,
    SHA-256, rule preview). Recorded in the active engagement's scope history."""
    return scopemod.scope_validate(path)


@mcp.tool()
def scope_check(target: str, port: Optional[int] = None, method: Optional[str] = None,
                protocol: Optional[str] = None, resolve: bool = False) -> dict:
    """Central scope decision (both modes enforced) for host/IP/CIDR/host:port/URL: in/out/excluded,
    rule, port/protocol/method limits. resolve=True: execution check incl. CTF hostname->IP association."""
    return scopemod.scope_check(target, port, method, protocol, resolve)


@mcp.tool()
def secret_register(value: str, username: Optional[str] = None) -> dict:
    """Register an operator-supplied secret in the ephemeral in-memory redaction registry: redacted
    from every trace, evidence, journal, checkpoint, log and response. Never stored or echoed."""
    import redaction
    redaction.register_secret(value, username)
    return {"status": "ok", "registered": True, "persisted": False,
            "note": "held in memory for this server process only; re-register after a restart"}


@mcp.tool()
def scope_summary() -> dict:
    """Compact overview of the active engagement's scope (rule counts,
    exclusions, restricted targets, SHA-256, integrity)."""
    return scopemod.scope_summary()


@mcp.tool()
def scope_show(engagement: Optional[str] = None) -> dict:
    """Full normalized scope policy with provenance (original file path,
    SHA-256, import history) and integrity status."""
    return scopemod.scope_show(engagement)


@mcp.tool()
def session_note(kind: str, text: str, meta: Optional[dict] = None, engagement: Optional[str] = None) -> dict:
    """Record something worth remembering: kind is 'finding', 'credential',
    'flag', or 'note'. Appends to the session journal and running counts —
    use this instead of relying on scrollback to survive a long session."""
    return sessionmod.session_note(kind, text, meta, engagement)


@mcp.tool()
def session_set_phase(phase: str, engagement: Optional[str] = None) -> dict:
    """Update the current engagement's phase, e.g. 'recon', 'foothold',
    'priv-esc', 'done'."""
    return sessionmod.session_set_phase(phase, engagement)


@mcp.tool()
def session_status(engagement: Optional[str] = None, note_limit: int = 5) -> dict:
    """Compact summary of the current (or given) engagement: target, phase,
    counts, most recent findings/credentials, flags, and writeup progress.
    Pull this instead of re-deriving state from raw output history."""
    return sessionmod.session_status(engagement, note_limit)


@mcp.tool()
def session_list() -> list[dict]:
    """List all known engagements (past and current) with a one-line summary each."""
    return sessionmod.session_list()


# ---- evidence / findings management ----


@mcp.tool()
def finding_add(title: str, target: str, tool: Optional[str] = None,
                severity: str = "unknown", lead_priority: str = "medium",
                verification_status: str = "candidate", verify_marker: Optional[str] = None,
                notes: str = "", evidence_ids: Optional[list[str]] = None,
                engagement: Optional[str] = None, finding_type: Optional[str] = None) -> dict:
    """Create/merge a finding (same URL path + finding_type, or same tool if untyped, merges).
    lead_priority high|medium|low|dead_end; severity info..critical; verification_status
    candidate|verified|false_positive|unverified; evidence_ids: ev- ids."""
    err = _check_evidence_ids(evidence_ids, engagement)
    if err:
        return err
    return evidencemod.add_finding(title, target, tool=tool, severity=severity,
                                   lead_priority=lead_priority,
                                   verification_status=verification_status,
                                   verify_marker=verify_marker, notes=notes,
                                   evidence_ids=list(evidence_ids or []), engagement=engagement,
                                   finding_type=finding_type)


def _check_evidence_ids(ids, engagement) -> Optional[dict]:
    bad = [i for i in ids or [] if evidencemod.load_evidence(i, engagement) is None]  # strict id + exists
    return {"status": "error", "message": f"unknown evidence ids for this engagement: {bad}"} if bad else None


@mcp.tool()
def finding_list(lead_priority: Optional[str] = None, verification_status: Optional[str] = None,
                 severity: Optional[str] = None, engagement: Optional[str] = None) -> dict:
    """List findings, optionally filtered by investigation priority, verification
    status, or severity (each independent)."""
    rows = evidencemod.list_findings(engagement=engagement, lead_priority=lead_priority,
                                     verification_status=verification_status, severity=severity)
    return {"status": "ok", "count": len(rows), "findings": rows}


@mcp.tool()
def finding_show(finding_id: str, engagement: Optional[str] = None) -> dict:
    """Show one finding, including its evidence references and classification history."""
    rec = evidencemod.get_finding(finding_id, engagement=engagement)
    return rec or {"status": "error", "message": f"no such finding: {finding_id}"}


@mcp.tool()
def finding_update(finding_id: str, lead_priority: Optional[str] = None,
                   severity: Optional[str] = None, verification_status: Optional[str] = None,
                   notes: Optional[str] = None, note: Optional[str] = None,
                   add_evidence_ids: Optional[list[str]] = None, engagement: Optional[str] = None) -> dict:
    """Reclassify/update a finding or attach existing evidence (ev- ids).
    Only the record and its append-only history change; raw evidence is never
    modified. `note` is the recorded reason."""
    err = _check_evidence_ids(add_evidence_ids, engagement)
    if err:
        return err
    return evidencemod.update_finding(finding_id, lead_priority=lead_priority, severity=severity,
                                      verification_status=verification_status, notes=notes,
                                      note=note, add_evidence_ids=add_evidence_ids or None,
                                      engagement=engagement)


@mcp.tool()
async def finding_verify(finding_id: str, marker: Optional[str] = None,
                         engagement: Optional[str] = None) -> dict:
    """Enumeration-safe verification: re-run the finding's recorded enumeration command via the policy
    runner and check a benign marker. Never exploits; intrusive commands refused. New evidence
    recorded."""
    return await evidencemod.verify_finding(finding_id, marker=marker, engagement=engagement)


@mcp.tool()
def finding_capsule(finding_id: str, verify_marker: Optional[str] = None,
                    engagement: Optional[str] = None) -> dict:
    """Build a proof capsule: a sanitized, reproducible command + execution
    metadata + sanitized evidence, suitable for sharing/replay. Secrets
    (tokens, auth headers, JWTs) are redacted; raw evidence stays local."""
    return evidencemod.make_capsule(finding_id, verify_marker=verify_marker, engagement=engagement)


@mcp.tool()
def evidence_capture(tool: str, target: str, tool_result: dict,
                     finding_id: Optional[str] = None, engagement: Optional[str] = None) -> dict:
    """Capture a tool's output (a run_command-style result dict) as immutable
    evidence. With `finding_id`, attach it to that finding; otherwise create a
    candidate observation."""
    if finding_id:
        return evidencemod.attach(finding_id, tool, target, tool_result, engagement=engagement)
    rec = evidencemod.observe(tool, target, tool_result, engagement=engagement)
    if rec and rec.get("evidence_ids"):  # v1.0.1: link to the canonical service record
        import service_inventory as si
        try:
            t = scopemod.parse_target(target)
            if t.port:
                sid = si.attach_evidence(t.host, t.port, "tcp", rec["evidence_ids"][-1:], engagement)
                if sid:
                    rec = {**rec, "service_id": sid}
        except (scopemod.ScopeError, ValueError):
            pass
    return rec or {"status": "error", "message": "no capturable command output in tool_result"}


# ---- execution trace & investigation state ----


@mcp.tool()
def trace_list(status: Optional[str] = None, tool: Optional[str] = None,
               limit: Optional[int] = 50, engagement: Optional[str] = None) -> dict:
    """List execution-trace events (append-only), filter by status
    (ran/failed/denied/missing_dependency/timeout) or tool; newest `limit` last (default 50)."""
    return {"status": "ok", "events": tracemod.list_events(engagement=engagement, status=status,
                                                           tool=tool, limit=limit)}


@mcp.tool()
def trace_show(run_id: str, engagement: Optional[str] = None) -> dict:
    """Show one trace event by run_id or event_id, with its policy decision,
    output hash, and evidence/finding references."""
    ev = tracemod.get_event(run_id, engagement=engagement)
    return ev or {"status": "error", "message": f"no such trace event: {run_id}"}


@mcp.tool()
def trace_replay(run_id: Optional[str] = None, include_output: bool = False,
                 engagement: Optional[str] = None) -> dict:
    """Read-only reconstruction of the investigation (sequence, statuses, refs, failed/denied). NEVER re-runs anything. run_id replays one event and its children."""
    return tracemod.replay(engagement=engagement, run_id=run_id, include_output=include_output)


@mcp.tool()
def trace_summary(engagement: Optional[str] = None) -> dict:
    """Compact counts of trace events by status and by tool."""
    return tracemod.summary(engagement=engagement)


@mcp.tool()
def trace_resume(engagement: Optional[str] = None) -> dict:
    """Investigation context to continue from: stages, services, findings, failed paths, outstanding tasks,
    suggested (NOT executed) next angles. Read-only."""
    return tracemod.resume(engagement=engagement)


# ---- artifact retrieval (read-only, paginated, sanitized) ----


def _art(fn, *a, **kw) -> dict:
    try:
        return fn(*a, **kw)
    except (artifactsmod.ArtifactError, evidencemod.EvidenceError) as e:
        return {"status": "error", "message": str(e)}


@mcp.tool()
def artifact_list(kind: Optional[str] = None, tool: Optional[str] = None,
                  target_contains: Optional[str] = None, since: Optional[str] = None,
                  until: Optional[str] = None, type: Optional[str] = None, scope_status: Optional[str] = None,
                  finding: Optional[str] = None, service: Optional[str] = None, endpoint: Optional[str] = None,
                  doc_type: str = "evidence", limit: int = 20, offset: int = 0,
                  engagement: Optional[str] = None) -> dict:
    """List indexed artifacts newest first (compact rows: id, name, type, kind,
    tool, target, scope_status, size, summary). doc_type: evidence|finding|
    hypothesis|endpoint|service|capsule|run|all. Check before re-scanning."""
    return _art(artifactsmod.artifact_list, kind=kind, tool=tool, target_contains=target_contains,
                since=since, until=until, type=type, scope_status=scope_status, finding=finding, service=service,
                endpoint=endpoint, doc_type=doc_type, limit=limit, offset=offset, engagement=engagement)


@mcp.tool()
def artifact_search(query: str, target: Optional[str] = None, type: Optional[str] = None,
                    tool: Optional[str] = None, finding: Optional[str] = None, service: Optional[str] = None,
                    endpoint: Optional[str] = None, since: Optional[str] = None, until: Optional[str] = None,
                    scope_status: Optional[str] = None, limit: int = 20, offset: int = 0,
                    metadata_only: bool = False, regex: bool = False, engagement: Optional[str] = None) -> dict:
    """FTS5 relevance-ranked search over evidence, findings, hypotheses, endpoints, services, methodology,
    runs. Terms ANDed, "phrases", prefix*. Filters + paging. Returns ids/snippets, never full
    content."""
    return _art(artifactsmod.artifact_search, query, regex=regex, tool=tool, limit=limit, offset=offset,
                target=target, type=type, finding=finding, service=service, endpoint=endpoint, since=since,
                until=until, scope_status=scope_status, metadata_only=metadata_only, engagement=engagement)


@mcp.tool()
def artifact_read(artifact_id: str, field: Optional[str] = None, offset: int = 0, limit: int = 4000,
                  start_line: Optional[int] = None, max_lines: Optional[int] = None,
                  grep: Optional[str] = None, allow_unverified: bool = False,
                  engagement: Optional[str] = None) -> dict:
    """Read ONE artifact field (e.g. stdout, response.body, blob): chars (max 20000) | lines | grep;
    paginated, sanitized. Integrity verified first; modified evidence refused unless
    allow_unverified."""
    return _art(artifactsmod.artifact_read, artifact_id, field=field, offset=offset, limit=limit,
                start_line=start_line, max_lines=max_lines, grep=grep, allow_unverified=allow_unverified,
                engagement=engagement)


@mcp.tool()
def artifact_related(artifact_id: str, depth: int = 2, limit: int = 40, doc_types: Optional[list[str]] = None,
                     engagement: Optional[str] = None) -> dict:
    """Connected items for any id (ev-/fnd-/run-/ep-/srv-/svc-/hyp-/cap-):
    runs, evidence, findings, endpoints, services, hypotheses via provenance
    edges — compact nodes + edges, no content."""
    return _art(artifactsmod.artifact_related, artifact_id, depth=depth, limit=limit, doc_types=doc_types,
                engagement=engagement)


@mcp.tool()
def artifact_reindex(full: bool = False, engagement: Optional[str] = None) -> dict:
    """Rebuild the derived SQLite artifact index from the filesystem
    (incremental; full=True drops it first). Reports integrity issues."""
    return _art(artifactsmod.artifact_reindex, full=full, engagement=engagement)


@mcp.tool()
def artifact_search_history(limit: int = 20, engagement: Optional[str] = None) -> dict:
    """Recent artifact searches (redacted query, filters, result count)."""
    return _art(artifactsmod.artifact_search_history, limit=limit, engagement=engagement)


@mcp.tool()
def artifact_metadata(artifact_id: str, engagement: Optional[str] = None) -> dict:
    """Structure of one artifact without its content: field tree with sizes
    (chars/lines/list lengths), hashes, local paths, and back-references
    (findings, trace runs, inventory endpoints)."""
    return _art(artifactsmod.artifact_metadata, artifact_id, engagement=engagement)


@mcp.tool()
def asset_show(artifact_id: str, engagement: Optional[str] = None) -> dict:
    """Metadata for a binary/blob asset (screenshot, raw scanner output file):
    local path, mime type, size, sha256, image dimensions, source metadata,
    references. Never returns the bytes — open the path if you need to view it."""
    return _art(artifactsmod.asset_show, artifact_id, engagement=engagement)


# ---- persistent interactive shell (tmux-backed) ----


@_optional_tool("shell")
async def shell_open(label: str = "") -> dict:
    """Start a persistent interactive shell session (tmux-backed) for
    anything a one-shot command can't handle: reverse shells, msfconsole,
    mysql/ftp prompts, multi-step interactions. Returns a session_id."""
    return await shellmod.shell_open(label)


@_optional_tool("shell")
async def shell_send(
    session_id: str,
    input: str,
    wait_seconds: float = 2.0,
    wait_for: Optional[str] = None,
    timeout: float = 30.0,
) -> dict:
    """OPT-IN (PENTEST_MCP_TOOL_GROUPS=shell). Send one line to a LOCAL tmux shell; returns new output.
    wait_for=regex (multiline) polls for a prompt. Runs with full local privileges (no sandbox): scope is
    enforced only for IPv4 literals in the line. For remote Linux enumeration use ssh_authenticated_enum."""
    return await shellmod.shell_send(session_id, input, wait_seconds, wait_for, timeout)


@_optional_tool("shell")
async def shell_read(session_id: str) -> dict:
    """Non-blocking read of new output from a shell session since the last
    send/read — poll a foreground listener (e.g. nc -lvnp) without sending anything."""
    return await shellmod.shell_read(session_id)


@_optional_tool("shell")
async def shell_list() -> dict:
    """List open shell sessions and whether each is still alive."""
    return await shellmod.shell_list()


@_optional_tool("shell")
async def shell_close(session_id: str) -> dict:
    """Kill a shell session's tmux process and forget it."""
    return await shellmod.shell_close(session_id)


# ---- writeup ingestion ----


@_optional_tool("writeup")
def writeup_load_text(text: str, engagement: Optional[str] = None) -> dict:
    """Load a writeup (markdown or plain text) for the current session.
    Structures it into steps by heading + fenced code block — the driving AI
    decides what to actually run against the (possibly different) live
    target, this just organizes the source material. Requires session_start() first."""
    return writeupmod.writeup_load_text(text, engagement)


@_optional_tool("writeup")
def writeup_load_file(path: str, engagement: Optional[str] = None) -> dict:
    """Load a writeup from a local file path instead of pasted text."""
    return writeupmod.writeup_load_file(path, engagement)


@_optional_tool("writeup")
def writeup_get_steps(engagement: Optional[str] = None) -> dict:
    """Return the loaded writeup's structured steps with their
    pending/done/skipped/adapted status."""
    return writeupmod.writeup_get_steps(engagement)


@_optional_tool("writeup")
def writeup_mark_step(index: int, status: str, note: Optional[str] = None, engagement: Optional[str] = None) -> dict:
    """Mark a writeup step as 'done', 'skipped', or 'adapted' (note what
    changed vs. the writeup) — powers resuming mid-writeup later."""
    return writeupmod.writeup_mark_step(index, status, note, engagement)


@mcp.resource("session://current")
def current_session_resource() -> str:
    """The active engagement's compact status, as JSON — readable without a tool call."""
    state = sessionmod.get_current_session()
    if state is None:
        return json.dumps({"status": "no_active_session"})
    return json.dumps(sessionmod.session_status())


# ---- recon / web tools ----


@mcp.tool()
async def nmap_scan(target: str, ports: str = "-p-", extra_args: str = "-sV -sC") -> dict:
    """Port/service scan of `target` (IP/host/CIDR). ports: nmap flag (default -p-); extra_args default -sV
    -sC (approved scripts only). Falls back to rustscan/masscan where allowed."""
    return await recon.nmap_scan(target, ports, extra_args)


@mcp.tool()
async def scan_quick(target: str, observe: bool = False, attach_to: Optional[str] = None) -> dict:
    """Fast first scan: top-100 TCP ports with -sV. observe=True creates a candidate finding;
    attach_to=<finding_id> attaches the output as evidence."""
    return await recon.scan_quick(target, attach_to=attach_to, observe=observe)


@mcp.tool()
async def scan_tcp(target: str, profile: str = "top1000") -> dict:
    """TCP scan with a configurable range (-sV -sC). `profile` is 'top100',
    'top1000', 'all' (-p-), or any raw nmap port flag like '-p22,80,443'."""
    return await recon.scan_tcp(target, profile)


@mcp.tool()
async def scan_udp(target: str, top: int = 100) -> dict:
    """UDP scan of the top-N ports (default 100). Slow by nature; kept separate
    so it can be skipped. Needs nmap (fallbacks don't do UDP meaningfully)."""
    return await recon.scan_udp(target, top)


@mcp.tool()
async def http_probe(target: str, observe: bool = False, attach_to: Optional[str] = None) -> dict:
    """HTTP probe: status, title, tech, server header (httpx, else curl). target: host, URL or host:port.
    observe/attach_to capture output as finding/evidence."""
    return await web.http_probe(target, attach_to=attach_to, observe=observe)


@mcp.tool()
async def web_dir_scan(url: str, wordlist: Optional[str] = None, extensions: str = "",
                       tool: str = "auto", mode: str = "dir", match_codes: Optional[str] = None,
                       filter_codes: Optional[str] = None, filter_sizes: Optional[str] = None,
                       filter_words: Optional[str] = None, filter_lines: Optional[str] = None,
                       threads: Optional[int] = None, recursion_depth: int = 0,
                       auto_calibrate: bool = True, base_name: str = "index",
                       max_words: Optional[int] = None, force: bool = False,
                       observe: bool = True, attach_to: Optional[str] = None,
                       wordlist_profile: Optional[str] = None) -> dict:
    """Dir/file discovery (ffuf>feroxbuster>gobuster>dirsearch), mode dir|file|ext; soft-404/wildcard
    analysis; cached unless force. wordlist=path|wl-id, or wordlist_profile."""
    return await web.web_dir_scan(url, wordlist, extensions, tool=tool, mode=mode,
                                  match_codes=match_codes, filter_codes=filter_codes,
                                  filter_sizes=filter_sizes, filter_words=filter_words,
                                  filter_lines=filter_lines, threads=threads,
                                  recursion_depth=recursion_depth, auto_calibrate=auto_calibrate,
                                  base_name=base_name, max_words=max_words, force=force,
                                  observe=observe, attach_to=attach_to, wordlist_profile=wordlist_profile)


@mcp.tool()
async def vhost_enum(url: str, domain: Optional[str] = None, wordlist: Optional[str] = None,
                     candidates: Optional[list[str]] = None, max_candidates: int = 2000,
                     follow_redirects: bool = False, force: bool = False,
                     observe: bool = True, attach_to: Optional[str] = None) -> dict:
    """Virtual-host discovery by Host-header probing (`candidates`, wordlist + `domain`). Fingerprints vs
    baselines; catch-alls deduplicated. Out-of-scope names never probed; found vhosts never auto-authorized."""
    return await web_surface.vhost_enum(url, domain=domain, wordlist=wordlist, candidates=candidates,
                                        max_candidates=max_candidates, follow_redirects=follow_redirects,
                                        force=force, observe=observe, attach_to=attach_to)


@mcp.tool()
async def sitemap_build(url: str, depth: int = 2, max_pages: int = 60, max_js: int = 25,
                        use_katana: str = "auto", passive: bool = False, include_js: bool = True,
                        force: bool = False, observe: bool = True,
                        attach_to: Optional[str] = None) -> dict:
    """Site map: robots, sitemaps, scope-aware crawl (katana if installed), JS endpoints, optional passive
    gau. Builds the parameter inventory. Off-scope refs recorded, never requested; forms never
    submitted."""
    return await web_surface.sitemap_build(url, depth=depth, max_pages=max_pages, max_js=max_js,
                                           use_katana=use_katana, passive=passive, include_js=include_js,
                                           force=force, observe=observe, attach_to=attach_to)


@mcp.tool()
def endpoint_inventory(action: str = "query", host: Optional[str] = None,
                       path_contains: Optional[str] = None, param: Optional[str] = None,
                       status: Optional[int] = None, source: Optional[str] = None,
                       method: Optional[str] = None, content_type: Optional[str] = None,
                       kind: Optional[str] = None, has_findings: Optional[bool] = None,
                       endpoint_id: Optional[str] = None, finding_id: Optional[str] = None,
                       url: Optional[str] = None, limit: int = 50, offset: int = 0,
                       full: bool = False) -> dict:
    """Web endpoint inventory. action: query|show (correlation chain)|stats|params|externals (out-of-scope
    refs)|vhosts|link (endpoint_id+finding_id)|add (never authorizes). Check before re-scanning."""
    return web_surface.endpoint_inventory(action=action, host=host, path_contains=path_contains,
                                          param=param, status=status, source=source, method=method,
                                          content_type=content_type, kind=kind,
                                          has_findings=has_findings, endpoint_id=endpoint_id,
                                          finding_id=finding_id, url=url, limit=limit, offset=offset,
                                          full=full)


@mcp.tool()
async def http_repeat(evidence_id: Optional[str] = None, raw_request: Optional[str] = None,
                      base_url: Optional[str] = None, method: Optional[str] = None,
                      include_credentials: bool = False, approve_state_change: bool = False,
                      follow_redirects: bool = False, extra_headers: Optional[dict] = None,
                      observe: bool = True, attach_to: Optional[str] = None) -> dict:
    """Replay a captured request (evidence_id or raw_request). Credential headers stripped unless
    include_credentials=True. Only GET/HEAD/OPTIONS unless approve_state_change=True. Scope re-validated, also on redirects."""
    return await web_surface.http_repeat(evidence_id=evidence_id, raw_request=raw_request,
                                         base_url=base_url, method=method,
                                         include_credentials=include_credentials,
                                         approve_state_change=approve_state_change,
                                         follow_redirects=follow_redirects, extra_headers=extra_headers,
                                         observe=observe, attach_to=attach_to)


@mcp.tool()
async def http_diff(a_evidence_id: Optional[str] = None, b_evidence_id: Optional[str] = None,
                    url_a: Optional[str] = None, url_b: Optional[str] = None,
                    headers_a: Optional[dict] = None, headers_b: Optional[dict] = None,
                    method: str = "GET", follow_redirects: bool = True,
                    observe: bool = True, attach_to: Optional[str] = None) -> dict:
    """Compare two HTTP responses (evidence ids or live URLs): status, headers, length, body diff,
    redirects -> verdict identical|equivalent|different. Full comparison stored as evidence; bounded
    preview returned."""
    return await web_surface.http_diff(a_evidence_id=a_evidence_id, b_evidence_id=b_evidence_id,
                                       url_a=url_a, url_b=url_b, headers_a=headers_a,
                                       headers_b=headers_b, method=method,
                                       follow_redirects=follow_redirects, observe=observe,
                                       attach_to=attach_to)


@mcp.tool()
async def jwt_analyze(token: Optional[str] = None, evidence_id: Optional[str] = None,
                      target: Optional[str] = None, observe: bool = True,
                      attach_to: Optional[str] = None) -> dict:
    """Passive JWT inspection (token or evidence_id): header/claims, alg, exp/nbf, risky patterns (alg
    none, jku/x5u/jwk, kid). Never echoes/stores the token; no key brute force, no forgery."""
    return await jwtmod.jwt_analyze(token=token, evidence_id=evidence_id, target=target,
                                    observe=observe, attach_to=attach_to)


@mcp.tool()
async def screenshot_capture(url: str, engine: str = "auto", width: int = 1280, height: int = 800,
                             observe: bool = True, attach_to: Optional[str] = None) -> dict:
    """Screenshot `url` into immutable evidence (gowitness, else headless chromium/firefox). Scope-checked
    pre-flight follows redirects; no capture if it leaves scope."""
    return await web_surface.screenshot_capture(url, engine=engine, width=width, height=height,
                                                observe=observe, attach_to=attach_to)


@mcp.tool()
async def ffuf_fuzz(url_with_fuzz: str, wordlist: Optional[str] = None, extra_args: str = "",
                    wordlist_profile: Optional[str] = None, wordlist_purpose: str = "web_content",
                    approve_state_change: bool = False, max_words: Optional[int] = None) -> dict:
    """ffuf (wfuzz fallback); FUZZ in URL path/query. Scope-gated, rate-leased; extra_args can't override
    target/wordlist/rate/output/proxy."""
    return await web.ffuf_fuzz(url_with_fuzz, wordlist, extra_args, wordlist_profile=wordlist_profile,
                               wordlist_purpose=wordlist_purpose, approve_state_change=approve_state_change,
                               max_words=max_words)


@mcp.tool()
async def adapter_run(adapter: str, targets: Optional[list[str]] = None, options: Optional[dict] = None,
                      approve: bool = False, force: bool = False) -> dict:
    """Adapters subfinder|dnsx|naabu|httpx|katana|nuclei|interactsh|ffuf|status. Targets scope-checked;
    gated ones need approve=True."""
    import adapters
    if adapter == "status":
        return await adapters.status()
    return await adapters.run(adapter, targets, options, approve=approve, force=force)


@mcp.tool()
async def burp_bridge(action: str = "health", task_id: Optional[str] = None, urls: Optional[list[str]] = None,
                      approve: bool = False, scan_configuration: Optional[str] = None) -> dict:
    """Local Burp: health|issue_definitions|scan_status|import_issues|import_drop (candidates)|
    scan_launch (approve=True)."""
    import burp_bridge as bb
    if action == "health":
        return bb.health()
    if action == "issue_definitions":
        return bb.issue_definitions()
    if action == "scan_status" and task_id:
        return bb.scan_status(task_id)
    if action == "import_issues" and task_id:
        return bb.import_issues(task_id)
    if action == "import_drop":
        return bb.import_drop()
    if action == "scan_launch":
        return await bb.scan_launch(urls or [], approve=approve, scan_configuration=scan_configuration)
    return {"status": "error", "message": "action health|issue_definitions|scan_status(task_id)|"
                                          "import_issues(task_id)|import_drop|scan_launch(urls, approve)"}


@mcp.tool()
def platform(action: str, platform: str = "generic", program: Optional[str] = None,
             from_file: Optional[str] = None, out_path: Optional[str] = None,
             finding_id: Optional[str] = None) -> dict:
    """HackerOne/Bugcrowd, read-only: scope_import (inactive candidate YAML) | report_draft (verified
    finding; never submitted)."""
    import platforms
    if action == "scope_import":
        return platforms.scope_import(platform, program, out_path=out_path, from_file=from_file)
    if action == "report_draft" and finding_id:
        return platforms.report_draft(finding_id, platform)
    return {"status": "error", "message": "action scope_import(platform, program) | report_draft(finding_id)"}


@mcp.tool()
def wordlist_catalog(action: str = "list", purpose: Optional[str] = None, query: Optional[str] = None,
                     wordlist: Optional[str] = None, profile: Optional[str] = None, limit: int = 25,
                     install: Optional[dict] = None) -> dict:
    """Wordlists: list|show|refresh|roots|add_root|remove_root|select (profile+purpose->why)|install
    ({collection,ref,sha256,dest_root}, pinned)."""
    import wordlist_manager as wlm
    if action == "select":
        return wlm.select(profile=profile, purpose=purpose or "web_content", wordlist=wordlist)
    if action == "install":
        i = install or {}
        return wlm.install_collection(i.get("collection", ""), i.get("ref", ""), i.get("sha256", ""),
                                      i.get("dest_root", ""))
    wid = wordlist if (wordlist or "").startswith("wl-") else None
    return wlm.catalog(action=action, purpose=purpose, query=query, wordlist_id_=wid,
                       path=None if wid else wordlist, limit=limit)


@mcp.tool()
async def nikto_scan(url: str) -> dict:
    """Web server vulnerability/misconfiguration scan against `url`. Falls
    back to whatweb fingerprinting (not equivalent coverage) if nikto is
    unavailable — check dependency_message before trusting a clean result."""
    return await web.nikto_scan(url)


# ---- P8: methodology & skill engine (guidance only — never executes) ----


def _meth(fn, *a, **kw) -> dict:
    try:
        return fn(*a, **kw)
    except methmod.MethodologyError as e:
        return {"status": "error", "message": str(e)}


@mcp.tool()
def methodology_list(mode: Optional[str] = None, category: Optional[str] = None, query: Optional[str] = None,
                     engagement: Optional[str] = None) -> dict:
    """Level-1 methodology index (id, name, summary, status) for the current mode (mode='all' for both)
    plus tree ids. Load details with methodology_show."""
    return _meth(methmod.methodology_list, mode=mode, category=category, query=query, engagement=engagement)


@mcp.tool()
def methodology_show(item_id: str, section: Optional[str] = None, reference: Optional[str] = None,
                     offset: int = 0, limit: int = 4000, engagement: Optional[str] = None) -> dict:
    """Load ONE skill (<=4 KB SKILL.md: objectives, steps, MCP tools, evidence,
    false positives, artifact reuse, follow-up), one `section` of it, one
    `reference` document (paginated), or a decision tree by id."""
    return _meth(methmod.methodology_show, item_id, section=section, reference=reference, offset=offset,
                 limit=limit, engagement=engagement)


@mcp.tool()
def methodology_next(limit: int = 5, tree: Optional[str] = None, engagement: Optional[str] = None) -> dict:
    """Next steps from the engagement state (services, endpoints, findings, trace, scope, mode) with
    reasons, suggested calls and artifacts to reuse. tree=<id> walks a decision tree. Never
    executes."""
    return _meth(methmod.methodology_next, limit=limit, tree=tree, engagement=engagement)


@mcp.tool()
def methodology_status(skill_id: Optional[str] = None, category: Optional[str] = None, validate: bool = False,
                       engagement: Optional[str] = None) -> dict:
    """Methodology progress per skill (not_started/in_progress/completed/
    not_applicable/blocked) with linked findings and trace runs; `validate`
    adds catalog validation (missing/outdated/invalid skills)."""
    return _meth(methmod.methodology_status, skill_id=skill_id, category=category, validate=validate,
                 engagement=engagement)


@mcp.tool()
def methodology_mark(skill_id: str, status: str, note: Optional[str] = None,
                     finding_ids: Optional[list[str]] = None, run_ids: Optional[list[str]] = None,
                     engagement: Optional[str] = None) -> dict:
    """Record progress on a skill (persisted, survives sessions; recorded in the
    trace). Link the findings and trace runs that support the status."""
    return _meth(methmod.methodology_mark, skill_id, status, note=note, finding_ids=finding_ids,
                 run_ids=run_ids, engagement=engagement)


@mcp.tool()
def methodology_route(action: str = "capabilities", skill_id: Optional[str] = None, node: Optional[str] = None,
                      status: Optional[str] = None, note: Optional[str] = None, query: Optional[str] = None,
                      engagement: Optional[str] = None) -> dict:
    """capabilities|workflow (DAG of skill_id)|mark_node|validate|patterns (AD knowledge)|resolve (query -> skills +
    upstream refs). Never executes."""
    import methodology_v2 as mv2
    if action == "resolve":
        import upstream_skills
        import adapt_skills
        import private_skills
        mode = configmod.get_config().mode
        up = upstream_skills.resolve(query or "", mode=mode, engagement=engagement)
        ad = adapt_skills.resolve(query or "", mode=mode, engagement=engagement)
        pr = private_skills.resolve(query or "", mode=mode, engagement=engagement)
        return adapt_skills.merge_resolved(up, ad, pr, query=query or "", mode=mode)
    if action == "patterns":
        return mv2.pattern_search(query, skill_id=skill_id)
    if action == "capabilities":
        return mv2.route_summary(configmod.get_config().mode)
    if action == "workflow" and skill_id:
        return _meth(mv2.workflow_plan, skill_id, engagement=engagement)
    if action == "mark_node" and skill_id and node and status:
        return _meth(mv2.mark_node, skill_id, node, status, note=note, engagement=engagement)
    if action == "validate":
        v = methmod.validate_all()
        import upstream_skills
        import adapt_skills
        import private_skills
        reg = (mv2.validate_registries() + mv2.validate_patterns()
               + upstream_skills.validate() + adapt_skills.validate() + private_skills.validate())
        return {"status": "ok", "ok": v["ok"] and not reg, "errors": v["errors"], "registry_issues": reg,
                "issues": {k: i for k, i in v["skills"].items() if i}}
    return {"status": "error", "message": "action capabilities | workflow(skill_id) | "
                                          "mark_node(skill_id,node,status) | validate | patterns(query) | resolve(query)"}


# ---- P7: network & service enumeration (read-only; driven by scan results) ----


@mcp.tool()
def service_inventory(action: str = "list", host: Optional[str] = None, service: Optional[str] = None,
                      port: Optional[int] = None, proto: Optional[str] = None,
                      unenumerated: Optional[bool] = None, service_id: Optional[str] = None,
                      limit: int = 50, offset: int = 0, full: bool = False) -> dict:
    """Services keyed by resolved endpoint+proto+port (hostname aliases). action: list|show (scan ->
    enumerations -> observations -> CVEs)|recommend (executes nothing)|stats|ingest|duplicates (read-only)."""
    return _service_inventory(action=action, host=host, service=service, port=port, proto=proto,
                              unenumerated=unenumerated, service_id=service_id, limit=limit,
                              offset=offset, full=full)


@mcp.tool()
async def smb_enum(host: str, port: int = 445, username: Optional[str] = None, password: Optional[str] = None,
                   domain: Optional[str] = None, check_shares: bool = True, use_nmap: bool = True,
                   observe: bool = True, attach_to: Optional[str] = None, force: bool = False, max_age: Optional[int] = None) -> dict:
    """Read-only SMB: dialects/SMBv1, signing, OS/domain, shares + per-share READ check (never write),
    null-session RPC. Anonymous unless credentials supplied (redacted). Equivalent run reused unless
    force=True."""
    return await svc_smb.smb_enum(host, port, username=username, password=password, domain=domain,
                                  check_shares=check_shares, use_nmap=use_nmap, observe=observe,
                                  attach_to=attach_to, force=force, max_age=max_age)


@mcp.tool()
async def ftp_enum(host: str, port: int = 21, check_anonymous: bool = True, username: Optional[str] = None,
                   password: Optional[str] = None, list_files: bool = False, list_path: str = "/",
                   allow_plaintext_credentials: bool = False, observe: bool = True,
                   attach_to: Optional[str] = None, force: bool = False, max_age: Optional[int] = None) -> dict:
    """FTP: banner, SYST/FEAT, AUTH TLS + cert, anonymous login, optional supplied credentials (TLS unless
    allow_plaintext_credentials). Listing only with list_files=True. Never
    uploads/downloads/deletes."""
    return await svc_ftp.ftp_enum(host, port, check_anonymous=check_anonymous, username=username,
                                  password=password, list_files=list_files, list_path=list_path,
                                  allow_plaintext_credentials=allow_plaintext_credentials, observe=observe,
                                  attach_to=attach_to, force=force, max_age=max_age)


@mcp.tool()
async def snmp_enum(host: str, port: int = 161, community: Optional[str] = None, version: Optional[str] = None,
                    v3_user: Optional[str] = None, v3_auth_proto: str = "SHA", v3_auth_pass: Optional[str] = None,
                    v3_priv_proto: str = "AES", v3_priv_pass: Optional[str] = None, walk: str = "standard",
                    observe: bool = True, attach_to: Optional[str] = None, force: bool = False, max_age: Optional[int] = None) -> dict:
    """SNMP (UDP): v3 engine discovery; with an EXPLICITLY supplied community/v3 creds: version, system
    info, interfaces, read-only walks. Never guesses communities, never SETs; secrets redacted."""
    return await svc_snmp.snmp_enum(host, port, community=community, version=version, v3_user=v3_user,
                                    v3_auth_proto=v3_auth_proto, v3_auth_pass=v3_auth_pass,
                                    v3_priv_proto=v3_priv_proto, v3_priv_pass=v3_priv_pass, walk=walk,
                                    observe=observe, attach_to=attach_to, force=force, max_age=max_age)


@mcp.tool()
async def ssh_enum(host: str, port: int = 22, use_keyscan: bool = True, check_auth_methods: bool = True,
                   observe: bool = True, attach_to: Optional[str] = None, force: bool = False, max_age: Optional[int] = None) -> dict:
    """SSH: banner/version, KEX/host-key/cipher/MAC algorithms (weak ones
    flagged), host key SHA256 fingerprints, advertised auth methods (via the
    'none' method — no credentials are sent), configuration observations."""
    return await svc_ssh.ssh_enum(host, port, use_keyscan=use_keyscan, check_auth_methods=check_auth_methods,
                                  observe=observe, attach_to=attach_to, force=force, max_age=max_age)


@mcp.tool()
async def ssh_authenticated_enum(host: str, username: str, host_key_fingerprint: str, port: int = 22,
                                 password_file: Optional[str] = None, password: Optional[str] = None,
                                 identity_file: Optional[str] = None, profile: str = "basic",
                                 checks: Optional[list] = None, timeout: int = 90, observe: bool = True,
                                 attach_to: Optional[str] = None) -> dict:
    """Read-only Linux enumeration over SSH: scope-gated, host_key_fingerprint must match. One of
    password_file (0600)|password|identity_file. profile identity|basic|system|home|full or catalog
    checks; no free-form commands; secrets never stored."""
    from tools.services import ssh_remote
    return await ssh_remote.ssh_authenticated_enum(host, username, host_key_fingerprint, port=port,
                                                   password_file=password_file, password=password,
                                                   identity_file=identity_file, profile=profile, checks=checks,
                                                   timeout=timeout, observe=observe, attach_to=attach_to)


@mcp.tool()
async def smtp_enum(host: str, port: int = 25, implicit_tls: Optional[bool] = None, starttls: bool = True,
                    observe: bool = True, attach_to: Optional[str] = None, force: bool = False, max_age: Optional[int] = None) -> dict:
    """SMTP: banner/version, EHLO capabilities, STARTTLS availability +
    certificate, AUTH mechanisms before/after TLS, configuration observations.
    Never sends MAIL/RCPT (no relay test), VRFY/EXPN (no user enum) or AUTH."""
    return await svc_smtp.smtp_enum(host, port, implicit_tls=implicit_tls, starttls=starttls,
                                    observe=observe, attach_to=attach_to, force=force, max_age=max_age)


@mcp.tool()
async def ldap_enum(host: str, port: int = 389, ldaps: Optional[bool] = None, starttls: bool = True,
                    bind_dn: Optional[str] = None, password: Optional[str] = None,
                    allow_plaintext_bind: bool = False, authorized_search: bool = False,
                    search_base: Optional[str] = None, search_filter: str = "(objectClass=*)",
                    search_scope: str = "one", attributes: Optional[list[str]] = None,
                    size_limit: int = 50, observe: bool = True, attach_to: Optional[str] = None, force: bool = False, max_age: Optional[int] = None) -> dict:
    """LDAP/LDAPS: RootDSE (naming contexts, domain levels, SASL, StartTLS), certificate, optional supplied
    bind (TLS unless allow_plaintext_bind). Search ONLY with authorized_search=True; bounded,
    redacted."""
    return await svc_ldap.ldap_enum(host, port, ldaps=ldaps, starttls=starttls, bind_dn=bind_dn,
                                    password=password, allow_plaintext_bind=allow_plaintext_bind,
                                    authorized_search=authorized_search, search_base=search_base,
                                    search_filter=search_filter, search_scope=search_scope,
                                    attributes=attributes, size_limit=size_limit, observe=observe,
                                    attach_to=attach_to, force=force, max_age=max_age)


@mcp.tool()
async def rdp_enum(host: str, port: int = 3389, use_nmap: bool = False, observe: bool = True,
                   attach_to: Optional[str] = None, force: bool = False, max_age: Optional[int] = None) -> dict:
    """RDP: protocols (RDP/TLS/CredSSP), NLA, negotiation flags, certificate. use_nmap adds approved rdp
    scripts. No credentials, no CredSSP exchange."""
    return await svc_rdp.rdp_enum(host, port, use_nmap=use_nmap, observe=observe, attach_to=attach_to, force=force, max_age=max_age)


@mcp.tool()
async def cve_enrich(service_id: Optional[str] = None, host: Optional[str] = None, port: Optional[int] = None,
                     proto: str = "tcp", product: Optional[str] = None, version: Optional[str] = None,
                     cpe: Optional[str] = None, online: bool = False, refresh: bool = False,
                     max_results: int = 20) -> dict:
    """Read-only CVE hints for a service (product/version/CPE). Offline cache by default; online=True sends
    only product/version/CPE to NVD. Results are UNVERIFIED; nothing runs against the target."""
    return await cvemod.cve_enrich(service_id=service_id, host=host, port=port, proto=proto, product=product,
                                   version=version, cpe=cpe, online=online, refresh=refresh,
                                   max_results=max_results)


# ---- dns / subdomain enumeration ----


@mcp.tool()
async def subdomain_enum(domain: str, resolve: bool = True) -> dict:
    """Passive subdomain discovery (subfinder + crt.sh): per-host records with scope status; out-of-scope
    names kept but not resolved; wildcard DNS detected. Fails closed in bug bounty."""
    return await dnsmod.subdomain_enum(domain, resolve=resolve)


@mcp.tool()
async def dns_lookup(host: str, types: Optional[list[str]] = None,
                     nameserver: Optional[str] = None) -> dict:
    """Look up DNS records for one host: A, AAAA, CNAME, MX, NS, TXT, SOA, PTR
    (or a chosen subset via `types`). Flags CNAME destinations that fall out of
    scope — they are never auto-authorized. Enforces scope."""
    return await dnsmod.dns_lookup(host, types=types, nameserver=nameserver)


@mcp.tool()
async def dns_resolve(hosts: list[str]) -> dict:
    """Bulk-resolve a list of hostnames (dnsx preferred, python-socket
    fallback). In bugbounty mode, out-of-scope hosts are kept in the output but
    not resolved."""
    return await dnsmod.dns_resolve(hosts)


@mcp.tool()
async def dns_zone_transfer(domain: str, nameserver: Optional[str] = None, port: int = 53) -> dict:
    """Explicit AXFR test against `domain`'s nameservers (or `nameserver`). Success is recorded as a
    finding; hosts scope-tagged. Never run implicitly. Scope enforced."""
    return await dnsmod.dns_zone_transfer(domain, nameserver=nameserver, port=port)


def _htb_client() -> HTBClient | dict:
    try:
        return HTBClient()
    except HTBAuthError as e:
        return {"status": "auth_error", "message": str(e)}


@_optional_tool("htb")
async def htb_profile() -> dict:
    """Fetch the authenticated HTB user's profile. Requires HTB_TOKEN."""
    client = _htb_client()
    if isinstance(client, dict):
        return client
    try:
        return {"status": "ok", "data": await client.get_profile()}
    except HTBAuthError as e:
        return {"status": "auth_error", "message": str(e)}
    except Exception as e:  # noqa: BLE001 - surface any HTTP/API error to the caller
        return {"status": "error", "message": str(e)}


@_optional_tool("htb")
async def htb_list_machines(page: int = 1) -> dict:
    """List HTB machines (paginated). Requires HTB_TOKEN."""
    client = _htb_client()
    if isinstance(client, dict):
        return client
    try:
        return {"status": "ok", "data": await client.list_machines(page)}
    except Exception as e:  # noqa: BLE001
        return {"status": "error", "message": str(e)}


@_optional_tool("htb")
async def htb_active_machine() -> dict:
    """Get the machine currently spawned/active on the HTB VPN for this account."""
    client = _htb_client()
    if isinstance(client, dict):
        return client
    try:
        return {"status": "ok", "data": await client.get_active_machine()}
    except Exception as e:  # noqa: BLE001
        return {"status": "error", "message": str(e)}


@_optional_tool("htb")
async def htb_machine_profile(machine_id_or_name: str) -> dict:
    """Get details for a specific HTB machine by id or name."""
    client = _htb_client()
    if isinstance(client, dict):
        return client
    try:
        return {"status": "ok", "data": await client.get_machine_profile(machine_id_or_name)}
    except Exception as e:  # noqa: BLE001
        return {"status": "error", "message": str(e)}


def _find_ip(obj, _depth: int = 0):
    """Best-effort recursive search for an 'ip'-named field in an HTB API
    response — the exact response shape isn't officially documented and
    varies by endpoint, so this is deliberately loose rather than pinned to
    one schema."""
    if _depth > 6:
        return None
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key.lower() in ("ip", "ip_address") and isinstance(value, str) and value:
                return value
        for value in obj.values():
            found = _find_ip(value, _depth + 1)
            if found:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_ip(item, _depth + 1)
            if found:
                return found
    return None


@_optional_tool("htb")
async def htb_start_engagement(machine_id_or_name: str) -> dict:
    """Fetch an HTB machine's profile and pin its IP as the session target
    in one step (session_start under the hood) — ties 'authorized target'
    to what HTB itself reports as spawned for you, instead of a free-text
    string you type by hand. Falls back to returning the raw profile with
    manual_target_needed if it can't find an IP field in the response."""
    client = _htb_client()
    if isinstance(client, dict):
        return client
    try:
        profile = await client.get_machine_profile(machine_id_or_name)
    except Exception as e:  # noqa: BLE001
        return {"status": "error", "message": str(e)}

    ip = _find_ip(profile)
    if not ip:
        return {
            "status": "manual_target_needed",
            "message": "Couldn't find an IP field in the HTB response. "
            "Call session_start(engagement, target) yourself with the right IP.",
            "profile": profile,
        }

    start_result = sessionmod.session_start(machine_id_or_name, ip)
    return {"status": "ok", "target": ip, "session": start_result, "profile": profile}


@_optional_tool("htb")
async def htb_submit_flag(machine_id: int, flag: str, difficulty: int = 50) -> dict:
    """Submit an owned-user/root flag for an HTB machine. `difficulty` is your
    1-100 difficulty rating for the submission (HTB requires one)."""
    client = _htb_client()
    if isinstance(client, dict):
        return client
    try:
        return {"status": "ok", "data": await client.submit_flag(machine_id, flag, difficulty)}
    except Exception as e:  # noqa: BLE001
        return {"status": "error", "message": str(e)}


# ---- Step 5: compact tool schemas (cosmetic only; validation stays in pydantic) ----


def _compact_schema(o, _in_properties: bool = False):
    """Drop the cosmetic 'title' KEYWORD and collapse optional `anyOf [X, null]`
    to X. Keys inside a 'properties' mapping are parameter NAMES (a parameter
    may be called 'title') and are always kept. Server-side validation uses the
    pydantic argument model and is unchanged."""
    if isinstance(o, dict):
        if _in_properties:
            return {k: _compact_schema(v) for k, v in o.items()}
        o = {k: _compact_schema(v, _in_properties=(k in ("properties", "$defs", "definitions")))
             for k, v in o.items() if not (k == "title" and isinstance(v, str))}
        any_of = o.get("anyOf")
        if isinstance(any_of, list) and len(any_of) == 2 and {"type": "null"} in any_of:
            other = next(x for x in any_of if x != {"type": "null"})
            rest = {k: v for k, v in o.items() if k != "anyOf" and not (k == "default" and v is None)}
            o = {**other, **rest}
        return o
    if isinstance(o, list):
        return [_compact_schema(x) for x in o]
    return o


for _t in mcp._tool_manager._tools.values():
    _t.parameters = _compact_schema(_t.parameters)


if __name__ == "__main__":
    mcp.run()
