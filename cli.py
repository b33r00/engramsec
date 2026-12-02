#!/usr/bin/env python3
"""ctf-recon: standalone CLI over the same core the MCP server exposes.

Every subcommand calls the exact tool function used by mcp_server/server.py, so
a script runs identically from the shell and as an MCP tool with no wrapper
divergence. Output is JSON on stdout; human-readable notes go to stderr.

Exit codes:
    0  ran (tool executed; check the JSON for the tool's own returncode)
    2  tool unavailable / no wordlist (couldn't run)
    3  denied by mode policy (out of scope / intrusive in bugbounty mode)
    1  usage or internal error

Usage:
    ctf-recon [--mode ctf|bugbounty] [--scope a,b] [--output-dir DIR] <cmd> ...
    ctf-recon config
    ctf-recon flags [--file PATH]        # or pipe text on stdin
    ctf-recon nmap 10.10.10.3 --ports -p- --extra "-sV -sC"
    ctf-recon web-dir http://target/ --ext php,txt [--tool ffuf --scan-mode file]
    ctf-recon vhost-enum http://10.10.10.3/ --domain target.htb
    ctf-recon sitemap-build http://target/ --depth 2
    ctf-recon endpoint-inventory query --param id
    ctf-recon http-repeat --evidence-id ev-...          (GET/HEAD/OPTIONS only by default)
    ctf-recon http-diff --url-a http://t/a --url-b http://t/b
    ctf-recon jwt-analyze eyJ...
    ctf-recon screenshot http://target/
    ctf-recon ffuf http://target/FUZZ
    ctf-recon nikto http://target/
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")

from config import load_config, set_config
from flag_extractor import extract_flags


def _emit(obj: dict) -> None:
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def _exit_for(result: dict) -> int:
    status = result.get("status")
    if status == "denied":
        return 3
    if status in {"unavailable", "no_wordlist"}:
        return 2
    return 0


def _run(coro) -> dict:
    return asyncio.run(coro)


def cmd_config(args) -> int:
    _emit(get_config_summary())
    return 0


def get_config_summary() -> dict:
    from config import get_config
    return get_config().summary()


def cmd_flags(args) -> int:
    if args.file:
        text = Path(args.file).expanduser().read_text(errors="replace")
    else:
        text = sys.stdin.read()
    flags = extract_flags(text)
    _emit({"status": "ok", "count": len(flags), "flags": flags})
    return 0


def cmd_nmap(args) -> int:
    from tools import recon
    result = _run(recon.nmap_scan(args.target, args.ports, args.extra))
    _emit(result)
    return _exit_for(result)


def cmd_scan_quick(args) -> int:
    from tools import recon
    result = _run(recon.scan_quick(args.target))
    _emit(result)
    return _exit_for(result)


def cmd_scan_tcp(args) -> int:
    from tools import recon
    result = _run(recon.scan_tcp(args.target, args.profile))
    _emit(result)
    return _exit_for(result)


def cmd_scan_udp(args) -> int:
    from tools import recon
    result = _run(recon.scan_udp(args.target, args.top))
    _emit(result)
    return _exit_for(result)


def cmd_http_probe(args) -> int:
    from tools import web
    result = _run(web.http_probe(args.target))
    _emit(result)
    return _exit_for(result)


def cmd_subdomain_enum(args) -> int:
    from tools import dns
    result = _run(dns.subdomain_enum(args.domain, resolve=not args.no_resolve))
    _emit(result)
    return _exit_for(result)


def cmd_dns_lookup(args) -> int:
    from tools import dns
    types = [t.strip().upper() for t in args.types.split(",")] if args.types else None
    result = _run(dns.dns_lookup(args.host, types=types, nameserver=args.nameserver))
    _emit(result)
    return _exit_for(result)


def cmd_dns_resolve(args) -> int:
    from tools import dns
    hosts = list(args.hosts)
    if args.file:
        hosts += Path(args.file).expanduser().read_text().splitlines()
    if hosts == ["-"] or (not hosts and not args.file):
        hosts = sys.stdin.read().splitlines()
    result = _run(dns.dns_resolve(hosts))
    _emit(result)
    return _exit_for(result)


def cmd_dns_zone_transfer(args) -> int:
    from tools import dns
    result = _run(dns.dns_zone_transfer(args.domain, nameserver=args.nameserver, port=args.port))
    _emit(result)
    return _exit_for(result)


def cmd_web_dir(args) -> int:
    from tools import web
    result = _run(web.web_dir_scan(args.url, args.wordlist, args.ext, tool=args.tool, mode=args.scan_mode,
                                   match_codes=args.mc, filter_codes=args.fc, filter_sizes=args.fs,
                                   filter_words=args.fw, filter_lines=args.fl, threads=args.threads,
                                   recursion_depth=args.depth, auto_calibrate=not args.no_calibrate,
                                   base_name=args.base_name, max_words=args.max_words, force=args.force,
                                   observe=not args.no_observe, attach_to=args.attach_to,
                                   wordlist_profile=args.wordlist_profile))
    _emit(result)
    return _exit_for(result)


def cmd_vhost_enum(args) -> int:
    from tools import web_surface
    cands = [c for c in (args.candidates or "").replace(",", " ").split()] or None
    result = _run(web_surface.vhost_enum(args.url, domain=args.domain, wordlist=args.wordlist,
                                         candidates=cands, max_candidates=args.max,
                                         follow_redirects=args.follow, force=args.force,
                                         observe=not args.no_observe, attach_to=args.attach_to))
    _emit(result)
    return _exit_for(result)


def cmd_sitemap_build(args) -> int:
    from tools import web_surface
    result = _run(web_surface.sitemap_build(args.url, depth=args.depth, max_pages=args.max_pages,
                                            max_js=args.max_js, use_katana=args.katana,
                                            passive=args.passive, include_js=not args.no_js,
                                            force=args.force, observe=not args.no_observe,
                                            attach_to=args.attach_to))
    _emit(result)
    return _exit_for(result)


def cmd_endpoint_inventory(args) -> int:
    from tools import web_surface
    result = web_surface.endpoint_inventory(
        action=args.action, host=args.host, path_contains=args.path, param=args.param,
        status=args.status, source=args.source, method=args.method, content_type=args.content_type,
        kind=args.kind, endpoint_id=args.endpoint_id, finding_id=args.finding_id, url=args.url,
        limit=args.limit, offset=args.offset, full=args.full)
    _emit(result)
    return 0 if result.get("status") in ("ok", "no_engagement") else 1


def _json_arg(value):
    return json.loads(value) if value else None


def cmd_http_repeat(args) -> int:
    from tools import web_surface
    raw = None
    if args.raw_file:
        raw = Path(args.raw_file).expanduser().read_text()
    elif args.raw_stdin:
        raw = sys.stdin.read()
    result = _run(web_surface.http_repeat(evidence_id=args.evidence_id, raw_request=raw,
                                          base_url=args.base_url, method=args.method,
                                          include_credentials=args.include_credentials,
                                          approve_state_change=args.approve_state_change,
                                          follow_redirects=args.follow,
                                          extra_headers=_json_arg(args.headers),
                                          observe=not args.no_observe, attach_to=args.attach_to))
    _emit(result)
    return _exit_for(result) if result.get("status") != "error" else 1


def cmd_http_diff(args) -> int:
    from tools import web_surface
    result = _run(web_surface.http_diff(a_evidence_id=args.a, b_evidence_id=args.b, url_a=args.url_a,
                                        url_b=args.url_b, headers_a=_json_arg(args.headers_a),
                                        headers_b=_json_arg(args.headers_b), method=args.method,
                                        follow_redirects=not args.no_follow,
                                        observe=not args.no_observe, attach_to=args.attach_to))
    _emit(result)
    return _exit_for(result) if result.get("status") != "error" else 1


def cmd_jwt_analyze(args) -> int:
    from tools import jwt_analyze
    token = args.token
    if token == "-":
        token = sys.stdin.read().strip()
    result = _run(jwt_analyze.jwt_analyze(token=token, evidence_id=args.evidence_id, target=args.target,
                                          observe=not args.no_observe, attach_to=args.attach_to))
    _emit(result)
    return 0 if result.get("status") == "ran" else 1


def cmd_screenshot(args) -> int:
    from tools import web_surface
    result = _run(web_surface.screenshot_capture(args.url, engine=args.engine, width=args.width,
                                                 height=args.height, observe=not args.no_observe,
                                                 attach_to=args.attach_to))
    _emit(result)
    return _exit_for(result)


def cmd_ffuf(args) -> int:
    from tools import web
    result = _run(web.ffuf_fuzz(args.url, args.wordlist, args.extra, wordlist_profile=args.wordlist_profile,
                                wordlist_purpose=args.wordlist_purpose,
                                approve_state_change=args.approve_state_change, max_words=args.max_words))
    _emit(result)
    return _exit_for(result)


def cmd_adapter(args) -> int:
    import adapters
    if args.action == "status":
        result = _run(adapters.status())
    else:
        result = _run(adapters.run(args.name, args.targets, json.loads(args.options), approve=args.approve,
                                   timeout=args.timeout, force=args.force))
    _emit(result)
    return 0 if result.get("status") in ("ok", "ran") else 1


def cmd_burp(args) -> int:
    import burp_bridge as bb
    if args.action == "health":
        result = bb.health()
    elif args.action == "issue_definitions":
        result = bb.issue_definitions()
    elif args.action == "scan_status":
        result = bb.scan_status(args.task_id)
    elif args.action == "import_issues":
        result = bb.import_issues(args.task_id)
    else:
        result = _run(bb.scan_launch(args.urls or [], approve=args.approve,
                                     scan_configuration=args.scan_configuration))
    _emit(result)
    return 0 if result.get("status") in ("ok", "ran") else 1


def cmd_platform(args) -> int:
    import platforms
    if args.action == "scope-import":
        result = platforms.scope_import(args.platform, args.program, out_path=args.out, from_file=args.from_file)
    else:
        result = platforms.report_draft(args.finding, args.platform)
    _emit(result)
    return 0 if result.get("status") == "ok" else 1


def cmd_wordlists(args) -> int:
    import wordlist_manager as wlm
    if args.action == "select":
        result = wlm.select(profile=args.profile, purpose=args.purpose or "web_content", tech=args.tech,
                            wordlist=args.wl_id or args.path)
    else:
        result = wlm.catalog(action=args.action, purpose=args.purpose, query=args.query, wordlist_id_=args.wl_id,
                             path=args.path, limit=args.limit, offset=args.offset)
    _emit(result)
    return 0 if result.get("status") == "ok" else 1


def cmd_nikto(args) -> int:
    from tools import web
    result = _run(web.nikto_scan(args.url))
    _emit(result)
    return _exit_for(result)


def cmd_session_start(args) -> int:
    import session as sessionmod
    scope = [s for s in (args.scope or "").replace(",", " ").split()] or None
    result = sessionmod.session_start(args.engagement, args.target, args.phase, scope,
                                      scope_file=args.scope_file)
    _emit(result)
    return 0 if result.get("status") != "error" else 1


def cmd_scope(args) -> int:
    import scope as scopemod
    c = args.scope_cmd
    if c == "validate":
        out = scopemod.scope_validate(args.path)
        _emit(out)
        return 0 if out.get("valid") else 1
    if c == "show":
        out = scopemod.scope_show(args.engagement)
    elif c == "check":
        out = scopemod.scope_check(args.target, args.port, args.method)
        _emit(out)
        return 0 if out.get("allowed") else 3
    else:
        out = scopemod.scope_summary()
    _emit(out)
    return 0


def cmd_integrity(args) -> int:
    import evidence_integrity as ei
    try:
        c = args.ig_cmd
        if c == "status":
            out = ei.evidence_integrity_status(args.engagement)
        elif c == "verify":
            out = ei.evidence_verify(args.engagement, args.full, args.anchor)
        elif c == "manifest":
            out = ei.evidence_manifest(args.engagement, not args.no_export, args.seq_from, args.limit, args.event,
                                       args.issues_only)
        else:
            out = ei.evidence_anchor(args.engagement, args.out)
    except ei.IntegrityError as e:
        out = {"status": "error", "message": str(e)}
    _emit(out)
    if out.get("status") != "ok":
        return 1
    return 2 if out.get("integrity") == "tampered" or out.get("overall") == "tampered" else 0


def cmd_skills(args) -> int:
    import skills as sk
    try:
        if args.command == "context":
            out = sk.context_report(args.engagement)
        elif args.sk_cmd == "list":
            out = sk.skills_list(args.mode_filter)
        elif args.sk_cmd == "suggest":
            out = sk.skill_suggest(args.engagement, args.limit)
        elif args.sk_cmd == "context":
            out = sk.skill_context(args.name, args.engagement)
        else:
            import asyncio
            import server
            out = sk.skills_validate({t.name for t in asyncio.run(server.mcp.list_tools())} |
                                     set(server.OPTIONAL_TOOLS))
    except sk.SkillError as e:
        out = {"status": "error", "message": str(e)}
    _emit(out)
    return 0 if out.get("status") in ("ok", "not_applicable") else 1


def cmd_metrics(args) -> int:
    import metrics
    import output_flags as of
    c = args.command
    if c == "metrics":
        out = metrics.metrics_summary(args.engagement) if args.m_cmd == "summary" else \
            metrics.metrics_export(args.engagement, args.event, args.since, args.fmt, args.limit)
    else:
        if args.f_cmd == "list":
            out = of.output_flags_list(args.status, args.type, args.tool, None, args.limit, args.offset,
                                       args.engagement)
        elif args.f_cmd == "show":
            out = of.output_flags_show(args.flag_id, args.engagement)
        else:
            out = of.output_flag_review(args.flag_id, args.status, args.note, args.engagement)
    _emit(out)
    return 0 if out.get("status") == "ok" else 1


def cmd_state(args) -> int:
    import engagement as E
    c = args.command
    try:
        if c == "engagement":
            out = E.engagement_summary(args.engagement) if args.eng_cmd == "summary" else E.engagement_resume(args.engagement)
        elif c == "checkpoint":
            out = E.checkpoint_create(args.engagement, args.reason, args.note) if args.cp_cmd == "create" \
                else E.checkpoint_read(args.engagement, args.markdown)
            if c == "checkpoint" and args.cp_cmd == "read" and args.markdown:
                sys.stdout.write(out["markdown"])
                return 0
        else:
            h = args.hyp_cmd
            if h == "add":
                out = E.hypothesis_add(args.title, args.description or "", args.target, args.status,
                                       args.support, args.contradict, args.finding, args.note, args.engagement)
            elif h == "update":
                out = E.hypothesis_update(args.hypothesis_id, args.status, args.support, args.contradict,
                                          args.finding, args.note, None, args.engagement)
            else:
                out = E.hypothesis_list(args.status, args.target, args.open, args.limit, args.full, args.engagement)
    except E.EngagementError as e:
        out = {"status": "error", "message": str(e)}
    _emit(out)
    return 0 if out.get("status") == "ok" else 1


def cmd_session_status(args) -> int:
    import session as sessionmod
    _emit(sessionmod.session_status(args.engagement))
    return 0


def cmd_finding_add(args) -> int:
    import evidence
    result = evidence.add_finding(args.title, args.target, tool=args.tool, severity=args.severity,
                                  lead_priority=args.priority, verification_status=args.status,
                                  verify_marker=args.marker, notes=args.notes or "",
                                  engagement=args.engagement)
    _emit(result)
    return 0


def cmd_finding_list(args) -> int:
    import evidence
    result = evidence.list_findings(engagement=args.engagement, lead_priority=args.priority,
                                    verification_status=args.status, severity=args.severity)
    _emit({"status": "ok", "count": len(result), "findings": result})
    return 0


def cmd_finding_show(args) -> int:
    import evidence
    rec = evidence.get_finding(args.finding_id, engagement=args.engagement)
    _emit(rec or {"status": "error", "message": "not found"})
    return 0 if rec else 1


def cmd_finding_update(args) -> int:
    import evidence
    result = evidence.update_finding(args.finding_id, lead_priority=args.priority,
                                     severity=args.severity, verification_status=args.status,
                                     notes=args.notes, note=args.note, engagement=args.engagement)
    _emit(result)
    return 0


def cmd_finding_verify(args) -> int:
    import evidence
    result = _run(evidence.verify_finding(args.finding_id, marker=args.marker, engagement=args.engagement))
    _emit(result)
    return 0 if result.get("status") in ("ran", "no_command_evidence") else 2


def cmd_finding_capsule(args) -> int:
    import evidence
    result = evidence.make_capsule(args.finding_id, verify_marker=args.marker, engagement=args.engagement)
    _emit(result)
    return 0


def cmd_evidence_capture(args) -> int:
    import evidence
    raw = Path(args.file).read_text() if args.file else sys.stdin.read()
    try:
        tool_result = json.loads(raw)
    except ValueError:
        _emit({"status": "error", "message": "stdin/--file must be a tool's JSON output"})
        return 1
    if args.finding:
        result = evidence.attach(args.finding, args.tool, args.target, tool_result, engagement=args.engagement)
    else:
        result = evidence.observe(args.tool, args.target, tool_result, engagement=args.engagement)
        if result is None:
            _emit({"status": "error", "message": "no capturable command output in input"})
            return 1
    _emit(result)
    return 0


def cmd_trace_list(args) -> int:
    import trace as tracemod
    evs = tracemod.list_events(engagement=args.engagement, status=args.status,
                               tool=args.tool, limit=args.limit)
    _emit({"status": "ok", "count": len(evs), "events": evs})
    return 0


def cmd_trace_show(args) -> int:
    import trace as tracemod
    ev = tracemod.get_event(args.run_id, engagement=args.engagement)
    _emit(ev or {"status": "error", "message": "not found"})
    return 0 if ev else 1


def cmd_trace_replay(args) -> int:
    import trace as tracemod
    _emit(tracemod.replay(engagement=args.engagement, run_id=args.run_id,
                          include_output=args.with_output))
    return 0


def cmd_trace_summary(args) -> int:
    import trace as tracemod
    _emit(tracemod.summary(engagement=args.engagement))
    return 0


def cmd_trace_resume(args) -> int:
    import trace as tracemod
    _emit(tracemod.resume(engagement=args.engagement))
    return 0


def cmd_artifact(args) -> int:
    import artifacts
    try:
        if args.artifact_cmd == "list":
            out = artifacts.artifact_list(kind=args.kind, tool=args.tool, target_contains=args.target,
                                          since=args.since, until=args.until, type=args.type,
                                          scope_status=args.scope_status, doc_type=args.doc_type,
                                          limit=args.limit, offset=args.offset, engagement=args.engagement)
        elif args.artifact_cmd == "search":
            out = artifacts.artifact_search(args.query, regex=args.regex, kind=args.kind, tool=args.tool,
                                            include_findings=not args.no_findings, limit=args.limit,
                                            offset=args.offset, target=args.target, type=args.type,
                                            finding=args.finding, service=args.service, endpoint=args.endpoint,
                                            since=args.since, until=args.until, scope_status=args.scope_status,
                                            metadata_only=args.metadata_only, engagement=args.engagement)
        elif args.artifact_cmd == "related":
            out = artifacts.artifact_related(args.id, depth=args.depth, limit=args.limit,
                                             engagement=args.engagement)
        elif args.artifact_cmd == "reindex":
            out = artifacts.artifact_reindex(full=args.full, engagement=args.engagement)
        elif args.artifact_cmd == "history":
            out = artifacts.artifact_search_history(limit=args.limit, engagement=args.engagement)
        elif args.artifact_cmd == "read":
            out = artifacts.artifact_read(args.id, field=args.field, offset=args.offset, limit=args.limit,
                                          start_line=args.start_line, max_lines=args.max_lines,
                                          grep=args.grep, allow_unverified=args.allow_unverified,
                                          engagement=args.engagement)
        elif args.artifact_cmd == "meta":
            out = artifacts.artifact_metadata(args.id, engagement=args.engagement)
        else:
            out = artifacts.asset_show(args.id, engagement=args.engagement)
    except artifacts.ArtifactError as e:
        _emit({"status": "error", "message": str(e)})
        return 1
    _emit(out)
    return 0 if out.get("status") == "ok" else 1


def _secret(args, name: str):
    """Credential from --<name>-env VAR, --<name>-stdin, or --<name> (literal;
    discouraged: visible in shell history / ps)."""
    env = getattr(args, f"{name}_env", None)
    if env:
        import os
        return os.environ.get(env)
    if getattr(args, f"{name}_stdin", False):
        return sys.stdin.readline().rstrip("\n")
    return getattr(args, name, None)


def _add_secret_args(sp, name: str, help_: str):
    flag = name.replace("_", "-")
    sp.add_argument(f"--{flag}", dest=name, help=f"{help_} (literal; prefer --{flag}-env / --{flag}-stdin)")
    sp.add_argument(f"--{flag}-env", dest=f"{name}_env", metavar="VAR", help=f"read {help_} from env VAR")
    sp.add_argument(f"--{flag}-stdin", dest=f"{name}_stdin", action="store_true", help=f"read {help_} from stdin")


def _svc_common(sp, default_port: int):
    sp.add_argument("host")
    sp.add_argument("--port", type=int, default=default_port)
    sp.add_argument("--force", action="store_true", help="bypass the scan reuse cache (re-probe)")
    sp.add_argument("--max-age", type=int, help="max age in seconds of a reusable cached result")
    sp.add_argument("--no-observe", action="store_true", help="don't create P4 observations")
    sp.add_argument("--attach-to", help="attach raw evidence to this finding id")


def cmd_svc(args) -> int:
    from tools.services import ftp, ldap, rdp, smb, smtp, snmp, ssh
    common = {"observe": not args.no_observe, "attach_to": args.attach_to, "force": args.force,
              "max_age": args.max_age}
    c = args.command
    if c == "smb-enum":
        coro = smb.smb_enum(args.host, args.port, username=args.username, password=_secret(args, "password"),
                            domain=args.domain, check_shares=not args.no_shares, use_nmap=not args.no_nmap, **common)
    elif c == "ftp-enum":
        coro = ftp.ftp_enum(args.host, args.port, check_anonymous=not args.no_anonymous, username=args.username,
                            password=_secret(args, "password"), list_files=args.list_files,
                            list_path=args.list_path, allow_plaintext_credentials=args.allow_plaintext, **common)
    elif c == "snmp-enum":
        coro = snmp.snmp_enum(args.host, args.port, community=_secret(args, "community"), version=args.version,
                              v3_user=args.v3_user, v3_auth_proto=args.v3_auth_proto,
                              v3_auth_pass=_secret(args, "v3_auth_pass"), v3_priv_proto=args.v3_priv_proto,
                              v3_priv_pass=_secret(args, "v3_priv_pass"), walk=args.walk, **common)
    elif c == "ssh-enum":
        coro = ssh.ssh_enum(args.host, args.port, use_keyscan=not args.no_keyscan,
                            check_auth_methods=not args.no_auth_methods, **common)
    elif c == "smtp-enum":
        coro = smtp.smtp_enum(args.host, args.port, implicit_tls=True if args.implicit_tls else None,
                              starttls=not args.no_starttls, **common)
    elif c == "ldap-enum":
        coro = ldap.ldap_enum(args.host, args.port, ldaps=True if args.ldaps else None, bind_dn=args.bind_dn,
                              password=_secret(args, "password"), allow_plaintext_bind=args.allow_plaintext,
                              authorized_search=args.authorized_search, search_base=args.base,
                              search_filter=args.filter, search_scope=args.scope_level,
                              attributes=[a for a in (args.attributes or "").split(",") if a] or None,
                              size_limit=args.size_limit, **common)
    else:
        coro = rdp.rdp_enum(args.host, args.port, use_nmap=args.nmap, **common)
    result = _run(coro)
    _emit(result)
    return _exit_for(result)


def cmd_service_inventory(args) -> int:
    from tools.services.inventory_api import service_inventory
    out = service_inventory(action=args.action, host=args.host, service=args.service, port=args.port,
                            proto=args.proto, service_id=args.service_id, limit=args.limit, offset=args.offset,
                            full=args.full, unenumerated=True if args.unenumerated else None)
    _emit(out)
    return 0 if out.get("status") in ("ok", "no_engagement") else 1


def cmd_cve_enrich(args) -> int:
    import cve
    out = _run(cve.cve_enrich(service_id=args.service_id, host=args.host, port=args.port, proto=args.proto,
                              product=args.product, version=args.version, cpe=args.cpe, online=args.online,
                              refresh=args.refresh, max_results=args.max_results))
    _emit(out)
    return 0 if out.get("status") in ("ran", "not_cached", "insufficient_data") else 1


def cmd_methodology(args) -> int:
    import methodology as m
    c = args.meth_cmd
    try:
        if c == "list":
            out = m.methodology_list(mode=args.mode_filter, category=args.category, query=args.query,
                                     engagement=args.engagement)
        elif c == "show":
            out = m.methodology_show(args.item_id, section=args.section, reference=args.reference,
                                     offset=args.offset, limit=args.limit, engagement=args.engagement)
        elif c == "next":
            out = m.methodology_next(limit=args.limit, tree=args.tree, engagement=args.engagement)
        elif c == "status":
            out = m.methodology_status(skill_id=args.skill, category=args.category, validate=args.validate,
                                       engagement=args.engagement)
        elif c == "mark":
            out = m.methodology_mark(args.skill_id, args.status, note=args.note,
                                     finding_ids=args.finding or None, run_ids=args.run or None,
                                     engagement=args.engagement)
        elif c == "patterns":
            import methodology_v2 as mv2
            out = mv2.pattern_search(args.pattern_query, skill_id=args.skill, category=args.category,
                                     limit=args.limit)
        else:
            import methodology_v2 as mv2
            v = m.validate_all()
            reg = mv2.validate_registries() + mv2.validate_patterns()
            out = {"status": "ok" if v["ok"] and not reg else "error", **v, "registry_issues": reg}
    except m.MethodologyError as e:
        out = {"status": "error", "message": str(e)}
    _emit(out)
    return 0 if out.get("status") == "ok" else 1


def _add_p6_common(sp, force: bool = True):
    sp.add_argument("--no-observe", action="store_true", help="don't create P4 observations")
    sp.add_argument("--attach-to", help="attach raw artifacts to this finding id")
    if force:
        sp.add_argument("--force", action="store_true", help="ignore cached identical run; re-scan")


def _add_engagement_arg(sp):
    sp.add_argument("--engagement", help="target engagement (default: current)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ctf-recon", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    from version import PRODUCT, __version__
    p.add_argument("--version", action="version", version=f"{PRODUCT} {__version__} (ctf-recon CLI)")
    p.add_argument("--mode", choices=["ctf", "bugbounty"], help="override config.yaml mode")
    p.add_argument("--scope", help="comma/space-separated scope (CIDRs/hosts) for bugbounty mode")
    p.add_argument("--output-dir", help="override output directory")

    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("config", help="print the resolved effective config")
    sp.set_defaults(func=cmd_config)

    sp = sub.add_parser("flags", help="extract CTF flags from a file or stdin")
    sp.add_argument("--file", help="read text from this file instead of stdin")
    sp.set_defaults(func=cmd_flags)

    sp = sub.add_parser("nmap", help="port/service scan (nmap, rustscan/masscan fallback)")
    sp.add_argument("target")
    sp.add_argument("--ports", default="-p-", help="nmap-style port flag (default: -p-)")
    sp.add_argument("--extra", default="-sV -sC", help="extra nmap flags")
    sp.set_defaults(func=cmd_nmap)

    sp = sub.add_parser("scan-quick", help="fast top-100 TCP service scan (first look)")
    sp.add_argument("target")
    sp.set_defaults(func=cmd_scan_quick)

    sp = sub.add_parser("scan-tcp", help="TCP scan, configurable range")
    sp.add_argument("target")
    sp.add_argument("--profile", default="top1000",
                    help="top100 | top1000 | all | raw nmap port flag (use =: --profile=-p80)")
    sp.set_defaults(func=cmd_scan_tcp)

    sp = sub.add_parser("scan-udp", help="UDP top-N scan (slow)")
    sp.add_argument("target")
    sp.add_argument("--top", type=int, default=100)
    sp.set_defaults(func=cmd_scan_udp)

    sp = sub.add_parser("http-probe", help="HTTP status/title/tech/server (httpx, curl fallback)")
    sp.add_argument("target")
    sp.set_defaults(func=cmd_http_probe)

    sp = sub.add_parser("session-start", help="initialize/resume a local engagement (no HTB API)")
    sp.add_argument("engagement")
    sp.add_argument("target")
    sp.add_argument("--phase", default="recon")
    sp.add_argument("--scope", help="extra authorized scope (CTF) / required scope (bugbounty)")
    sp.add_argument("--scope-file", help="YAML bug-bounty scope file (preserved + hashed + normalized)")
    sp.set_defaults(func=cmd_session_start)

    ip = sub.add_parser("integrity", help="evidence integrity hash chain: status | verify | manifest | anchor")
    isub = ip.add_subparsers(dest="ig_cmd", required=True)
    i1 = isub.add_parser("status"); _add_engagement_arg(i1); i1.set_defaults(func=cmd_integrity)
    i2 = isub.add_parser("verify", help="exit 2 when tampering is detected")
    i2.add_argument("--full", action="store_true", help="re-hash every file (ignore the stat cache)")
    i2.add_argument("--anchor", help="anchor file exported earlier (detects a rebuilt chain)")
    _add_engagement_arg(i2); i2.set_defaults(func=cmd_integrity)
    i3 = isub.add_parser("manifest"); i3.add_argument("--no-export", action="store_true")
    i3.add_argument("--seq-from", type=int); i3.add_argument("--limit", type=int, default=20)
    i3.add_argument("--event"); i3.add_argument("--issues-only", action="store_true")
    _add_engagement_arg(i3); i3.set_defaults(func=cmd_integrity)
    i4 = isub.add_parser("anchor"); i4.add_argument("--out", help="also write the anchor here (outside the engagement)")
    _add_engagement_arg(i4); i4.set_defaults(func=cmd_integrity)

    kp = sub.add_parser("skills", help="native Claude Code skills: list | suggest | context | validate")
    ksub = kp.add_subparsers(dest="sk_cmd", required=True)
    k1 = ksub.add_parser("list"); k1.add_argument("--for-mode", dest="mode_filter", choices=["ctf", "bugbounty"])
    k1.set_defaults(func=cmd_skills)
    k2 = ksub.add_parser("suggest"); k2.add_argument("--limit", type=int, default=4); _add_engagement_arg(k2)
    k2.set_defaults(func=cmd_skills)
    k3 = ksub.add_parser("context"); k3.add_argument("name"); _add_engagement_arg(k3); k3.set_defaults(func=cmd_skills)
    k4 = ksub.add_parser("validate"); k4.set_defaults(func=cmd_skills)
    cxp = sub.add_parser("context", help="context budget report (CLAUDE.md, skills, methodology, MCP metadata)")
    cxsub = cxp.add_subparsers(dest="cx_cmd", required=True)
    c1 = cxsub.add_parser("report"); _add_engagement_arg(c1); c1.set_defaults(func=cmd_skills)

    mp = sub.add_parser("metrics", help="usage/token-efficiency metrics: summary | export")
    msub = mp.add_subparsers(dest="m_cmd", required=True)
    m1 = msub.add_parser("summary"); _add_engagement_arg(m1); m1.set_defaults(func=cmd_metrics)
    m2 = msub.add_parser("export"); m2.add_argument("--event"); m2.add_argument("--since")
    m2.add_argument("--fmt", default="ndjson", choices=["ndjson", "json", "csv"])
    m2.add_argument("--limit", type=int, default=0); _add_engagement_arg(m2); m2.set_defaults(func=cmd_metrics)
    fp = sub.add_parser("output-flags", help="suspicious-output flags: list | show | review")
    fsub = fp.add_subparsers(dest="f_cmd", required=True)
    f1 = fsub.add_parser("list"); f1.add_argument("--status"); f1.add_argument("--type"); f1.add_argument("--tool")
    f1.add_argument("--limit", type=int, default=20); f1.add_argument("--offset", type=int, default=0)
    _add_engagement_arg(f1); f1.set_defaults(func=cmd_metrics)
    f2 = fsub.add_parser("show"); f2.add_argument("flag_id"); _add_engagement_arg(f2); f2.set_defaults(func=cmd_metrics)
    f3 = fsub.add_parser("review"); f3.add_argument("flag_id")
    f3.add_argument("status", choices=["open", "acknowledged", "false_positive", "resolved"])
    f3.add_argument("--note"); _add_engagement_arg(f3); f3.set_defaults(func=cmd_metrics)

    ep = sub.add_parser("engagement", help="engagement state: summary | resume (read-only, executes nothing)")
    esub = ep.add_subparsers(dest="eng_cmd", required=True)
    for n in ("summary", "resume"):
        e1 = esub.add_parser(n); _add_engagement_arg(e1); e1.set_defaults(func=cmd_state)
    cp = sub.add_parser("checkpoint", help="compact checkpoint: create | read")
    csub = cp.add_subparsers(dest="cp_cmd", required=True)
    c1 = csub.add_parser("create"); c1.add_argument("--reason", default="manual"); c1.add_argument("--note")
    _add_engagement_arg(c1); c1.set_defaults(func=cmd_state)
    c2 = csub.add_parser("read"); c2.add_argument("--markdown", action="store_true")
    _add_engagement_arg(c2); c2.set_defaults(func=cmd_state)
    hp = sub.add_parser("hypothesis", help="hypotheses: add | update | list")
    hsub = hp.add_subparsers(dest="hyp_cmd", required=True)
    h1 = hsub.add_parser("add"); h1.add_argument("title"); h1.add_argument("--description")
    h1.add_argument("--target"); h1.add_argument("--status", default="proposed",
                                                 choices=["proposed", "investigating", "supported", "rejected", "inconclusive"])
    h2 = hsub.add_parser("update"); h2.add_argument("hypothesis_id")
    h2.add_argument("--status", choices=["proposed", "investigating", "supported", "rejected", "inconclusive"])
    for hh in (h1, h2):
        hh.add_argument("--support", action="append", help="supporting evidence id (repeatable)")
        hh.add_argument("--contradict", action="append", help="contradicting evidence id (repeatable)")
        hh.add_argument("--finding", action="append", help="related finding id (repeatable)")
        hh.add_argument("--note"); _add_engagement_arg(hh); hh.set_defaults(func=cmd_state)
    h3 = hsub.add_parser("list"); h3.add_argument("--status"); h3.add_argument("--target")
    h3.add_argument("--open", action="store_true"); h3.add_argument("--limit", type=int, default=50)
    h3.add_argument("--full", action="store_true"); _add_engagement_arg(h3); h3.set_defaults(func=cmd_state)

    sp = sub.add_parser("scope", help="scope policy: validate | show | check | summary")
    ssub = sp.add_subparsers(dest="scope_cmd", required=True)
    s1 = ssub.add_parser("validate", help="validate a YAML scope file without applying it")
    s1.add_argument("path"); s1.set_defaults(func=cmd_scope)
    s2 = ssub.add_parser("show", help="full normalized policy + provenance")
    _add_engagement_arg(s2); s2.set_defaults(func=cmd_scope)
    s3 = ssub.add_parser("check", help="central decision for one target")
    s3.add_argument("target"); s3.add_argument("--port", type=int); s3.add_argument("--method")
    s3.set_defaults(func=cmd_scope)
    s4 = ssub.add_parser("summary", help="compact scope overview")
    s4.set_defaults(func=cmd_scope)

    sp = sub.add_parser("session-status", help="show current/given engagement status")
    _add_engagement_arg(sp)
    sp.set_defaults(func=cmd_session_status)

    sp = sub.add_parser("finding-add", help="create a candidate finding")
    sp.add_argument("title")
    sp.add_argument("--target", required=True)
    sp.add_argument("--tool")
    sp.add_argument("--severity", default="unknown", choices=sorted(__import__("evidence").SEVERITIES))
    sp.add_argument("--priority", default="medium", choices=sorted(__import__("evidence").LEAD_PRIORITIES))
    sp.add_argument("--status", default="candidate", choices=sorted(__import__("evidence").VERIFICATION))
    sp.add_argument("--marker", help="benign marker string for enum-safe verification")
    sp.add_argument("--notes", default="")
    _add_engagement_arg(sp)
    sp.set_defaults(func=cmd_finding_add)

    sp = sub.add_parser("finding-list", help="list findings (filter by priority/status/severity)")
    sp.add_argument("--priority", choices=sorted(__import__("evidence").LEAD_PRIORITIES))
    sp.add_argument("--status", choices=sorted(__import__("evidence").VERIFICATION))
    sp.add_argument("--severity", choices=sorted(__import__("evidence").SEVERITIES))
    _add_engagement_arg(sp)
    sp.set_defaults(func=cmd_finding_list)

    sp = sub.add_parser("finding-show", help="show one finding")
    sp.add_argument("finding_id")
    _add_engagement_arg(sp)
    sp.set_defaults(func=cmd_finding_show)

    sp = sub.add_parser("finding-update", help="reclassify a finding (priority/severity/status)")
    sp.add_argument("finding_id")
    sp.add_argument("--priority", choices=sorted(__import__("evidence").LEAD_PRIORITIES))
    sp.add_argument("--severity", choices=sorted(__import__("evidence").SEVERITIES))
    sp.add_argument("--status", choices=sorted(__import__("evidence").VERIFICATION))
    sp.add_argument("--notes")
    sp.add_argument("--note", help="reason recorded in classification history")
    _add_engagement_arg(sp)
    sp.set_defaults(func=cmd_finding_update)

    sp = sub.add_parser("finding-verify", help="enum-safe re-run verification")
    sp.add_argument("finding_id")
    sp.add_argument("--marker")
    _add_engagement_arg(sp)
    sp.set_defaults(func=cmd_finding_verify)

    sp = sub.add_parser("finding-capsule", help="build a sanitized proof capsule")
    sp.add_argument("finding_id")
    sp.add_argument("--marker")
    _add_engagement_arg(sp)
    sp.set_defaults(func=cmd_finding_capsule)

    sp = sub.add_parser("evidence-capture", help="capture a tool's JSON output as evidence (stdin/--file)")
    sp.add_argument("--tool", required=True)
    sp.add_argument("--target", required=True)
    sp.add_argument("--finding", help="attach to this finding id (else create a candidate observation)")
    sp.add_argument("--file")
    _add_engagement_arg(sp)
    sp.set_defaults(func=cmd_evidence_capture)

    tp = sub.add_parser("trace", help="execution trace & investigation state")
    tsub = tp.add_subparsers(dest="trace_cmd", required=True)
    t1 = tsub.add_parser("list", help="list trace events")
    t1.add_argument("--status"); t1.add_argument("--tool"); t1.add_argument("--limit", type=int)
    _add_engagement_arg(t1); t1.set_defaults(func=cmd_trace_list)
    t2 = tsub.add_parser("show", help="show one trace event")
    t2.add_argument("run_id"); _add_engagement_arg(t2); t2.set_defaults(func=cmd_trace_show)
    t3 = tsub.add_parser("replay", help="read-only replay (never re-runs)")
    t3.add_argument("--run-id", dest="run_id"); t3.add_argument("--with-output", action="store_true")
    _add_engagement_arg(t3); t3.set_defaults(func=cmd_trace_replay)
    t4 = tsub.add_parser("summary", help="counts by status/tool")
    _add_engagement_arg(t4); t4.set_defaults(func=cmd_trace_summary)
    t5 = tsub.add_parser("resume", help="reconstruct investigation context (no execution)")
    _add_engagement_arg(t5); t5.set_defaults(func=cmd_trace_resume)

    # ---- P8 methodology ----
    mp = sub.add_parser("methodology", help="methodology & skill engine (guidance only, never executes)")
    msub = mp.add_subparsers(dest="meth_cmd", required=True)
    m1 = msub.add_parser("list", help="level-1 skill metadata for the current mode")
    m1.add_argument("--for-mode", dest="mode_filter", choices=["ctf", "bugbounty", "all"])
    m1.add_argument("--category"); m1.add_argument("--query"); _add_engagement_arg(m1)
    m1.set_defaults(func=cmd_methodology)
    m2 = msub.add_parser("show", help="one skill / section / reference / decision tree")
    m2.add_argument("item_id"); m2.add_argument("--section"); m2.add_argument("--reference")
    m2.add_argument("--offset", type=int, default=0); m2.add_argument("--limit", type=int, default=4000)
    _add_engagement_arg(m2); m2.set_defaults(func=cmd_methodology)
    m3 = msub.add_parser("next", help="context-aware recommendations (nothing is executed)")
    m3.add_argument("--limit", type=int, default=5); m3.add_argument("--tree", help="walk a decision tree")
    _add_engagement_arg(m3); m3.set_defaults(func=cmd_methodology)
    m4 = msub.add_parser("status", help="progress per skill (+ --validate)")
    m4.add_argument("--skill"); m4.add_argument("--category"); m4.add_argument("--validate", action="store_true")
    _add_engagement_arg(m4); m4.set_defaults(func=cmd_methodology)
    m5 = msub.add_parser("mark", help="set a skill's status, linking findings/runs")
    m5.add_argument("skill_id")
    m5.add_argument("status", choices=["not_started", "in_progress", "completed", "not_applicable", "blocked"])
    m5.add_argument("--note"); m5.add_argument("--finding", action="append"); m5.add_argument("--run", action="append")
    _add_engagement_arg(m5); m5.set_defaults(func=cmd_methodology)
    m6 = msub.add_parser("validate", help="validate catalog, skills (schema/sections/size/mode) and trees")
    m6.set_defaults(func=cmd_methodology)
    m7 = msub.add_parser("patterns", help="search AD knowledge patterns (knowledge only; an exact id = full entry)")
    m7.add_argument("pattern_query", nargs="?"); m7.add_argument("--skill"); m7.add_argument("--category")
    m7.add_argument("--limit", type=int, default=10); m7.set_defaults(func=cmd_methodology)

    # ---- P7 service enumeration ----
    sp = sub.add_parser("smb-enum", help="read-only SMB enumeration (smbclient/rpcclient/nmap)")
    _svc_common(sp, 445)
    sp.add_argument("--username"); sp.add_argument("--domain")
    _add_secret_args(sp, "password", "SMB password")
    sp.add_argument("--no-shares", action="store_true"); sp.add_argument("--no-nmap", action="store_true")
    sp.set_defaults(func=cmd_svc)
    sp = sub.add_parser("ftp-enum", help="FTP banner/FEAT/TLS/anonymous (listing only with --list-files)")
    _svc_common(sp, 21)
    sp.add_argument("--username"); _add_secret_args(sp, "password", "FTP password")
    sp.add_argument("--no-anonymous", action="store_true")
    sp.add_argument("--list-files", action="store_true", help="explicitly authorize directory listing")
    sp.add_argument("--list-path", default="/")
    sp.add_argument("--allow-plaintext", action="store_true", help="allow credentials without TLS")
    sp.set_defaults(func=cmd_svc)
    sp = sub.add_parser("snmp-enum", help="SNMP with an explicitly supplied community / v3 user (no guessing)")
    _svc_common(sp, 161)
    _add_secret_args(sp, "community", "SNMP community")
    sp.add_argument("--version", choices=["1", "2c"]); sp.add_argument("--v3-user")
    sp.add_argument("--v3-auth-proto", default="SHA"); sp.add_argument("--v3-priv-proto", default="AES")
    _add_secret_args(sp, "v3_auth_pass", "SNMPv3 auth passphrase")
    _add_secret_args(sp, "v3_priv_pass", "SNMPv3 privacy passphrase")
    sp.add_argument("--walk", default="standard", choices=["standard", "full", "none"])
    sp.set_defaults(func=cmd_svc)
    sp = sub.add_parser("ssh-enum", help="SSH banner/algorithms/host keys/auth methods")
    _svc_common(sp, 22)
    sp.add_argument("--no-keyscan", action="store_true"); sp.add_argument("--no-auth-methods", action="store_true")
    sp.set_defaults(func=cmd_svc)
    sp = sub.add_parser("smtp-enum", help="SMTP banner/EHLO/STARTTLS/AUTH mechanisms")
    _svc_common(sp, 25)
    sp.add_argument("--implicit-tls", action="store_true"); sp.add_argument("--no-starttls", action="store_true")
    sp.set_defaults(func=cmd_svc)
    sp = sub.add_parser("ldap-enum", help="LDAP RootDSE/domain info (search only with --authorized-search)")
    _svc_common(sp, 389)
    sp.add_argument("--ldaps", action="store_true"); sp.add_argument("--bind-dn")
    _add_secret_args(sp, "password", "LDAP bind password")
    sp.add_argument("--allow-plaintext", action="store_true", help="allow bind without TLS")
    sp.add_argument("--authorized-search", action="store_true", help="explicitly authorize a directory search")
    sp.add_argument("--base"); sp.add_argument("--filter", default="(objectClass=*)")
    sp.add_argument("--scope-level", default="one", choices=["base", "one", "sub"])
    sp.add_argument("--attributes", help="comma-separated"); sp.add_argument("--size-limit", type=int, default=50)
    sp.set_defaults(func=cmd_svc)
    sp = sub.add_parser("rdp-enum", help="RDP security protocols/NLA/certificate")
    _svc_common(sp, 3389)
    sp.add_argument("--nmap", action="store_true", help="add approved rdp nmap scripts")
    sp.set_defaults(func=cmd_svc)
    sp = sub.add_parser("service-inventory", help="normalized services, correlation chain, recommendations")
    sp.add_argument("action", nargs="?", default="list", choices=["list", "show", "recommend", "stats", "ingest"])
    sp.add_argument("--host"); sp.add_argument("--service"); sp.add_argument("--port", type=int)
    sp.add_argument("--proto"); sp.add_argument("--service-id"); sp.add_argument("--unenumerated", action="store_true")
    sp.add_argument("--limit", type=int, default=50); sp.add_argument("--offset", type=int, default=0)
    sp.add_argument("--full", action="store_true")
    sp.set_defaults(func=cmd_service_inventory)
    sp = sub.add_parser("cve-enrich", help="optional CVE candidates for a service (offline cache unless --online)")
    sp.add_argument("--service-id"); sp.add_argument("--host"); sp.add_argument("--port", type=int)
    sp.add_argument("--proto", default="tcp"); sp.add_argument("--product"); sp.add_argument("--version")
    sp.add_argument("--cpe"); sp.add_argument("--online", action="store_true", help="allow querying NVD")
    sp.add_argument("--refresh", action="store_true"); sp.add_argument("--max-results", type=int, default=20)
    sp.set_defaults(func=cmd_cve_enrich)

    ap = sub.add_parser("artifact", help="artifact index: list/search/read/meta/show/related/reindex/history")
    asub = ap.add_subparsers(dest="artifact_cmd", required=True)
    a1 = asub.add_parser("list", help="compact, paginated artifact rows (newest first)")
    a1.add_argument("--kind"); a1.add_argument("--tool"); a1.add_argument("--target")
    a1.add_argument("--type"); a1.add_argument("--scope-status"); a1.add_argument("--until")
    a1.add_argument("--doc-type", default="evidence")
    a1.add_argument("--since", help="ISO timestamp"); a1.add_argument("--limit", type=int, default=20)
    a1.add_argument("--offset", type=int, default=0); _add_engagement_arg(a1); a1.set_defaults(func=cmd_artifact)
    a2 = asub.add_parser("search", help="FTS5 search (relevance-ranked) -> ids + snippets")
    a2.add_argument("query"); a2.add_argument("--regex", action="store_true")
    a2.add_argument("--kind"); a2.add_argument("--tool"); a2.add_argument("--limit", type=int, default=20)
    a2.add_argument("--offset", type=int, default=0); a2.add_argument("--target"); a2.add_argument("--type")
    a2.add_argument("--finding"); a2.add_argument("--service"); a2.add_argument("--endpoint")
    a2.add_argument("--since"); a2.add_argument("--until"); a2.add_argument("--scope-status")
    a2.add_argument("--metadata-only", action="store_true")
    a2.add_argument("--no-findings", action="store_true"); _add_engagement_arg(a2)
    a2.set_defaults(func=cmd_artifact)
    a6 = asub.add_parser("related", help="connected runs/evidence/findings/endpoints/services")
    a6.add_argument("id"); a6.add_argument("--depth", type=int, default=2); a6.add_argument("--limit", type=int, default=40)
    _add_engagement_arg(a6); a6.set_defaults(func=cmd_artifact)
    a7 = asub.add_parser("reindex", help="rebuild the derived SQLite index from the filesystem")
    a7.add_argument("--full", action="store_true"); _add_engagement_arg(a7); a7.set_defaults(func=cmd_artifact)
    a8 = asub.add_parser("history", help="recent artifact searches")
    a8.add_argument("--limit", type=int, default=20); _add_engagement_arg(a8); a8.set_defaults(func=cmd_artifact)
    a3 = asub.add_parser("read", help="selective, paginated read of one field")
    a3.add_argument("id"); a3.add_argument("--field", help="dotted path, e.g. stdout, response.body, blob")
    a3.add_argument("--offset", type=int, default=0); a3.add_argument("--limit", type=int, default=4000)
    a3.add_argument("--start-line", type=int); a3.add_argument("--max-lines", type=int)
    a3.add_argument("--grep", help="regex: return matching lines only"); _add_engagement_arg(a3)
    a3.add_argument("--allow-unverified", action="store_true", help="read evidence that failed integrity checks")
    a3.set_defaults(func=cmd_artifact)
    a4 = asub.add_parser("meta", help="field tree, sizes, hashes, references (no content)")
    a4.add_argument("id"); _add_engagement_arg(a4); a4.set_defaults(func=cmd_artifact)
    a5 = asub.add_parser("show", help="binary asset metadata (path, mime, size, dims) — no bytes")
    a5.add_argument("id"); _add_engagement_arg(a5); a5.set_defaults(func=cmd_artifact)

    sp = sub.add_parser("subdomain-enum", help="passive subdomain discovery (subfinder + crt.sh)")
    sp.add_argument("domain")
    sp.add_argument("--no-resolve", action="store_true")
    sp.set_defaults(func=cmd_subdomain_enum)

    sp = sub.add_parser("dns-lookup", help="A/AAAA/CNAME/MX/NS/TXT/SOA/PTR for one host")
    sp.add_argument("host")
    sp.add_argument("--types", help="comma-separated record types (default: all)")
    sp.add_argument("--nameserver")
    sp.set_defaults(func=cmd_dns_lookup)

    sp = sub.add_parser("dns-resolve", help="bulk hostname resolution (dnsx, socket fallback)")
    sp.add_argument("hosts", nargs="*", help="hostnames (or '-' for stdin)")
    sp.add_argument("--file")
    sp.set_defaults(func=cmd_dns_resolve)

    sp = sub.add_parser("dns-zone-transfer", help="explicit AXFR test")
    sp.add_argument("domain")
    sp.add_argument("--nameserver")
    sp.add_argument("--port", type=int, default=53)
    sp.set_defaults(func=cmd_dns_zone_transfer)

    sp = sub.add_parser("web-dir", help="directory/file/extension discovery (ffuf/feroxbuster/gobuster)")
    sp.add_argument("url")
    sp.add_argument("--wordlist")
    sp.add_argument("--ext", default="", help="comma-separated extensions, no dots")
    sp.add_argument("--tool", default="auto", choices=["auto", "ffuf", "feroxbuster", "gobuster", "dirsearch"])
    sp.add_argument("--scan-mode", dest="scan_mode", default="dir", choices=["dir", "file", "ext"],
                    help="dir: wordlist(+ext) | file: word x ext | ext: <base-name>.<ext> discovery "
                         "(named --scan-mode so it never collides with the global --mode ctf|bugbounty)")
    sp.add_argument("--base-name", default="index", help="base name(s) for --scan-mode ext")
    sp.add_argument("--mc", help="match status codes (e.g. 200-299,301,403)")
    sp.add_argument("--fc", help="filter status codes")
    sp.add_argument("--fs", help="filter response sizes")
    sp.add_argument("--fw", help="filter word counts")
    sp.add_argument("--fl", help="filter line counts")
    sp.add_argument("--threads", type=int, help="capped by config threads")
    sp.add_argument("--depth", type=int, default=0, help="recursion depth (0 = none)")
    sp.add_argument("--max-words", type=int, help="cap wordlist entries")
    sp.add_argument("--wordlist-profile", help="small|medium|large|api|technology:<tech> (Wordlist Manager)")
    sp.add_argument("--no-calibrate", action="store_true", help="skip soft-404 baseline / ffuf -ac")
    _add_p6_common(sp)
    sp.set_defaults(func=cmd_web_dir)

    sp = sub.add_parser("vhost-enum", help="Host-header virtual host discovery")
    sp.add_argument("url")
    sp.add_argument("--domain", help="base domain for candidate names (prefix.domain)")
    sp.add_argument("--wordlist", help="prefix wordlist (default: bundled small list)")
    sp.add_argument("--candidates", help="explicit comma/space-separated vhost names")
    sp.add_argument("--max", type=int, default=2000, help="max candidates")
    sp.add_argument("--follow", action="store_true", help="follow redirects (scope revalidated)")
    _add_p6_common(sp)
    sp.set_defaults(func=cmd_vhost_enum)

    sp = sub.add_parser("sitemap-build", help="robots + sitemap + crawl + JS endpoints (+gau)")
    sp.add_argument("url")
    sp.add_argument("--depth", type=int, default=2)
    sp.add_argument("--max-pages", type=int, default=60)
    sp.add_argument("--max-js", type=int, default=25)
    sp.add_argument("--katana", default="auto", choices=["auto", "always", "never"])
    sp.add_argument("--passive", action="store_true", help="also query gau (passive archives)")
    sp.add_argument("--no-js", action="store_true", help="skip JavaScript endpoint extraction")
    _add_p6_common(sp)
    sp.set_defaults(func=cmd_sitemap_build)

    sp = sub.add_parser("endpoint-inventory", help="query/correlate the endpoint inventory")
    sp.add_argument("action", nargs="?", default="query",
                    choices=["query", "show", "stats", "params", "externals", "vhosts", "link", "add"])
    sp.add_argument("--host"); sp.add_argument("--path", help="path substring")
    sp.add_argument("--param"); sp.add_argument("--status", type=int)
    sp.add_argument("--source"); sp.add_argument("--method")
    sp.add_argument("--content-type"); sp.add_argument("--kind")
    sp.add_argument("--endpoint-id"); sp.add_argument("--finding-id")
    sp.add_argument("--url", help="for action=add")
    sp.add_argument("--limit", type=int, default=50); sp.add_argument("--offset", type=int, default=0)
    sp.add_argument("--full", action="store_true", help="return full endpoint records")
    sp.set_defaults(func=cmd_endpoint_inventory)

    sp = sub.add_parser("http-repeat", help="controlled replay of a captured request")
    src = sp.add_mutually_exclusive_group(required=True)
    src.add_argument("--evidence-id", help="http evidence id to replay")
    src.add_argument("--raw-file", help="file containing a raw HTTP request")
    src.add_argument("--raw-stdin", action="store_true", help="read a raw HTTP request from stdin")
    sp.add_argument("--base-url", help="scheme://host[:port] for relative raw requests")
    sp.add_argument("--method", help="override method")
    sp.add_argument("--headers", help="extra headers as JSON object")
    sp.add_argument("--include-credentials", action="store_true",
                    help="keep Authorization/Cookie/API-key headers (stripped by default)")
    sp.add_argument("--approve-state-change", action="store_true",
                    help="explicit approval for non GET/HEAD/OPTIONS methods")
    sp.add_argument("--follow", action="store_true", help="follow redirects (scope revalidated)")
    _add_p6_common(sp, force=False)
    sp.set_defaults(func=cmd_http_repeat)

    sp = sub.add_parser("http-diff", help="compare two HTTP responses")
    sp.add_argument("--a", help="evidence id for side A"); sp.add_argument("--b", help="evidence id for side B")
    sp.add_argument("--url-a"); sp.add_argument("--url-b")
    sp.add_argument("--headers-a", help="JSON object"); sp.add_argument("--headers-b", help="JSON object")
    sp.add_argument("--method", default="GET")
    sp.add_argument("--no-follow", action="store_true")
    _add_p6_common(sp, force=False)
    sp.set_defaults(func=cmd_http_diff)

    sp = sub.add_parser("jwt-analyze", help="passive JWT decode/inspection (no brute force/forgery)")
    sp.add_argument("token", nargs="?", help="JWT ('-' = stdin)")
    sp.add_argument("--evidence-id", help="scan a stored evidence record for JWTs")
    sp.add_argument("--target")
    _add_p6_common(sp, force=False)
    sp.set_defaults(func=cmd_jwt_analyze)

    sp = sub.add_parser("screenshot", help="capture a screenshot into evidence (gowitness/chromium/firefox)")
    sp.add_argument("url")
    sp.add_argument("--engine", default="auto")
    sp.add_argument("--width", type=int, default=1280); sp.add_argument("--height", type=int, default=800)
    _add_p6_common(sp, force=False)
    sp.set_defaults(func=cmd_screenshot)

    sp = sub.add_parser("ffuf", help="raw fuzzing; URL must contain FUZZ")
    sp.add_argument("url")
    sp.add_argument("--wordlist")
    sp.add_argument("--extra", default="")
    sp.add_argument("--wordlist-profile", help="small|medium|large|api|technology:<tech>")
    sp.add_argument("--wordlist-purpose", default="web_content",
                    help="web_content|parameters|api|dns|backup_config|extensions")
    sp.add_argument("--approve-state-change", action="store_true", help="allow non-safe method / body fuzzing")
    sp.add_argument("--max-words", type=int)
    sp.set_defaults(func=cmd_ffuf)

    sp = sub.add_parser("adapter", help="V2 adapters: status | run <name> <targets...>")
    sp.add_argument("action", choices=["status", "run"])
    sp.add_argument("name", nargs="?")
    sp.add_argument("targets", nargs="*")
    sp.add_argument("--options", default="{}", help="JSON object of adapter options")
    sp.add_argument("--approve", action="store_true", help="operator approval for gated adapters")
    sp.add_argument("--force", action="store_true")
    sp.add_argument("--timeout", type=int)
    sp.set_defaults(func=cmd_adapter)

    sp = sub.add_parser("burp", help="Burp Pro REST bridge (local)")
    sp.add_argument("action", choices=["health", "issue_definitions", "scan_status", "import_issues", "scan_launch"])
    sp.add_argument("--task-id")
    sp.add_argument("--url", action="append", dest="urls")
    sp.add_argument("--approve", action="store_true")
    sp.add_argument("--config", dest="scan_configuration")
    sp.set_defaults(func=cmd_burp)

    sp = sub.add_parser("platform", help="HackerOne/Bugcrowd read-only scope import and report drafts")
    sp.add_argument("action", choices=["scope-import", "report-draft"])
    sp.add_argument("--platform", default="generic")
    sp.add_argument("--program")
    sp.add_argument("--from-file")
    sp.add_argument("--out")
    sp.add_argument("--finding")
    sp.set_defaults(func=cmd_platform)

    sp = sub.add_parser("wordlists", help="Wordlist Manager: local catalog / selection (no downloads)")
    sp.add_argument("action", choices=["list", "show", "refresh", "roots", "add_root", "remove_root", "select"])
    sp.add_argument("--purpose")
    sp.add_argument("--query")
    sp.add_argument("--id", dest="wl_id")
    sp.add_argument("--path")
    sp.add_argument("--profile")
    sp.add_argument("--tech")
    sp.add_argument("--limit", type=int, default=25)
    sp.add_argument("--offset", type=int, default=0)
    sp.set_defaults(func=cmd_wordlists)

    sp = sub.add_parser("nikto", help="web server vuln/misconfig scan")
    sp.add_argument("url")
    sp.set_defaults(func=cmd_nikto)

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(mode=args.mode,
                          scope=[s for s in (args.scope or "").replace(",", " ").split()] or None,
                          output_dir=args.output_dir)
        set_config(cfg)
    except ValueError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 1
    try:
        return args.func(args)
    except Exception as e:  # noqa: BLE001 - surface as structured error, keep exit codes sane
        _emit({"status": "error", "message": str(e)})
        return 1


if __name__ == "__main__":
    sys.exit(main())
