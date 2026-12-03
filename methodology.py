"""Methodology & skill engine (P8).

Claude Code is the reasoning engine; this module only supplies structured
knowledge and context. It NEVER executes a tool: every recommendation comes back
with `executed: false` and `requires_decision: true`.

Progressive disclosure (token efficiency):
  L1  methodology_list      catalog metadata only (id, name, one-line description)
  L2  methodology_show(id)  one SKILL.md (<= 4 KB, enforced by validation)
  L3  methodology_show(id, reference=...)   one reference file, paginated
  L4/5 artifacts are referenced by id (artifact_read), never inlined

Context-aware recommendations (methodology_next) evaluate declarative skill
`triggers` / `prerequisites` and decision-tree branches against what the
engagement ACTUALLY contains: service inventory (P7), endpoint inventory (P6),
findings (P4), execution trace (P5), scope + mode (config). Each match carries a
human-readable reason built from that evidence. Existing artifacts for a
suggested tool are surfaced so a scan is only repeated when justified.

Mode separation: skills under methodology/ctf/ are CTF-only, under
methodology/bugbounty/ bug-bounty-only (validated). Bug-bounty recommendations
fail closed when no scope is defined. Out-of-scope targets are never
recommended. Recommended tools are restricted to the enumeration-only MCP tool
set (KNOWN_TOOLS); skills referencing anything else fail validation.

Progress per engagement: sessions/<slug>/methodology/status.json (flock'd;
not_started | in_progress | completed | not_applicable | blocked + history),
linked to P4 findings and P5 runs; every mark is a P5 trace op.
"""
from __future__ import annotations

import fcntl
import json
import re
from contextlib import contextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

import session as sessionmod
from config import get_config

ROOT = Path(__file__).resolve().parent / "methodology"
STATUSES = ("not_started", "in_progress", "partially_completed", "completed", "not_applicable", "blocked")
MANUAL_TERMINAL = ("completed", "not_applicable", "blocked")
REQUIRED_SECTIONS = ["Objectives", "Enumeration steps", "Expected observations", "Evidence requirements",
                     "False positives", "Reuse existing artifacts", "Follow-up"]
MAX_SKILL_BYTES = 4096
MAX_REF_READ = 8000

# Enumeration-only MCP tools a skill may reference (kept in sync with server.py by tests).
KNOWN_TOOLS = {
    "session_start", "session_status", "session_note", "config_status", "set_mode", "dependency_status",
    "scan_quick", "scan_tcp", "scan_udp", "nmap_scan", "http_probe", "web_dir_scan", "ffuf_fuzz", "nikto_scan",
    "vhost_enum", "sitemap_build", "endpoint_inventory", "http_repeat", "http_diff", "jwt_analyze",
    "screenshot_capture", "subdomain_enum", "dns_lookup", "dns_resolve", "dns_zone_transfer",
    "smb_enum", "ftp_enum", "snmp_enum", "ssh_enum", "smtp_enum", "ldap_enum", "rdp_enum",
    "service_inventory", "cve_enrich", "finding_add", "finding_list", "finding_show", "finding_update",
    "finding_verify", "finding_capsule", "evidence_capture", "trace_list", "trace_show", "trace_replay",
    "trace_summary", "trace_resume", "artifact_list", "artifact_search", "artifact_read", "artifact_metadata",
    "asset_show", "shell_open", "shell_send", "shell_read", "shell_list", "shell_close",
    "methodology_list", "methodology_show", "methodology_next", "methodology_status", "methodology_mark",
    "ssh_authenticated_enum",
}
# opt-in MCP tool groups (registered only with PENTEST_MCP_TOOL_GROUPS=shell)
OPTIONAL_TOOLS = {"shell_open", "shell_send", "shell_read", "shell_list", "shell_close"}
# MCP tool name -> trace tool label, where they differ
TRACE_TOOL = {"nmap_scan": "nmap"}
_SCANNERS = {"scan_quick", "scan_tcp", "scan_udp"}
# trace tools that perform the same operation as an action's tool
EQUIVALENT_TOOLS = {"scan_quick": {"nmap", "scan_tcp"}, "scan_tcp": {"nmap", "scan_quick"}}


def _auth_enum_complete(ev: dict) -> bool:
    """ssh_authenticated_enum is complete for linux-host-enumeration only when
    the basic read-only profile (identity, system, session, sudo) was covered."""
    from tools.services.ssh_remote import PROFILES
    return set(PROFILES["basic"]) <= set((ev.get("args") or {}).get("checks") or [])


COMPLETION_RULES = {"ssh_authenticated_enum": _auth_enum_complete}
WEB_NAMES = {"http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http", "http?", "https?",
             "ssl/https", "http-mgmt", "www", "upnp"}
ENDPOINT_CLASSES = {
    "auth": re.compile(r"(?i)(login|log-in|signin|sign-in|logon|auth|oauth|sso|saml|token|session|register|"
                       r"signup|password|passwd|reset|forgot|mfa|2fa|otp|logout)"),
    "api": re.compile(r"(?i)(/api(/|$)|/v\d+(/|$)|/rest(/|$)|swagger|openapi|api-docs|\.json$)"),
    "graphql": re.compile(r"(?i)graphql|graphiql"),
    "admin": re.compile(r"(?i)/(admin|administrator|manage|management|console|dashboard|internal)(/|$)"),
    "upload": re.compile(r"(?i)upload|import|attachment|file"),
}


class MethodologyError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ====================================================================== loading


def _split_frontmatter(text: str) -> tuple[dict, str]:
    if not text.startswith("---"):
        raise MethodologyError("SKILL.md must start with a YAML frontmatter block (---)")
    end = text.find("\n---", 3)
    if end < 0:
        raise MethodologyError("unterminated frontmatter")
    meta = yaml.safe_load(text[3:end]) or {}
    body = text[end + 4:].lstrip("\n")
    return meta, body


def _sections(body: str) -> dict[str, str]:
    out, cur, buf = {}, None, []
    for ln in body.splitlines():
        m = re.match(r"^##\s+(.+?)\s*$", ln)
        if m:
            if cur:
                out[cur] = "\n".join(buf).strip()
            cur, buf = m.group(1), []
        elif cur:
            buf.append(ln)
    if cur:
        out[cur] = "\n".join(buf).strip()
    return out


def load_catalog(root: Path = None) -> dict:
    root = root or ROOT
    p = root / "catalog.yaml"
    if not p.exists():
        raise MethodologyError(f"catalog missing: {p}")
    return yaml.safe_load(p.read_text()) or {}


def load_skill(path: Path) -> dict:
    text = path.read_text()
    meta, body = _split_frontmatter(text)
    return {"meta": meta, "body": body, "sections": _sections(body), "bytes": len(text.encode()),
            "path": str(path), "frontmatter_text": text[: len(text) - len(body)] if body else text}


def _skill_path(root: Path, entry: dict) -> Path:
    return root / entry["path"] / "SKILL.md"


def _load_all(root: Path = None) -> tuple[dict, dict, list]:
    """Return (catalog, {id: skill}, problems)."""
    root = root or ROOT
    cat = load_catalog(root)
    skills, problems = {}, []
    for entry in cat.get("skills", []):
        p = _skill_path(root, entry)
        if not p.exists():
            problems.append({"id": entry.get("id"), "problem": "missing", "path": str(p)})
            continue
        try:
            sk = load_skill(p)
        except (MethodologyError, yaml.YAMLError) as e:
            problems.append({"id": entry.get("id"), "problem": "unparsable", "detail": str(e)})
            continue
        sk["entry"] = entry
        skills[entry["id"]] = sk
    return cat, skills, problems


def load_tree(root: Path, tree_id: str) -> dict:
    cat = load_catalog(root)
    entry = next((t for t in cat.get("trees", []) if t["id"] == tree_id), None)
    if entry is None:
        raise MethodologyError(f"unknown decision tree: {tree_id}")
    p = root / entry["path"]
    if not p.exists():
        raise MethodologyError(f"decision tree file missing: {p}")
    return yaml.safe_load(p.read_text())


# ====================================================================== validation


def _schema() -> dict:
    return json.loads((ROOT / "schemas" / "skill.schema.json").read_text())


def _version_tuple(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else x for x in re.split(r"[.\-]", str(v)))


def validate_skill(sk: dict, catalog: dict, all_ids: set, today: Optional[date] = None) -> list[dict]:
    """Return a list of issues {severity: error|warning, code, detail}."""
    import jsonschema
    issues = []
    meta, entry = sk["meta"], sk.get("entry", {})
    try:
        jsonschema.validate(json.loads(json.dumps(meta, default=str)), _schema())
    except jsonschema.ValidationError as e:
        issues.append({"severity": "error", "code": "schema", "detail": f"{'/'.join(map(str, e.path))}: {e.message}"})
    v2 = meta.get("schema_version") == 2
    if v2:  # V2: frontmatter (routing metadata) and body budgets are separate
        import methodology_v2
        issues += methodology_v2.validate_v2(sk, all_ids)
    elif sk["bytes"] > MAX_SKILL_BYTES:
        issues.append({"severity": "error", "code": "size",
                       "detail": f"SKILL.md is {sk['bytes']} bytes (> {MAX_SKILL_BYTES}); move detail to references/"})
    for s in REQUIRED_SECTIONS:
        if not sk["sections"].get(s):
            issues.append({"severity": "error", "code": "section", "detail": f"missing/empty section '## {s}'"})
    if entry and meta.get("id") != entry.get("id"):
        issues.append({"severity": "error", "code": "id", "detail": f"frontmatter id {meta.get('id')!r} != "
                                                                      f"catalog id {entry.get('id')!r}"})
    top = (entry.get("path") or "").split("/")[0]
    modes = set(meta.get("modes") or [])
    if top in ("ctf", "bugbounty") and modes != {top}:
        issues.append({"severity": "error", "code": "mode-separation",
                       "detail": f"skill under {top}/ must have modes [{top}] only, has {sorted(modes)}"})
    known_tools = KNOWN_TOOLS
    if v2:
        import methodology_v2
        known_tools = methodology_v2.registered_tools()
    for t in meta.get("mcp_tools", []) + [a.get("tool") for a in meta.get("actions", [])]:
        if t and t not in known_tools:
            issues.append({"severity": "error", "code": "tool",
                           "detail": f"unknown or non-enumeration tool {t!r}"})
    for f in meta.get("follow_up", []):
        if f not in all_ids:
            issues.append({"severity": "warning", "code": "follow-up", "detail": f"follow_up {f!r} not in catalog"})
    registry = catalog.get("source_registry", {})
    for src in meta.get("sources", []):
        reg = registry.get(src.get("id"))
        if reg and reg.get("current") and src.get("version") and \
                _version_tuple(src["version"]) < _version_tuple(reg["current"]):
            issues.append({"severity": "warning", "code": "outdated-source",
                           "detail": f"cites {src['id']} {src['version']}, current is {reg['current']}"})
    today = today or date.today()
    lr = meta.get("last_reviewed")
    if lr:
        lrd = lr if isinstance(lr, date) else date.fromisoformat(str(lr))
        if (today - lrd).days > int(meta.get("review_interval_days", 365)):
            issues.append({"severity": "warning", "code": "outdated-review",
                           "detail": f"last reviewed {lrd.isoformat()}, interval "
                                     f"{meta.get('review_interval_days', 365)} days exceeded"})
    return issues


def validate_all(root: Path = None, today: Optional[date] = None) -> dict:
    root = root or ROOT
    cat, skills, problems = _load_all(root)
    ids = {e["id"] for e in cat.get("skills", [])}
    report = {"skills": {}, "problems": problems, "trees": {}}
    for sid, sk in skills.items():
        report["skills"][sid] = validate_skill(sk, cat, ids, today)
    on_disk = {str(p.parent.relative_to(root)) for p in root.glob("*/*/*/SKILL.md")}
    catalogued = {e["path"] for e in cat.get("skills", [])}
    for extra in sorted(on_disk - catalogued):
        problems.append({"id": None, "problem": "uncatalogued", "path": extra})
    for t in cat.get("trees", []):
        try:
            tr = load_tree(root, t["id"])
            report["trees"][t["id"]] = _validate_tree(tr, ids)
        except (MethodologyError, yaml.YAMLError) as e:
            report["trees"][t["id"]] = [{"severity": "error", "code": "tree", "detail": str(e)}]
    errors = sum(1 for v in report["skills"].values() for i in v if i["severity"] == "error") + \
        sum(1 for v in report["trees"].values() for i in v if i["severity"] == "error") + \
        sum(1 for p in problems if p["problem"] in ("missing", "unparsable"))
    warnings = sum(1 for v in report["skills"].values() for i in v if i["severity"] == "warning") + \
        sum(1 for p in problems if p["problem"] == "uncatalogued")
    report.update({"errors": errors, "warnings": warnings, "ok": errors == 0})
    return report


def _validate_tree(tree: dict, ids: set) -> list[dict]:
    issues = []
    nodes = tree.get("nodes", {})
    if tree.get("root") not in nodes:
        issues.append({"severity": "error", "code": "tree-root", "detail": "root node missing"})
    for nid, node in nodes.items():
        for br in node.get("branches", []) + ([node["default"]] if node.get("default") else []):
            if not br.get("why"):
                issues.append({"severity": "error", "code": "tree-why", "detail": f"{nid}: branch without 'why'"})
            for r in br.get("recommend", []):
                if r not in ids:
                    issues.append({"severity": "error", "code": "tree-skill", "detail": f"{nid}: unknown skill {r}"})
            if br.get("next") and br["next"] not in nodes:
                issues.append({"severity": "error", "code": "tree-next", "detail": f"{nid}: unknown next {br['next']}"})
            for t in [br.get("tool")] if br.get("tool") else []:
                if t not in KNOWN_TOOLS:
                    issues.append({"severity": "error", "code": "tree-tool", "detail": f"{nid}: unknown tool {t}"})
    return issues


# ====================================================================== engagement context


class Context:
    """Compact facts derived from the engagement stores (read once per call)."""

    def __init__(self, engagement: Optional[str] = None):
        import evidence
        import inventory
        import service_inventory as si
        import trace as tracemod
        self.cfg = get_config()
        self.mode = self.cfg.mode
        self.scope = list(self.cfg.scope or [])
        self.session = sessionmod.get_current_session() if engagement is None else \
            sessionmod._load_state(sessionmod._slugify(engagement))
        self.services = [s for s in si.query(limit=100000, full=True, engagement=engagement).get("services", [])
                         if s.get("state") in ("open", "open|filtered")]
        self.endpoints = inventory.query(limit=100000, full=True, engagement=engagement).get("endpoints", [])
        st = inventory.stats(engagement)
        self.web_services = st.get("services_list", []) if st.get("status") == "ok" else []
        try:
            self.findings = evidence.list_findings(engagement=engagement)
        except evidence.EvidenceError:
            self.findings = []
        self.events = tracemod.list_events(engagement=engagement)
        self.ran: dict[str, list[dict]] = {}
        for e in self.events:
            if e.get("kind") == "execution" and e.get("status") == "ran":
                self.ran.setdefault(e["tool"], []).append(e)
        self.status = load_status(engagement)
        self.engagement = engagement
        try:
            with si._locked(engagement, write=False) as d:
                self.si_data = dict(d or {})
        except Exception:  # noqa: BLE001
            self.si_data = {}
        self.all_exec = [e for e in self.events if e.get("kind") == "execution"]

    def endpoint(self, host: Optional[str], port=None) -> tuple:
        """Canonical (endpoint, port) — hostname aliases and their IP are one."""
        import service_inventory as si
        if not host:
            return (None, port)
        try:
            key, _ = si.canonical_host(str(host), self.si_data, self.engagement)
        except Exception:  # noqa: BLE001
            key = str(host).lower()
        return (key, int(port) if port not in (None, "") else None)

    # ---- helpers ----
    ignore_scope = False  # relevance probe only (fail-closed reporting); never used to recommend

    def in_scope(self, host: str) -> bool:
        if self.ignore_scope:
            return True
        # both modes are enforced (v1.0.1): the central decision covers inline,
        # persisted CTF and file scopes; out-of-scope targets are never recommended
        return self.cfg.in_scope(host)

    def http_targets(self) -> list[dict]:
        out, seen = [], set()
        for s in self.services:
            name = (s.get("name") or "").lower()
            if s["proto"] == "tcp" and (name in WEB_NAMES or name.startswith("http") or
                                        "http" in (s.get("product") or "").lower() and name in ("", "unknown")):
                https = "https" in name or "ssl" in name or s["port"] in (443, 8443)
                url = f"{'https' if https else 'http'}://{s['host']}" + \
                    ("" if s["port"] in (80, 443) else f":{s['port']}") + "/"
                if url not in seen:
                    seen.add(url)
                    out.append({"host": s["host"], "port": s["port"], "url": url,
                                "evidence": f"TCP {s['port']} {name or 'http'} open on {s['host']}"
                                            f"{' (' + s['product'] + ')' if s.get('product') else ''}"})
        for w in self.web_services:
            url = w["origin"].rstrip("/") + "/"
            if url not in seen:
                seen.add(url)
                host = re.sub(r"^https?://|:\d+$", "", w["origin"])
                out.append({"host": host, "url": url, "port": None,
                            "evidence": f"web service {w['origin']} in endpoint inventory"})
        return out

    def endpoint_matches(self, cls: str) -> list[dict]:
        out = []
        for e in self.endpoints:
            hit = False
            if cls == "idor":
                hit = bool(e.get("path_params")) or any(p in ("id", "uid", "user_id", "account", "order_id")
                                                        for p in e.get("query_params", {}))
            elif cls == "form":
                hit = bool(e.get("form_params"))
            elif cls == "state_changing":
                hit = e.get("method") in ("POST", "PUT", "PATCH", "DELETE")
            elif cls == "params":
                hit = bool(e.get("query_params") or e.get("form_params") or e.get("path_params"))
            elif cls == "auth":
                hit = bool(ENDPOINT_CLASSES["auth"].search(e["url_template"])) or any(
                    re.search(r"(?i)pass", p) for p in e.get("form_params", {}))
            elif cls in ENDPOINT_CLASSES:
                hit = bool(ENDPOINT_CLASSES[cls].search(e["url_template"])) or (
                    cls == "api" and any("json" in c for c in e.get("content_types", [])))
            if hit:
                out.append({"host": e["host"], "url": e["url_template"], "endpoint_id": e["endpoint_id"],
                            "evidence": f"{cls} endpoint {e['method']} {e['url_template']} "
                                        f"(source: {', '.join(e.get('sources', [])[:2])})"})
        return out


# ---- declarative conditions (no eval) ----


class R:
    """Condition result: ok True/False/None(unknown -> needs confirmation)."""

    def __init__(self, ok, reasons=None, targets=None, excluded=None):
        self.ok, self.reasons, self.targets, self.excluded = ok, reasons or [], targets or [], excluded or []


def _filter_scope(ctx: Context, targets: list[dict]) -> tuple[list, list]:
    keep, drop = [], []
    for t in targets:
        (keep if ctx.in_scope(t["host"]) else drop).append(t)
    return keep, drop


def evaluate(cond: Any, ctx: Context) -> R:
    if cond is None or cond is True:
        return R(True)
    if cond is False:
        return R(False)
    if not isinstance(cond, dict) or len(cond) != 1:
        raise MethodologyError(f"condition must be a single-key mapping, got {cond!r}")
    (op, arg), = cond.items()
    if op == "all":
        rs = [evaluate(c, ctx) for c in arg]
        if any(r.ok is False for r in rs):
            return R(False, [x for r in rs if r.ok is False for x in r.reasons])
        tg = next((r.targets for r in rs if r.targets), [])
        ex = [x for r in rs for x in r.excluded]
        return R(None if any(r.ok is None for r in rs) else True, [x for r in rs for x in r.reasons], tg, ex)
    if op == "any":
        rs = [evaluate(c, ctx) for c in arg]
        hits = [r for r in rs if r.ok]
        if hits:
            return R(True, [x for r in hits for x in r.reasons], [t for r in hits for t in r.targets],
                     [x for r in rs for x in r.excluded])
        if any(r.ok is None for r in rs):
            return R(None, [x for r in rs if r.ok is None for x in r.reasons])
        return R(False, [], [], [x for r in rs for x in r.excluded])
    if op == "not":
        r = evaluate(arg, ctx)
        return R(None if r.ok is None else not r.ok, [f"not: {x}" for x in r.reasons])
    if op == "always":
        return R(bool(arg), ["always applicable"])
    if op == "mode":
        return R(ctx.mode == arg, [f"mode is {ctx.mode}"])
    if op == "scope_defined":
        ok = bool(ctx.scope) == bool(arg)
        tg = []
        if arg:  # domain-type scope entries become targets (asset discovery seeds)
            for e in ctx.scope:
                d = e.strip().lstrip("*.").lower()
                if d and not re.match(r"^[\d.:/]+$", d) and "." in d:
                    tg.append({"host": d, "domain": d, "evidence": f"scope entry {e}"})
        return R(ok, [f"scope {'defined: ' + ', '.join(ctx.scope[:4]) if ctx.scope else 'not defined'}"], tg)
    if op == "scan_ran":
        tools = {"scan_quick", "scan_tcp", "scan_udp", "nmap"}
        did = any(ctx.ran.get(t) for t in tools)
        return R(did == bool(arg), ["a port scan has run" if did else "no port scan recorded yet"])
    if op == "target_defined":
        tgt = (ctx.session or {}).get("target")
        ok = bool(tgt) == bool(arg)
        return R(ok, [f"engagement target {tgt}" if tgt else "no engagement target"],
                 [{"host": tgt, "evidence": f"engagement target {tgt}"}] if tgt and arg else [])
    if op in ("service", "port"):
        names = set([arg] if isinstance(arg, (str, int)) else (arg if isinstance(arg, list) else [arg.get("port")]))
        proto = arg.get("proto") if isinstance(arg, dict) else None
        tg = []
        for s in ctx.services:
            if op == "service" and (s.get("canonical") in names or (s.get("name") or "") in names):
                pass
            elif op == "port" and s["port"] in {int(n) for n in names} and (not proto or s["proto"] == proto):
                pass
            else:
                continue
            tg.append({"host": s["host"], "port": s["port"], "proto": s["proto"], "service_id": s["service_id"],
                       "evidence": f"{s['proto'].upper()} {s['port']} open on {s['host']} "
                                   f"({s.get('name') or '?'}{' ' + s['product'] if s.get('product') else ''})"
                                   f"{' [scan ' + s['source_runs'][-1] + ']' if s.get('source_runs') else ''}"})
        keep, drop = _filter_scope(ctx, tg)
        return R(bool(keep), [t["evidence"] for t in keep], keep, drop)
    if op == "http":
        keep, drop = _filter_scope(ctx, ctx.http_targets())
        return R(bool(keep) == bool(arg), [t["evidence"] for t in keep[:5]], keep if arg else [], drop)
    if op == "endpoint":
        classes = [arg] if isinstance(arg, str) else arg
        tg = [t for c in classes for t in ctx.endpoint_matches(c)]
        keep, drop = _filter_scope(ctx, tg)
        return R(bool(keep), [t["evidence"] for t in keep[:5]], keep, drop)
    if op == "os_hint":
        # product/version/banner text only — a service NAME like "microsoft-ds" is also used by Samba
        kw = {"linux": r"linux|ubuntu|debian|centos|red ?hat|fedora|alpine|samba|unix",
              "windows": r"windows|microsoft (?!.*samba)|iis"}[arg]
        tg = []
        for s in ctx.services:
            text = " ".join(str(s.get(k) or "") for k in ("product", "version", "extrainfo", "banner"))
            hit = bool(re.search(kw, text, re.I)) and not (arg == "windows" and re.search("samba", text, re.I))
            if arg == "windows" and (s.get("name") or "") in ("msrpc", "ms-wbt-server") and \
                    not re.search("samba", text, re.I):
                hit = True
            if hit:
                tg.append({"host": s["host"], "port": s["port"],
                           "evidence": f"{s['host']}:{s['port']} suggests {arg} ({(s.get('product') or s.get('name'))}"
                                       f"{' ' + s['version'] if s.get('version') else ''})"})
        keep, drop = _filter_scope(ctx, tg)
        return R(bool(keep), [t["evidence"] for t in keep[:3]], keep, drop)
    if op == "ad_indicators":
        tg = []
        for s in ctx.services:
            ad = s.get("canonical") == "ldap" or s["port"] in (88, 464, 3268, 3269) or \
                (s.get("name") or "") in ("kerberos-sec", "kpasswd5")
            summ = (s.get("enumerations", {}).get("ldap_enum") or {}).get("last_summary") or {}
            smb = (s.get("enumerations", {}).get("smb_enum") or {}).get("last_summary") or {}
            if ad or summ.get("domain") or (smb.get("domain") and s["port"] in (445, 139)):
                tg.append({"host": s["host"], "port": s["port"],
                           "evidence": f"{s['host']}:{s['port']} {s.get('name') or ''} indicates a directory "
                                       f"service{' (domain ' + (summ.get('domain') or smb.get('domain')) + ')' if summ.get('domain') or smb.get('domain') else ''}"})
        keep, drop = _filter_scope(ctx, tg)
        return R(bool(keep) == bool(arg), [t["evidence"] for t in keep[:3]], keep, drop)
    if op == "tool_ran":
        evs = ctx.ran.get(arg, [])
        return R(bool(evs), [f"{arg} ran {len(evs)}x (last run {evs[-1]['run_id']})" if evs else f"{arg} not run"])
    if op == "tool_not_ran":
        evs = ctx.ran.get(arg, [])
        return R(not evs, [f"{arg} has not run yet" if not evs else f"{arg} already ran"])
    if op == "jwt_seen":
        seen = bool(ctx.ran.get("jwt_analyze")) or any("JWT" in f["title"] for f in ctx.findings)
        return R(seen == bool(arg), ["JWT observed in engagement" if seen else "no JWT observed"])
    if op == "findings":
        a = arg if isinstance(arg, dict) else {}
        fs = [f for f in ctx.findings
              if (not a.get("status") or f["verification_status"] in ([a["status"]] if isinstance(a["status"], str) else a["status"]))
              and (not a.get("tool") or f.get("tool") == a["tool"])
              and (not a.get("lead_priority") or f["lead_priority"] == a["lead_priority"])
              and (not a.get("title_contains") or a["title_contains"].lower() in f["title"].lower())
              and f["lead_priority"] != "dead_end"]
        n = int(a.get("min", 1))
        return R(len(fs) >= n, [f"{len(fs)} matching finding(s): " + "; ".join(f["title"][:70] for f in fs[:3])],
                 [{"host": f["target"], "finding_id": f["finding_id"], "evidence": f["title"][:90]} for f in fs[:10]])
    if op == "skill_status":
        cur = (ctx.status.get(arg["skill"]) or {}).get("status", "not_started")
        want = arg.get("in") or [arg.get("status")]
        return R(cur in want, [f"skill {arg['skill']} is {cur}"])
    if op == "manual":
        return R(None, [f"requires confirmation: {arg}"])
    raise MethodologyError(f"unknown condition operator {op!r}")


# ====================================================================== status store


def _status_paths(engagement: Optional[str]):
    base = sessionmod.engagement_dir(engagement)
    if base is None:
        return None
    d = base / "methodology"
    d.mkdir(parents=True, exist_ok=True)
    return {"doc": d / "status.json", "lock": d / "status.lock"}


@contextmanager
def _locked_status(engagement: Optional[str], write: bool = True):
    p = _status_paths(engagement)
    if p is None:
        yield None
        return
    lock = open(p["lock"], "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        data = json.loads(p["doc"].read_text()) if p["doc"].exists() else {}
        yield data
        if write:
            tmp = p["doc"].with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, indent=1, default=str))
            tmp.replace(p["doc"])
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def load_status(engagement: Optional[str] = None) -> dict:
    with _locked_status(engagement, write=False) as d:
        return d or {}


# ====================================================================== metrics


def _meter(kind: str, nbytes: int, item: str, engagement: Optional[str] = None) -> None:
    """Context-consumption metric (architecture §11): bytes of methodology
    served into the model context, per engagement."""
    import metrics
    metrics.record("methodology_load", engagement, kind=kind, item=item, bytes=nbytes)


# ====================================================================== public API


def methodology_list(mode: Optional[str] = None, category: Optional[str] = None, query: Optional[str] = None,
                     include_trees: bool = True, engagement: Optional[str] = None) -> dict:
    """Level-1 metadata only. Defaults to the CURRENT mode (CTF and bug-bounty
    methodologies are kept separate); pass mode explicitly to browse the other."""
    cat, skills, problems = _load_all()
    mode = mode or get_config().mode
    shared_view = mode == "shared"  # V2 shared packs applicable to the current mode, on demand
    if shared_view:
        mode = get_config().mode
    status = load_status(engagement)
    rows, shared = [], []
    for e in cat.get("skills", []):
        sk = skills.get(e["id"])
        m = sk["meta"] if sk else {}
        modes = m.get("modes") or e.get("modes") or []
        if mode != "all" and mode not in modes:
            continue
        own = mode == "all" or e["id"].startswith(mode + ".")
        if shared_view and own:
            continue
        if not shared_view and not own:
            # V2 shared packs (core/validation/reporting/web/ad/network) are only counted at L1:
            # the mode's own methodology stays separate and the list stays compact
            if (not category or category == e.get("category")) and (not query or query.lower() in (
                    e["id"] + " " + str(m.get("name")) + " " + str(m.get("description"))).lower()):
                shared.append(e["id"])
            continue
        if category and category != e.get("category"):
            continue
        if query and query.lower() not in (e["id"] + " " + str(m.get("name")) + " " + str(m.get("description"))).lower():
            continue
        rows.append({"id": e["id"], "name": m.get("name") or e.get("name"), "category": e.get("category"),
                     "modes": modes, "risk": m.get("risk_level"), "summary": (m.get("description") or "")[:140],
                     "status": (status.get(e["id"]) or {}).get("status", "not_started"),
                     "available": sk is not None})
    out = {"status": "ok", "mode": mode, "count": len(rows), "skills": rows,
           "problems": [p for p in problems if p["problem"] != "uncatalogued"],
           "hint": "methodology_next() for context-aware recommendations; methodology_show(id) to load one skill."}
    if shared:
        out["shared"] = {"count": len(shared), "list": "methodology_list(mode='shared')"}
    if include_trees and not shared_view:
        out["trees"] = [{"id": t["id"], "name": t.get("name"), "modes": t.get("modes")}
                        for t in cat.get("trees", []) if mode == "all" or mode in t.get("modes", [])]
    return out


def methodology_show(item_id: str, section: Optional[str] = None, reference: Optional[str] = None,
                     offset: int = 0, limit: int = 4000, engagement: Optional[str] = None,
                     allow_quarantined: bool = False, ref_file: Optional[str] = None) -> dict:
    """Level 2: one skill (frontmatter + body or one section). Level 3: one
    reference file of that skill, paginated. Trees: structure + whys."""
    cat, skills, _ = _load_all()
    if item_id in {t["id"] for t in cat.get("trees", [])}:
        tree = load_tree(ROOT, item_id)
        out = {"status": "ok", "type": "tree", "tree": tree}
        _meter("tree", len(json.dumps(tree)), item_id, engagement)
        return out
    sk = skills.get(item_id)
    if sk is None:
        known = {e["id"] for e in cat.get("skills", [])}
        if item_id in known:
            return {"status": "error", "message": f"skill {item_id} is catalogued but its SKILL.md is missing"}
        return {"status": "error", "message": f"unknown skill or tree: {item_id}"}
    refs_dir = Path(sk["path"]).parent / "references"
    refs = sorted(p.name for p in refs_dir.glob("*.md")) if refs_dir.exists() else []
    import upstream_skills
    import adapt_skills
    import private_skills
    upstream = upstream_skills.refs_for_host(item_id)
    adapt = adapt_skills.refs_for_host(item_id)
    private = private_skills.refs_for_host(item_id)
    if reference and reference.startswith(upstream_skills.PREFIX):
        try:
            out = upstream_skills.read(item_id, reference, offset=max(0, int(offset)),
                                       limit=max(1, min(int(limit), MAX_REF_READ)))
        except upstream_skills.UpstreamError as e:
            return {"status": "error", "message": str(e), "available": upstream + adapt}
        _meter("reference", len(out["text"]), f"{item_id}/{reference}", engagement)
        return out
    if reference and reference.startswith(adapt_skills.PREFIX):
        try:
            out = adapt_skills.read(item_id, reference, offset=max(0, int(offset)),
                                    limit=max(1, min(int(limit), MAX_REF_READ)))
        except adapt_skills.AdaptError as e:
            return {"status": "error", "message": str(e), "available": upstream + adapt}
        _meter("reference", len(out["text"]), f"{item_id}/{reference}", engagement)
        return out
    if reference and reference.startswith(private_skills.PREFIX):
        try:
            out = private_skills.read(item_id, reference, offset=max(0, int(offset)),
                                      limit=max(1, min(int(limit), MAX_REF_READ)),
                                      allow_quarantined=bool(allow_quarantined), ref_file=ref_file)
        except private_skills.PrivateError as e:
            return {"status": "error", "message": str(e), "available": upstream + adapt + private}
        _meter("reference", len(out.get("text", "")), f"{item_id}/{reference}", engagement)
        return out
    if reference:
        if reference not in refs:
            return {"status": "error", "message": f"no reference {reference!r}; available: {refs}"}
        text = (refs_dir / reference).read_text()
        limit = max(1, min(int(limit), MAX_REF_READ))
        chunk = text[offset: offset + limit]
        _meter("reference", len(chunk), f"{item_id}/{reference}", engagement)
        nxt = offset + len(chunk)
        return {"status": "ok", "type": "reference", "skill": item_id, "reference": reference, "offset": offset,
                "text": chunk, "total_chars": len(text), "next_offset": nxt if nxt < len(text) else None}
    meta = sk["meta"]
    if section:
        body = sk["sections"].get(section)
        if body is None:
            return {"status": "error", "message": f"no section {section!r}; have {list(sk['sections'])}"}
        _meter("section", len(body), f"{item_id}#{section}", engagement)
        return {"status": "ok", "type": "skill_section", "skill": item_id, "section": section, "text": body}
    _meter("skill", sk["bytes"], item_id, engagement)
    shown = json.loads(json.dumps(meta, default=str))
    if meta.get("schema_version") == 2:
        import methodology_v2
        hidden = [k for k in methodology_v2.ROUTING_ONLY if k in shown]
        for k in hidden:
            shown.pop(k)
        if hidden:
            shown["_routing_metadata"] = ("evaluated server-side (" + ", ".join(hidden) + "); "
                                          "methodology_route(action='workflow', skill_id=...) for the DAG state")
    # Progressive disclosure: the private library can attach many refs to a popular host. Inline a
    # bounded set and point to the ranked, mode-aware resolver for the rest, so per-host load context
    # stays bounded regardless of library size. Native/upstream/adapt refs are always shown in full.
    PRIVATE_REF_CAP = 10
    out = {"status": "ok", "type": "skill", "id": item_id, "meta": shown,
           "body": sk["body"], "bytes": sk["bytes"],
           "references": refs + upstream + adapt + private[:PRIVATE_REF_CAP],
           "current_status": (load_status(engagement).get(item_id) or {}).get("status", "not_started")}
    if len(private) > PRIVATE_REF_CAP:
        out["private_references_truncated"] = {
            "shown": PRIVATE_REF_CAP, "total": len(private),
            "discover": "methodology_route(action='resolve', query='<task>') — ranked and mode-aware"}
    return out


def _fill(template: str, t: dict) -> Optional[str]:
    try:
        return template.format(**{k: v for k, v in t.items() if v is not None})
    except (KeyError, IndexError):
        return None


def _existing(ctx: Context, tool: str, t: dict) -> list[dict]:
    """Earlier successful runs of `tool` against this target (artifact reuse)."""
    out = []
    keys = [str(x) for x in (t.get("url"), t.get("host")) if x]
    for e in reversed(ctx.ran.get(tool, [])):
        tgt = str(e.get("target") or "")
        if any(k.rstrip("/") in tgt or tgt in k for k in keys):
            out.append({"run_id": e["run_id"], "ts": e.get("ts"), "evidence_refs": (e.get("evidence_refs") or [])[:3]})
        if len(out) >= 2:
            break
    return out


def _event_endpoint(ctx: Context, ev: dict) -> tuple:
    import scope as scopemod
    tgt = str(ev.get("target") or "")
    try:
        t = scopemod.parse_target(tgt)
        return ctx.endpoint(t.host, t.port)
    except (scopemod.ScopeError, ValueError):
        return ctx.endpoint(tgt, None)


def derive_progress(sk: dict, ctx: Context, targets: Optional[list] = None) -> dict:
    """Methodology state DERIVED from the execution trace (v1.0.1). A target is
    covered only by a SUCCESSFUL run of one of the skill's tools against the
    same canonical endpoint (and port, when both are known) that also meets the
    tool's completion rule. Status: completed (every target covered) |
    partially_completed (some covered, or a run that did not meet the rule) |
    in_progress (attempted, nothing succeeded yet) | blocked (every attempt was
    denied by policy) | not_started. One command never completes a branch that
    has other targets."""
    m = sk["meta"]
    # only the skill's PRIMARY operations (its actions, plus declared
    # equivalents) complete it — supporting tools such as ssh_enum for
    # linux-host-enumeration never do
    groups = []  # one tool-set per applicable action: EVERY action must succeed per target
    for a in m.get("actions", []):
        if a.get("when"):
            try:
                if evaluate(a["when"], ctx).ok is False:
                    continue
            except MethodologyError:
                continue
        g = {TRACE_TOOL.get(a["tool"], a["tool"])} | EQUIVALENT_TOOLS.get(a["tool"], set())
        if g not in groups:
            groups.append(g)
    tools = set().union(*groups) if groups else set()
    evs = [e for e in ctx.all_exec if e.get("tool") in tools]
    if not evs:
        return {"status": "not_started", "covered": [], "pending": [t.get("evidence") for t in targets or []][:5],
                "runs": []}
    tlist = targets or [{}]
    covered, partial, pending, runs = [], [], [], []
    denied_only = True
    for t in tlist:
        want = ctx.endpoint(t.get("host"), t.get("port")) if t else (None, None)
        mine = []
        for e in evs:
            if t:
                eh, ep = _event_endpoint(ctx, e)
                if eh != want[0] or (want[1] is not None and ep is not None and ep != want[1]):
                    continue
            mine.append(e)
        label = t.get("evidence") or t.get("url") or t.get("host") or "engagement"
        ok = [e for e in mine if e.get("status") == "ran"
              and COMPLETION_RULES.get(e.get("tool"), lambda _e: True)(e)]
        weak = [e for e in mine if e.get("status") == "ran" and e not in ok]
        done_groups = [g for g in groups if any(e.get("tool") in g for e in ok)]
        if ok and len(done_groups) < len(groups):  # some of the skill's operations still open
            weak, ok = weak + ok, []
        if any(e.get("status") != "denied" for e in mine) or not mine:
            denied_only = denied_only and bool(mine) and all(e.get("status") == "denied" for e in mine)
        if ok:
            covered.append(label)
            runs.append(ok[-1]["run_id"])
        elif weak:
            partial.append(label)
            runs.append(weak[-1]["run_id"])
        else:
            pending.append(label)
    if covered and not partial and not pending:
        status = "completed"
    elif covered or partial:
        status = "partially_completed"
    elif denied_only:
        status = "blocked"
    elif any(e.get("status") in ("failed", "timeout", "error", "missing_dependency") for e in evs):
        status = "in_progress"
    else:
        status = "not_started"
    return {"status": status, "covered": covered[:10], "partial": partial[:10], "pending": pending[:10],
            "runs": runs[-5:]}


def effective_status(stored: dict, derived: dict) -> tuple[str, str]:
    """(status, source). A manual terminal mark wins; otherwise the trace
    decides; a manual in_progress is kept while nothing has run yet."""
    st = (stored or {}).get("status", "not_started")
    if st in MANUAL_TERMINAL:
        return st, "manual"
    if derived["status"] != "not_started":
        return derived["status"], "derived"
    return st, ("manual" if st != "not_started" else "derived")


def _recommend_skill(sk: dict, ctx: Context) -> dict:
    """Evaluate one skill against the context -> classification + payload."""
    m = sk["meta"]
    sid = m["id"]
    st = (ctx.status.get(sid) or {}).get("status", "not_started")
    sr = m.get("scope_requirements", {})
    if m.get("schema_version") == 2:  # V2: deprecation, negative triggers, capability availability
        import methodology_v2
        pre = methodology_v2.route(sk, ctx)
        if pre:
            return pre
    if ctx.cfg.is_bugbounty and not ctx.scope and sr.get("requires_defined_scope", True):
        # would this skill be relevant if scope existed? -> report as blocked (fail-closed), never recommend
        ctx.ignore_scope = True
        try:
            probe = evaluate(m.get("triggers", True), ctx)
        finally:
            ctx.ignore_scope = False
        if probe.ok is False:
            return {"class": "irrelevant", "id": sid}
        return {"class": "blocked", "id": sid,
                "reason": "bug-bounty scope is not defined — fail-closed; define scope first"}
    trig = evaluate(m.get("triggers", True), ctx)
    if trig.ok is False:
        if trig.excluded and sr.get("targets_must_be_in_scope", True):
            return {"class": "out_of_scope", "id": sid,
                    "excluded": [t.get("evidence") for t in trig.excluded[:5]]}
        return {"class": "irrelevant", "id": sid}
    prog = derive_progress(sk, ctx, trig.targets)
    st, st_src = effective_status(ctx.status.get(sid) or {}, prog)
    if st in ("completed", "not_applicable"):
        return {"class": "done", "id": sid, "status": st, "status_source": st_src}
    if st == "blocked" and st_src == "derived":
        return {"class": "blocked", "id": sid, "reason": "every attempt so far was denied by policy/scope",
                "status_source": "derived"}
    if st == "blocked":
        return {"class": "blocked", "id": sid, "reason": (ctx.status.get(sid) or {}).get("note") or "marked blocked"}
    missing, confirm = [], []
    for pre in m.get("prerequisites", []):
        r = evaluate(pre.get("when", True), ctx)
        if r.ok is False:
            missing.append(pre.get("text") or json.dumps(pre.get("when")))
        elif r.ok is None:
            confirm.append(pre.get("text"))
    if missing:
        return {"class": "prereq", "id": sid, "missing_prerequisites": missing}
    targets = trig.targets
    if prog["status"] == "partially_completed" and targets:  # only what is still open
        done_labels = set(prog["covered"])
        targets = [t for t in targets if (t.get("evidence") or t.get("url") or t.get("host")) not in done_labels] \
            or targets
    actions = []
    scope_notes = []
    for a in m.get("actions", []):
        if a.get("when") and evaluate(a["when"], ctx).ok is False:
            continue
        for t in (targets or [{}])[: int(a.get("max_targets", 3))]:
            call = _fill(a.get("args", ""), t) if a.get("args") else ""
            if call is None:
                continue
            prev = _existing(ctx, a["tool"], t) if t else []
            act = {"tool": a["tool"], "suggested_call": f"{a['tool']}({call})", "why": a.get("why"),
                   "target": t.get("url") or (f"{t.get('host')}:{t.get('port')}" if t.get("port") else t.get("host"))}
            if a["tool"] in OPTIONAL_TOOLS:
                act["requires"] = "opt-in tool group: PENTEST_MCP_TOOL_GROUPS=shell (local shell, not remote)"
            if a["tool"] in _SCANNERS and t.get("host"):
                d = ctx.cfg.scope_check(t["host"])
                if d.allowed and d.ports:  # a full/top-N scan would be denied: suggest the authorized ports
                    ports = ",".join(map(str, d.ports[:50]))
                    act = {"tool": "nmap_scan", "suggested_call": f"nmap_scan(target='{t['host']}', ports='-p {ports}')",
                           "why": f"scope authorizes only {ports}"
                                  f"{'/' + ','.join(d.protocols) if d.protocols else ''} on {t['host']}",
                           "target": t["host"], "scope_adjusted": True}
                    prev = _existing(ctx, "nmap", t)
                    if prev:
                        act["existing_artifacts"] = prev
                    scope_notes.append(act["why"])
            if prev:
                act["existing_artifacts"] = prev
                act["advice"] = ("already run against this target — review the existing artifacts "
                                 "(artifact_read / artifact_metadata) and only re-run if new information "
                                 "justifies it")
            if not any(x["suggested_call"] == act["suggested_call"] for x in actions):
                actions.append(act)
    score = int(m.get("priority", 50)) + (25 if st == "in_progress" else 0) - \
        (10 * sum(1 for a in actions if a.get("existing_artifacts")))
    return {"class": "recommend", "id": sid, "name": m["name"], "category": sk["entry"].get("category"),
            "status": st, "status_source": st_src,
            "progress": {k: prog[k] for k in ("covered", "partial", "pending") if prog.get(k)},
            "risk_level": m.get("risk_level"), "score": score,
            "why": trig.reasons[:5] or ["applicable in this mode"],
            "targets": [t.get("evidence") for t in targets[:5]], "actions": actions[:6],
            "needs_confirmation": [c for c in confirm if c],
            **_v2_gate_fields(sk, ctx),
            "executed": False, "requires_decision": True}


def _v2_gate_fields(sk: dict, ctx) -> dict:
    if sk["meta"].get("schema_version") != 2:
        return {}
    import methodology_v2
    g = methodology_v2.gate_requirements(sk, ctx.mode)
    out = {}
    if g:
        out["requires_approval"] = [x for x in g if x["kind"] in ("approval", "config")]
        out["never_offered"] = [x["gate"] for x in g if x["kind"] == "unsupported"]
    if sk["meta"].get("workflow"):
        out["workflow"] = f"methodology_route(action='workflow', skill_id='{sk['meta']['id']}')"
    return out


def methodology_next(limit: int = 5, tree: Optional[str] = None, include_blocked: bool = True,
                     engagement: Optional[str] = None, meter: bool = True) -> dict:
    """Context-aware next steps. Never executes anything. With `tree`, walks a
    decision tree and explains each branch taken."""
    cat, skills, problems = _load_all()
    ctx = Context(engagement)
    if tree:
        return _traverse(tree, ctx, skills, limit)
    recs, blocked, prereq, oos, done, na, unavail = [], [], [], [], [], [], []
    for sid, sk in skills.items():
        if ctx.mode not in (sk["meta"].get("modes") or []):
            continue
        r = _recommend_skill(sk, ctx)
        {"recommend": recs, "blocked": blocked, "prereq": prereq, "out_of_scope": oos,
         "done": done, "not_applicable": na, "unavailable": unavail}.get(r["class"], []).append(r)
    recs.sort(key=lambda r: (-r["score"], r["id"]))
    shared = [r for r in recs if not r["id"].startswith(ctx.mode + ".")]
    recs = [r for r in recs if r["id"].startswith(ctx.mode + ".")]
    out = {"status": "ok", "mode": ctx.mode, "scope": ctx.scope[:10],
           "context": {"services": len(ctx.services), "web_endpoints": len(ctx.endpoints),
                       "findings": len(ctx.findings), "executions": sum(len(v) for v in ctx.ran.values())},
           "recommendations": recs[:limit], "more": max(0, len(recs) - limit),
           "shared_recommendations": shared[:limit],
           "executed": False,
           "policy": "Recommendations only — nothing was executed. Claude Code / the user decides; every "
                     "suggested tool still passes the central scope, mode and enumeration-only policy."}
    if include_blocked:
        out["blocked"] = [{"id": b["id"], "reason": b["reason"]} for b in blocked][:10]
        out["missing_prerequisites"] = [{"id": p["id"], "missing": p["missing_prerequisites"]} for p in prereq][:10]
        out["excluded_out_of_scope"] = oos[:10]
        if na:
            out["not_applicable_now"] = [{"id": x["id"], "reason": x["reason"]} for x in na][:10]
        if unavail:
            out["unavailable"] = [{"id": x["id"], "reason": x["reason"]} for x in unavail][:10]
    out["completed_or_na"] = len(done)
    if problems:
        out["catalog_problems"] = [p for p in problems if p["problem"] != "uncatalogued"]
    if meter:
        _meter("next", len(json.dumps(out)), "methodology_next", engagement)
    return out


def _traverse(tree_id: str, ctx: Context, skills: dict, limit: int) -> dict:
    tree = load_tree(ROOT, tree_id)
    if ctx.mode not in tree.get("modes", []):
        return {"status": "error", "message": f"tree {tree_id} does not apply in {ctx.mode} mode "
                                              f"(modes {tree.get('modes')})"}
    nodes, path, recs, visited = tree["nodes"], [], {}, set()
    queue = [(tree["root"], 0)]
    while queue:
        nid, depth = queue.pop(0)
        if nid in visited or depth > 12:
            continue
        visited.add(nid)
        node = nodes[nid]
        step = {"node": nid, "question": node.get("question"), "taken": [], "not_taken": 0}
        matched_any = False
        for br in node.get("branches", []):
            r = evaluate(br.get("when", True), ctx)
            if r.ok is False:
                step["not_taken"] += 1
                continue
            matched_any = True
            take = {"why": br["why"], "evidence": r.reasons[:4], "needs_confirmation": r.ok is None}
            if br.get("tool"):
                take["suggested_tool"] = br["tool"]
            rec_ids = [s for s in br.get("recommend", []) if s in skills and
                       ctx.mode in (skills[s]["meta"].get("modes") or [])]
            take["recommend"] = rec_ids
            for s in rec_ids:
                recs.setdefault(s, {"id": s, "name": skills[s]["meta"]["name"], "because": []})["because"].append(
                    f"{nid}: {br['why']}")
            step["taken"].append(take)
            if br.get("next"):
                queue.append((br["next"], depth + 1))
        if not matched_any and node.get("default"):
            d = node["default"]
            step["taken"].append({"why": d["why"], "default": True, "recommend": d.get("recommend", [])})
            for s in d.get("recommend", []):
                if s in skills and ctx.mode in (skills[s]["meta"].get("modes") or []):
                    recs.setdefault(s, {"id": s, "name": skills[s]["meta"]["name"], "because": []})["because"].append(
                        f"{nid}: {d['why']}")
            if d.get("next"):
                queue.append((d["next"], depth + 1))
        path.append(step)
    status = ctx.status
    ordered = [dict(v, status=(status.get(k) or {}).get("status", "not_started")) for k, v in recs.items()]
    ordered.sort(key=lambda r: r["status"] in ("completed", "not_applicable"))
    return {"status": "ok", "tree": tree_id, "name": tree.get("name"), "path": path,
            "recommended_skills": ordered[:max(limit, 1)], "executed": False,
            "policy": "Decision-tree guidance only — nothing was executed; decide before running any tool."}


def methodology_status(skill_id: Optional[str] = None, category: Optional[str] = None,
                       validate: bool = False, engagement: Optional[str] = None) -> dict:
    """Progress for the current mode, with P4/P5 linkage: stored status +
    activity derived from the trace (runs of the skill's tools) and findings
    produced by those tools. Optionally includes catalog validation."""
    cat, skills, problems = _load_all()
    ctx_mode = get_config().mode
    stored = load_status(engagement)
    import evidence
    import trace as tracemod
    events = tracemod.list_events(engagement=engagement)
    try:
        findings = evidence.list_findings(engagement=engagement)
    except evidence.EvidenceError:
        findings = []
    rows, counts = [], {s: 0 for s in STATUSES}
    sctx = Context(engagement)  # derived progress (v1.0.1) needs services/trace/aliases
    for sid, sk in skills.items():
        m = sk["meta"]
        if skill_id and sid != skill_id:
            continue
        if not skill_id and ctx_mode not in (m.get("modes") or []):
            continue
        if category and sk["entry"].get("category") != category:
            continue
        rec = stored.get(sid) or {}
        trig_targets = []
        try:
            trig_targets = evaluate(m.get("triggers", True), sctx).targets
        except MethodologyError:
            pass
        prog = derive_progress(sk, sctx, trig_targets)
        st, st_src = effective_status(rec, prog)
        counts[st] = counts.get(st, 0) + 1
        tools = set(m.get("mcp_tools", [])) - {"artifact_list", "artifact_search", "artifact_read",
                                                "artifact_metadata", "service_inventory", "endpoint_inventory",
                                                "finding_list", "finding_show", "trace_list", "trace_show"}
        runs = [e for e in events if e.get("tool") in tools and e.get("kind") == "execution"]
        rel_f = [f for f in findings if f.get("tool") in tools]
        row = {"id": sid, "name": m.get("name"), "status": st, "status_source": st_src,
               "stored_status": rec.get("status", "not_started"),
               "progress": {k: prog[k] for k in ("covered", "partial", "pending", "runs") if prog.get(k)},
               "updated_at": rec.get("updated_at"), "note": rec.get("note"),
               "activity": {"tool_runs": len(runs), "last_run": runs[-1]["run_id"] if runs else None,
                            "related_findings": len(rel_f), "linked_findings": rec.get("finding_refs", [])[-5:],
                            "linked_runs": rec.get("run_refs", [])[-5:]}}
        if st == "not_started" and runs:
            row["hint"] = "tools ran but none succeeded against this skill's targets"
        if skill_id:
            row["history"] = rec.get("history", [])[-20:]
        rows.append(row)
    out = {"status": "ok", "mode": ctx_mode, "counts": counts, "skills": rows,
           "missing_skills": [p for p in problems if p["problem"] == "missing"]}
    if validate:
        v = validate_all()
        out["validation"] = {"ok": v["ok"], "errors": v["errors"], "warnings": v["warnings"],
                             "issues": {k: i for k, i in v["skills"].items() if i},
                             "tree_issues": {k: i for k, i in v["trees"].items() if i},
                             "problems": v["problems"]}
    return out


def methodology_mark(skill_id: str, status: str, note: Optional[str] = None,
                     finding_ids: Optional[list] = None, run_ids: Optional[list] = None,
                     engagement: Optional[str] = None) -> dict:
    """Record progress for a skill (persisted per engagement, survives
    sessions). Links P4 findings and P5 runs; recorded as a P5 trace op."""
    import evidence
    import trace as tracemod
    if status not in STATUSES:
        return {"status": "error", "message": f"status must be one of {list(STATUSES)}"}
    cat = load_catalog()
    if skill_id not in {e["id"] for e in cat.get("skills", [])}:
        return {"status": "error", "message": f"unknown skill: {skill_id}"}
    finding_ids = [f for f in (finding_ids or [])]
    for fid in finding_ids:
        try:
            if evidence.get_finding(fid, engagement) is None:
                return {"status": "error", "message": f"no such finding: {fid}"}
        except evidence.EvidenceError as e:
            return {"status": "error", "message": str(e)}
    for rid in run_ids or []:
        if tracemod.get_event(rid, engagement) is None:
            return {"status": "error", "message": f"no such trace run: {rid}"}
    with _locked_status(engagement) as data:
        if data is None:
            return {"status": "error", "message": "No active engagement. Call session_start() first."}
        rec = data.setdefault(skill_id, {"status": "not_started", "history": [], "finding_refs": [], "run_refs": []})
        prev = rec["status"]
        rec["status"] = status
        rec["note"] = note
        rec["updated_at"] = _now()
        rec["finding_refs"] = list(dict.fromkeys(rec.get("finding_refs", []) + finding_ids))
        rec["run_refs"] = list(dict.fromkeys(rec.get("run_refs", []) + list(run_ids or [])))
        rec["history"].append({"ts": _now(), "from": prev, "to": status, "note": note,
                               "finding_ids": finding_ids, "run_ids": list(run_ids or [])})
    for fid in finding_ids:
        evidence.link_methodology(fid, skill_id, engagement)
    ev = tracemod.record_op("methodology_mark", "ran", {"skill": skill_id, "from": prev, "to": status,
                                                        "note": note}, finding_refs=finding_ids,
                            engagement=engagement)
    return {"status": "ok", "skill": skill_id, "from": prev, "to": status, "run_id": ev and ev["run_id"],
            "linked_findings": finding_ids, "linked_runs": list(run_ids or [])}


def progress_summary(engagement: Optional[str] = None) -> Optional[dict]:
    """Compact view for trace.progress()/resume(): counts + in-progress skills."""
    st = load_status(engagement)
    if not st:
        return None
    counts = {s: 0 for s in STATUSES}
    for v in st.values():
        counts[v.get("status", "not_started")] = counts.get(v.get("status", "not_started"), 0) + 1
    return {"counts": counts,
            "in_progress": [k for k, v in st.items() if v.get("status") == "in_progress"][:10],
            "blocked": [{"id": k, "note": v.get("note")} for k, v in st.items() if v.get("status") == "blocked"][:5]}
