"""EngramSec V2 adapter runner — the single policy path for every adapter
(contract documented in adapters/base.py)."""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from adapters.base import AdapterError, clean_options, summarize  # noqa: F401
from adapters.projectdiscovery import ADAPTERS, host_of
from adapters.projectdiscovery import interactsh_token as ish_token

_IDENTITY_CACHE: dict = {}
_SECRET_ENV = ("TOKEN", "KEY", "SECRET", "PASS", "USERNAME", "COOKIE", "AUTH")


def child_env() -> dict:
    """Environment for adapter subprocesses: the server's environment minus EngramSec/HTB
    credentials (a child never needs them; tokens reach a tool only via secret_config)."""
    return {k: v for k, v in os.environ.items()
            if not ((k.startswith("PENTEST_MCP_") or k.startswith("HTB_")) and any(m in k.upper() for m in _SECRET_ENV))}


@contextlib.contextmanager
def secret_config(key: str, value: str):
    """A private YAML config file `{key}: value` for tools that read flags from -config.
    0700 directory (XDG_RUNTIME_DIR when it is ours, else the system temp dir), 0600 file
    created with O_EXCL; never under sessions/ or output/; removed on success, failure,
    timeout and cancellation (finally). The path is not secret; the content is."""
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not (base and os.path.isdir(base) and os.stat(base).st_uid == os.getuid()):
        base = None
    d = tempfile.mkdtemp(prefix="engramsec-sec-", dir=base)
    try:
        os.chmod(d, 0o700)
        path = os.path.join(d, "config.yaml")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"{key}: {json.dumps(value)}\n")
        yield path
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _binary_path(adapter) -> Optional[str]:
    env = os.environ.get(f"PENTEST_MCP_BIN_{adapter.name.upper()}")
    if env:
        return env if os.path.isabs(env) and os.access(env, os.X_OK) else None
    return shutil.which(adapter.binary)


async def identify(adapter) -> dict:
    """Locate the binary and verify it is the expected program (never installs)."""
    path = _binary_path(adapter)
    if not path:
        return {"ok": False, "path": None, "reason": f"{adapter.binary} not found on PATH (not installed; "
                                                     f"EngramSec never installs tools)"}
    real = os.path.realpath(path)
    st = os.stat(real)
    key = (real, st.st_mtime_ns, st.st_size)
    if key in _IDENTITY_CACHE:
        return _IDENTITY_CACHE[key]
    try:
        proc = await asyncio.create_subprocess_exec(real, *adapter.version_args, stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.PIPE,
                                                    stdin=asyncio.subprocess.DEVNULL)
        out, err = await asyncio.wait_for(proc.communicate(), timeout=15)
        text = (out + err).decode(errors="replace")
    except (OSError, asyncio.TimeoutError) as e:
        res = {"ok": False, "path": path, "reason": f"version probe failed: {type(e).__name__}"}
        _IDENTITY_CACHE[key] = res
        return res
    low = text.lower()
    import re
    m = re.search(r"v?(\d+\.\d+\.\d+)", text)
    ok = any(t in low for t in adapter.identity_tokens)
    res = {"ok": ok, "path": path, "realpath": real, "version": m.group(1) if m else None}
    if not ok:
        res["reason"] = (f"{path} does not identify as {adapter.name} ({'/'.join(adapter.identity_tokens)}); "
                         f"another program with the same name (e.g. the Python httpx CLI) is refused")
    _IDENTITY_CACHE[key] = res
    return res


def _gates(adapter, mode: str) -> list[dict]:
    import methodology_v2 as mv2
    caps, gts = mv2.capabilities(), mv2.gates()
    cap = caps.get(adapter.capability) or {}
    names = ([cap["gate"]] if cap.get("gate") else []) + list(adapter.gates)
    out = []
    for g in names:
        info = gts.get(g) or {"kind": "unsupported"}
        if info.get("modes") and mode not in info["modes"]:
            continue
        out.append({"gate": g, "kind": info.get("kind"), "requirement": info.get("approval") or info.get("applies")})
    return out


async def _authorize_targets(adapter, targets: list[str], cfg, webcore) -> tuple[list, list]:
    allowed, denied = [], []
    for t in targets:
        t = str(t).strip()
        if not t:
            continue
        if any(ord(c) < 0x21 or ord(c) == 0x7f for c in t):  # list-file line injection (defence in depth)
            denied.append({"target": t[:80], "reason": "whitespace/control characters are not allowed in targets"})
            continue
        if adapter.target_kind == "url":
            if "://" not in t:
                denied.append({"target": t, "reason": "a full URL (scheme://host[:port]/) is required"})
                continue
            n = webcore.normalize_url(t) or t
            reason = await webcore.full_gate(n, tool=f"adapter:{adapter.name}")
            (denied.append({"target": t, "reason": reason}) if reason else allowed.append(n))
            continue
        host = t.lower().rstrip(".")
        if "/" in host or ":" in host and adapter.target_kind == "domain":
            denied.append({"target": t, "reason": f"{adapter.name} takes bare {adapter.target_kind} names"})
            continue
        d = cfg.authorize(host) if adapter.name == "naabu" else cfg.scope_check(host)
        (allowed.append(host) if d.allowed else denied.append({"target": t, "reason": d.reason}))
    return list(dict.fromkeys(allowed)), denied


def _annotate(adapter, records: list, cfg) -> dict:
    """Scope decision for every discovered asset — informational only, never authorization."""
    if not adapter.discovered:
        return {}
    seen, in_scope, out = set(), 0, []
    for r in records:
        for kind, val in adapter.discovered(r):
            if not val or (kind, val) in seen:
                continue
            seen.add((kind, val))
            host = host_of(val)[0] if kind == "url" else val
            d = cfg.scope_check(host)
            r.setdefault("scope", {})[val] = d.status
            if d.allowed:
                in_scope += 1
            else:
                out.append({"kind": kind, "value": val, "scope": d.status})
    return {"in_scope": in_scope, "not_authorized": out[:50], "not_authorized_count": len(out),
            "note": "Discovered hosts, CNAMEs, redirects and IPs are NEVER authorized by discovery; "
                    "only the scope file / session scope decides."}


async def run(name: str, targets: Optional[list] = None, options: Optional[dict] = None, approve: bool = False,
              timeout: Optional[int] = None, force: bool = False) -> dict:
    """Run one adapter under the full V2 contract. Returns a structured result;
    never raises for policy outcomes."""
    import evidence
    import ratelimit
    import scan_cache
    import trace as tracemod
    from config import get_config
    from tools import webcore
    from tools.runner import run_command
    cfg = get_config()
    adapter = ADAPTERS.get(name)
    if adapter is None:
        return {"status": "error", "message": f"unknown adapter {name!r}; known: {sorted(ADAPTERS)}"}
    targets = list(dict.fromkeys(str(t) for t in (targets or [])))
    opts, err = clean_options(adapter, options)
    base_args = {"adapter": name, "targets": targets[:20], "options": {k: v for k, v in opts.items()
                                                                       if k != "session" and not k.startswith("_")}}
    if err:
        return {"status": "error", "adapter": name, "message": err}
    import methodology_v2 as mv2
    cap = mv2.capabilities().get(adapter.capability) or {}
    if cap.get("status") in ("planned", "unsupported") or (cap.get("modes") and cfg.mode not in cap["modes"]):
        return {"status": "unavailable", "adapter": name,
                "reason": f"capability {adapter.capability} not offered in {cfg.mode} mode"}
    gates = _gates(adapter, cfg.mode)
    for g in gates:
        if g["kind"] == "unsupported":
            return {"status": "unavailable", "adapter": name, "gate": g["gate"], "reason": "unsupported gate"}
        if g["kind"] == "config":
            msg = adapter.needs_config() if adapter.needs_config else None
            if msg:
                return {"status": "unavailable", "adapter": name, "gate": g["gate"], "reason": msg}
        if g["kind"] == "approval" and not approve:
            return {"status": "approval_required", "adapter": name, "gate": g["gate"],
                    "requirement": g["requirement"], "executed": False,
                    "message": "Nothing was run. Re-issue with approve=True only after the operator approves."}
    if name == "ffuf":
        if len(targets) != 1:
            return {"status": "error", "adapter": name, "message": "ffuf takes exactly one URL containing FUZZ"}
        from tools import web
        return await web.ffuf_fuzz(targets[0], opts.get("wordlist"), opts.get("extra_args", ""),
                                   wordlist_profile=opts.get("wordlist_profile"),
                                   wordlist_purpose=opts.get("wordlist_purpose", "web_content"),
                                   approve_state_change=bool(opts.get("approve_state_change")),
                                   max_words=opts.get("max_words"))
    if adapter.target_kind != "none":
        if not targets:
            return {"status": "error", "adapter": name, "message": "targets required"}
        if len(targets) > adapter.max_targets:
            return {"status": "error", "adapter": name,
                    "message": f"at most {adapter.max_targets} targets per run for {name}"}
        allowed, denied = await _authorize_targets(adapter, targets, cfg, webcore)
    else:
        allowed, denied = [], []
    label = allowed[0] if len(allowed) == 1 else (f"{len(allowed)} targets" if allowed else name)
    if adapter.target_kind != "none" and not allowed:
        reason = "no target is authorized by the central scope policy (fail closed)"
        out = {"status": "denied", "adapter": name, "reason": reason, "denied_targets": denied,
               "result": {"denied": True, "denied_reason": reason}}
        return tracemod.finalize_tool("adapter_run", label, base_args, out)
    # naabu: scope port restrictions must cover the requested ports
    if name == "naabu":
        for h in allowed:
            d = cfg.scope_check(h)
            if d.ports:
                want = str(opts.get("ports") or "")
                if not want or not _ports_within(want, d.ports):
                    reason = f"scope restricts {h} to ports {d.ports[:20]}; pass ports= within them"
                    out = {"status": "denied", "adapter": name, "reason": reason,
                           "result": {"denied": True, "denied_reason": reason}}
                    return tracemod.finalize_tool("adapter_run", label, base_args, out)
    ident = await identify(adapter)
    if not ident["ok"]:
        return tracemod.finalize_tool("adapter_run", label, base_args, {
            "status": "missing_dependency" if not ident.get("path") else "unavailable", "adapter": name,
            "reason": ident["reason"], "result": None})
    pinned = adapter.pinned_inputs(opts) if adapter.pinned_inputs else {}
    args = {**base_args, "targets": allowed[:50], "pinned": pinned, "binary_version": ident.get("version")}
    fp, comp = scan_cache.fingerprint("adapter_run", ",".join(sorted(allowed)) or name, args,
                                      binaries=(adapter.binary,))
    if not force and name != "interactsh":
        hit = scan_cache.lookup(fp, "adapter_run")
        if hit:
            return scan_cache.hit_response(hit, "adapter_run", label)
    work = webcore.scratch_dir()
    secrets = []
    stack = contextlib.ExitStack()
    try:
        lst = work / "targets.txt"
        lst.write_text("\n".join(allowed) + ("\n" if allowed else ""))
        if name == "interactsh":
            sdir = Path(get_config().output_dir) / "interactsh"
            sdir.mkdir(parents=True, exist_ok=True)
            sess = str(opts.get("session") or "")
            if sess and not sess.replace("-", "").isalnum():
                return {"status": "error", "adapter": name, "message": "bad session id"}
            import uuid
            sess = sess or uuid.uuid4().hex[:12]
            opts["_session_file"] = str(sdir / f"{sess}.session")
            tok, tok_err = ish_token()
            if tok_err:
                return {"status": "unavailable", "adapter": name, "reason": tok_err}
            if tok:
                secrets.append(tok)
                import redaction
                redaction.register_secret(tok)
                opts["_token_config"] = stack.enter_context(secret_config("token", tok))
        thr = webcore.effective_threads(None)
        tmo = int(timeout or adapter.default_timeout)
        if name == "interactsh":
            tmo = int(opts.get("duration", 60))
        rate_target = allowed[0] if allowed else None
        try:
            async with webcore.external_rate(name, timeout=tmo, target=rate_target) as leased:
                argv = adapter.build(adapter, lst, opts, leased, thr, work)
                argv[0] = ident["realpath"]
                proxy_summary = None
                if adapter.target_kind == "url":  # every request of URL tools is scope-gated by the proxy
                    from tools.scope_proxy import ScopeProxy
                    async with ScopeProxy(tool=name, rate_mode="none") as proxy:
                        argv += ["-proxy", proxy.url]
                        result = await run_command(argv, timeout=tmo, target=host_of(allowed[0])[0], env=child_env())
                    proxy_summary = proxy.summary()
                elif name == "interactsh":
                    result = await run_command(argv, timeout=tmo, enforce_scope=False, secrets=secrets,
                                                env=child_env())
                else:
                    result = await run_command(argv, timeout=tmo, target=host_of(allowed[0])[0], env=child_env())
        except ratelimit.RateBudgetBusy as e:
            out = {"status": "denied", "adapter": name, "reason": str(e), "policy": "rate_budget",
                   "result": {"denied": True, "denied_reason": str(e)}}
            return tracemod.finalize_tool("adapter_run", label, args, out)
        if result.get("denied"):
            return tracemod.finalize_tool("adapter_run", label, args, {
                "status": "denied", "adapter": name, "reason": result["denied_reason"], "result": result})
        outfile = work / "out.jsonl"
        raw = outfile.read_text(errors="replace") if outfile.exists() else ""
        records = adapter.parse(raw)
        import redaction
        records = redaction.deep_redact_registered(records)
        disc = _annotate(adapter, records, cfg)
        ev_id = None
        if outfile.exists() and outfile.stat().st_size:
            try:
                ev = evidence.store_evidence_file(str(outfile), "command_output", "adapter_run", label,
                                                  meta={"adapter": name, "cmd": evidence.sanitize_cmd(argv)})
                ev_id = ev.get("evidence_id")
            except Exception:  # noqa: BLE001
                ev_id = None
        payload = {}
        if name == "interactsh":
            pf = work / "payload.txt"
            payload = {"session": sess, "payload": pf.read_text().strip().splitlines()[0] if pf.exists()
                       and pf.read_text().strip() else None}
        timed_out = bool(result.get("timed_out")) and name != "interactsh"
        out = {"status": "ran" if not timed_out else "timeout", "adapter": name,
               "binary": {"path": ident["path"], "version": ident.get("version")},
               "targets": {"authorized": len(allowed), "denied": denied},
               "count": len(records), "records": summarize(records), "discovered": disc,
               "raw_evidence_id": ev_id, "pinned": pinned or None, **payload,
               "result": {k: result.get(k) for k in ("cmd", "returncode", "duration_s", "timed_out", "stderr")},
               "executed": True}
        if proxy_summary:
            out["scope_proxy"] = proxy_summary
        if name == "nuclei":
            out["note"] = "Template matches are CANDIDATES only (never verified); validate with finding-gate."
        out = tracemod.finalize_tool("adapter_run", label, args, out, extra_evidence_refs=[ev_id] if ev_id else None)
        _post_ingest(adapter, records, out, ev_id, cfg, webcore)
        if scan_cache.is_complete(out) and name != "interactsh":
            scan_cache.store(fp, comp, "adapter_run", label, out.get("run_id"), [ev_id] if ev_id else [],
                             {k: out.get(k) for k in ("adapter", "count", "records", "discovered", "targets")})
        return out
    finally:
        stack.close()   # removes the private token config even on error/timeout/cancellation
        shutil.rmtree(work, ignore_errors=True)


def _post_ingest(adapter, records, out, ev_id, cfg, webcore) -> None:
    """Feed the EXISTING stores (no new store): service inventory, web inventory,
    candidate observations. Out-of-scope items land in inventory external refs."""
    try:
        if adapter.name == "naabu":
            import service_inventory as si
            ents = [{"host": r["host"], "port": r["port"], "proto": r["proto"], "state": "open", "name": None,
                     "product": None, "version": None, "extrainfo": None, "cpes": []}
                    for r in records if cfg.scope_check(r["host"]).allowed]
            if ents:
                si.ingest(ents, "adapter_run", out.get("run_id"), ev_id)
        elif adapter.name in ("httpx", "katana"):
            import inventory
            ds = [webcore.discovery(r["url"], source=f"adapter:{adapter.name}", tool="adapter_run",
                                    status=r.get("status"), content_type=r.get("content_type"),
                                    evidence_ref=ev_id) for r in records]
            ds = [d for d in ds if d]
            if ds:
                inventory.upsert_discoveries(ds, "adapter_run", evidence_refs=[ev_id] if ev_id else [])
        elif adapter.name == "nuclei":
            sev_lead = {"critical": "high", "high": "high", "medium": "medium"}
            for r in records:
                if not r.get("matched"):
                    continue
                webcore.observe(f"[nuclei candidate] {r.get('name') or r.get('template')}", str(r["matched"]),
                                "adapter_run", [ev_id] if ev_id else [],
                                f"nuclei:{r.get('template')}:{r.get('matched')}",
                                lead_priority=sev_lead.get(str(r.get("severity")), "low"),
                                severity=str(r.get("severity") or "unknown"),
                                notes="nuclei template match; unverified candidate")
    except Exception as e:  # noqa: BLE001
        out["ingest_warning"] = f"{type(e).__name__}"


def _ports_within(spec: str, allowed: list) -> bool:
    allowed_set = {int(p) for p in allowed}
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-", 1)
            rng = range(int(a), int(b) + 1)
            if len(rng) > 70000 or not set(rng) <= allowed_set:
                return False
        elif int(part) not in allowed_set:
            return False
    return True


async def status() -> dict:
    """Health/identity view of every adapter (local version probes only; no network)."""
    from config import get_config
    import methodology_v2 as mv2
    mode = get_config().mode
    caps = mv2.capabilities()
    rows = {}
    for name, a in ADAPTERS.items():
        ident = await identify(a)
        rows[name] = {"capability": a.capability, "capability_status": (caps.get(a.capability) or {}).get("status"),
                      "binary": a.binary, "installed": bool(ident.get("path")), "identity_ok": ident["ok"],
                      "version": ident.get("version"), "reason": ident.get("reason"),
                      "gates": _gates(a, mode), "target_kind": a.target_kind, "max_targets": a.max_targets,
                      "options": a.options, "summary": a.summary}
        if a.needs_config:
            rows[name]["config"] = a.needs_config() or "configured"
    return {"status": "ok", "mode": mode, "adapters": rows,
            "policy": "Never installs or updates tools; every run passes central scope per target, gates, "
                      "rate lease and redaction."}


def describe() -> str:
    return json.dumps({n: a.summary for n, a in ADAPTERS.items()})
