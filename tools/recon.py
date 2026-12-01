"""Port/service recon wrappers: nmap, with rustscan/masscan as fallback targets."""
from __future__ import annotations

import re
import shlex
import uuid
from pathlib import Path
from typing import Optional

import trace as tracemod
from config import get_config
from dependency_manager import DependencyManager, ToolResolution
from tools.runner import log_dependency_event, run_command

depman = DependencyManager()


def _build_cmd(tool: str, target: str, ports: str, extra_args: str) -> list[str]:
    port_flags = shlex.split(ports) if ports else []
    extra_flags = shlex.split(extra_args) if extra_args else []

    if tool == "nmap":
        return ["nmap", *port_flags, *extra_flags, target]

    if tool == "rustscan":
        cmd = ["rustscan", "-a", target, "--ulimit", "5000"]
        port_val = ports.replace("-p", "").strip() if ports else ""
        if port_val and port_val != "-":
            cmd += ["-p", port_val]
        if extra_flags:
            cmd += ["--", *extra_flags]
        return cmd

    if tool == "masscan":
        port_val = ports.replace("-p", "").strip() if ports else ""
        cmd = ["masscan", target, "--rate=1000"]
        cmd += [f"-p{port_val}"] if port_val and port_val != "-" else ["-p1-65535"]
        return cmd

    # Unknown alternative — best effort, pass target and hope for sane defaults.
    return [tool, target]


def _explicit_ports(ports: str) -> Optional[set]:
    """Ports named explicitly by an nmap -p flag; None for ranges like -p- / --top-ports."""
    m = re.match(r"^-p\s*([\d,\-]+)$", (ports or "").strip())
    if not m:
        return None
    out = set()
    for part in m.group(1).split(","):
        if "-" in part:
            a, b = part.split("-")
            if not a or not b or int(b) - int(a) > 1000:
                return None
            out |= set(range(int(a), int(b) + 1))
        elif part:
            out.add(int(part))
    return out


# Named TCP port profiles -> nmap port flag. Anything not listed is passed to
# nmap_scan() verbatim (so a full flag like '-p1-1000' also works).
PORT_PROFILES = {
    "top100": "--top-ports 100",
    "top1000": "--top-ports 1000",
    "all": "-p-",
}


async def scan_quick(target: str, timeout: int = 180, attach_to: Optional[str] = None,
                     observe: bool = False, parent_run_id: Optional[str] = None) -> dict:
    """Fast first-look scan: top-100 TCP ports with service detection (-sV -T4).
    Use before a full scan to get something actionable in seconds."""
    return await nmap_scan(target, ports=PORT_PROFILES["top100"], extra_args="-sV -T4",
                           timeout=timeout, attach_to=attach_to, observe=observe,
                           parent_run_id=parent_run_id, _label="scan_quick")


async def scan_tcp(target: str, profile: str = "top1000", timeout: int = 600,
                   attach_to: Optional[str] = None, observe: bool = False,
                   parent_run_id: Optional[str] = None) -> dict:
    """TCP scan with a configurable range. `profile` is 'top100', 'top1000',
    'all' (-p-), or any raw nmap port flag (e.g. '-p22,80,443'). Runs
    -sV -sC (service + default scripts)."""
    ports = PORT_PROFILES.get(profile, profile)
    return await nmap_scan(target, ports=ports, extra_args="-sV -sC", timeout=timeout,
                           attach_to=attach_to, observe=observe,
                           parent_run_id=parent_run_id, _label="scan_tcp")


async def scan_udp(target: str, top: int = 100, timeout: int = 600,
                   attach_to: Optional[str] = None, observe: bool = False,
                   parent_run_id: Optional[str] = None) -> dict:
    """UDP scan of the top-N ports (default 100). Slow by nature — kept separate
    so it can be skipped. Requires nmap (fallbacks don't do UDP meaningfully)."""
    return await nmap_scan(target, ports=f"--top-ports {int(top)}", extra_args="-sU",
                           timeout=timeout, attach_to=attach_to, observe=observe,
                           parent_run_id=parent_run_id, _label="scan_udp")


async def nmap_scan(target: str, ports: str = "-p-", extra_args: str = "-sV -sC", timeout: int = 300,
                    attach_to: Optional[str] = None, observe: bool = False,
                    parent_run_id: Optional[str] = None, _label: str = "nmap") -> dict:
    """Port/service scan. Prefers nmap; falls back to rustscan or masscan if nmap
    is unavailable and can't be installed. `ports`/`extra_args` are translated
    best-effort when a fallback tool has different CLI syntax than nmap."""
    args = {"ports": ports, "extra_args": extra_args}

    def _final(out):
        return tracemod.finalize_tool(_label, target, args, out, attach_to=attach_to,
                                      observe=observe, parent_run_id=parent_run_id)

    cfg = get_config()
    if cfg.is_bugbounty:
        requested_flags = (shlex.split(ports) if ports else []) + (shlex.split(extra_args) if extra_args else [])
        violations = cfg.nmap_flag_violations(requested_flags)
        if violations:
            return _final({
                "status": "denied",
                "reason": f"nmap flags not allowed in bugbounty mode: {violations}. "
                          "Only an enumeration-safe flag allowlist is permitted "
                          "(no intrusive NSE, aggressive -A/-T5, or evasion options).",
                "requested_flags": requested_flags,
            })

    resolution: ToolResolution = depman.resolve("nmap")
    log_dependency_event("nmap", resolution.source, resolution.message)

    if resolution.tool_to_use is None:
        return _final({"status": "unavailable", "dependency_message": resolution.message, "result": None})

    tool = resolution.tool_to_use
    # per-target port restrictions / port exclusions from the scope policy
    dec = cfg.scope_check(target)
    port_note = None
    if dec.allowed and (dec.ports or dec.excluded_ports):
        if tool != "nmap":
            return _final({"status": "denied", "policy": "scope",
                           "reason": f"{tool} cannot honour per-target port rules for {target}; nmap is required",
                           "result": {"denied": True}})
        if dec.ports:
            req = _explicit_ports(ports)
            if req is None or not req <= set(dec.ports):
                return _final({"status": "denied", "policy": "scope",
                               "reason": f"{target} is restricted to ports {dec.ports}; request them explicitly "
                                         f"(ports='-p{','.join(map(str, dec.ports))}')",
                               "result": {"denied": True}})
        if dec.excluded_ports:
            extra_args = f"{extra_args} --exclude-ports {','.join(map(str, dec.excluded_ports))}".strip()
            port_note = f"excluded ports {dec.excluded_ports} skipped (scope file)"
    cmd = _build_cmd(tool, target, ports, extra_args)
    xml_path = None
    if tool == "nmap":  # machine-readable copy for the P7 service inventory (product/version/CPE)
        xml_dir = Path(get_config().output_dir).resolve() / "scan-tmp"
        xml_dir.mkdir(parents=True, exist_ok=True)
        xml_path = xml_dir / f"nmap-{uuid.uuid4().hex[:10]}.xml"
        cmd = cmd[:-1] + ["-oX", str(xml_path), cmd[-1]]
    import ratelimit
    from tools import webcore
    try:
        async with webcore.external_rate(tool, timeout=timeout, target=target) as leased:
            if leased:  # shared engagement rate budget (P6 close-out) also binds scanners
                paced = max(1, int(ratelimit.paced(leased)))
                if tool == "nmap":
                    cmd = cmd[:-1] + ["--max-rate", str(paced), cmd[-1]]
                elif tool == "masscan":
                    cmd = [c for c in cmd if not c.startswith("--rate=")] + [f"--rate={paced}"]
            result = await run_command(cmd, timeout=timeout, target=target)
    except ratelimit.RateBudgetBusy as e:
        return _final({"status": "denied", "reason": str(e), "policy": "rate_budget",
                       "result": {"denied": True, "denied_reason": str(e)}})
    if result.get("denied"):
        return _final({"status": "denied", "reason": result["denied_reason"], "result": result})
    out = _final({
        "status": "ran",
        "tool_used": tool,
        "dependency_message": resolution.message,
        **({"scope_note": port_note} if port_note else {}),
        "result": result,
    })
    return _ingest_services(out, _label, target, result, xml_path)


def _ingest_services(out: dict, label: str, target: str, result: dict, xml_path) -> dict:
    """P7: normalize discovered services into the engagement service inventory,
    linked to this scan's trace run, and attach derived (never executed)
    enumeration recommendations."""
    import evidence
    import service_inventory as si
    xml_ev = None
    entries = []
    try:
        if xml_path and Path(xml_path).exists() and Path(xml_path).stat().st_size:
            entries = si.parse_nmap_xml(Path(xml_path).read_text(errors="replace"))
            try:
                xml_ev = evidence.store_evidence_file(str(xml_path), "nmap_xml", label, target,
                                                      meta={"run_id": out.get("run_id")})["evidence_id"]
            except evidence.EvidenceError:
                xml_ev = None
        if not entries:
            entries = si.parse_nmap_text(result.get("stdout", ""), target)
    finally:
        if xml_path:
            Path(xml_path).unlink(missing_ok=True)
    if not entries:
        return out
    ing = si.ingest(entries, label, out.get("run_id"), xml_ev, engagement=None)
    out["services"] = {"open": sum(1 for e in entries if e.get("state") in ("open", "open|filtered")),
                       "ingested": ing["ingested"], "nmap_xml_evidence_id": xml_ev}
    if ing["service_ids"]:
        recs = [r for r in si.recommend()["pending"] if r["service_id"] in ing["service_ids"]]
        if recs:
            out["recommendations"] = [{k: r[k] for k in ("tool", "reason", "suggested_call", "note") if r.get(k)}
                                      for r in recs]
    return out
