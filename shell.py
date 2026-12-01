"""Persistent interactive shell sessions, backed by tmux.

This is the capability the v1 one-shot subprocess wrappers can't provide:
reverse shells, msfconsole/mysql/ftp prompts, anything that needs multiple
turns of input against the same process. tmux sessions are detached and
outlive this Python process, so a long-running foothold survives an MCP
server restart.

OPT-IN since v1.0.1 (PENTEST_MCP_TOOL_GROUPS=shell): this is a LOCAL shell with
the operator's privileges, not a sandbox and not a remote-execution adapter
(remote Linux enumeration: tools/services/ssh_remote.py). Every line passes the
central policy (config.policy_denial: scope is enforced in both modes for IPv4
literals in the line; hostnames inside arbitrary shell text cannot be policed
reliably). Input is redacted (registered secrets + credential patterns) before
it reaches the trace.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shlex
import time
import uuid
from pathlib import Path
from typing import Optional

import trace as tracemod
from config import get_config
from dependency_manager import DependencyManager
from session import get_current_session
from tools.runner import run_command

depman = DependencyManager()

REGISTRY_PATH = Path(__file__).parent / "sessions" / "_shell_sessions.json"
REGISTRY_PATH.parent.mkdir(exist_ok=True)

TMUX_PREFIX = "pentestmcp_"
from config import IPV4_RE  # noqa: E402  (one strict IPv4 pattern, v1.0.1)


def _load_registry() -> dict:
    if not REGISTRY_PATH.exists():
        return {}
    with open(REGISTRY_PATH) as f:
        return json.load(f)


def _save_registry(reg: dict) -> None:
    with open(REGISTRY_PATH, "w") as f:
        json.dump(reg, f, indent=2)


def _tokenize(input_text: str) -> list[str]:
    """Best-effort split of a shell line into tokens for the policy check.
    Falls back to whitespace splitting on unbalanced quotes etc."""
    try:
        return shlex.split(input_text)
    except ValueError:
        return input_text.split()


def _policy_denial(input_text: str) -> Optional[str]:
    """Hard gate on shell input, using the SAME policy as the subprocess runner
    (config.policy_denial, both modes since v1.0.1) so the interactive shell
    can't be used to route around scope/intrusive enforcement. Returns a denial
    reason or None."""
    return get_config().policy_denial(_tokenize(input_text))


def _scope_warning(input_text: str) -> Optional[str]:
    state = get_current_session()
    if not state:
        return None
    target = state.get("target", "")
    ips_in_input = set(IPV4_RE.findall(input_text))
    stray = {ip for ip in ips_in_input if ip not in target}
    if stray:
        return (
            f"Command references {sorted(stray)}, which doesn't match the pinned "
            f"session target '{target}'. Not blocked — just flagging in case this "
            f"is the wrong host."
        )
    return None


async def _capture_pane(tmux_name: str) -> str:
    result = await run_command(["tmux", "capture-pane", "-t", tmux_name, "-p", "-S", "-3000"], timeout=15)
    return result["stdout"]


def _content_lines(captured: str) -> list[str]:
    """Pane lines without the blank rows below the cursor (capture-pane always
    returns the full screen height; counting those rows made the next read skip
    output that later filled them — the v1.0.0 offset bug)."""
    lines = captured.splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def _sig(line: str) -> str:
    return hashlib.sha256(line.encode()).hexdigest()[:16]  # registry never stores pane text


def new_output(captured: str, entry: dict) -> tuple[str, dict]:
    """Output added since the last read, robust to `clear`/scroll.

    The LAST content line is the live prompt (the operator types on it), so it
    is never used as an anchor: the next read restarts at that line (showing
    the command that completed it). The anchor is the last STABLE line, stored
    only as a hash; if it is no longer where the offset says (clear, scroll,
    history trim) it is searched for, and failing that the whole visible
    content is returned — output is never silently dropped."""
    lines = _content_lines(captured)
    off = int(entry.get("last_capture_lines", 0))
    sig = entry.get("last_line_sig")
    if off == 0:
        start = 0
    elif sig is None:
        start = off if off <= len(lines) else 0
    elif off <= len(lines) and _sig(lines[off - 1]) == sig:
        start = off
    else:
        hits = [i for i in range(len(lines) - 1, -1, -1) if _sig(lines[i]) == sig]
        start = hits[0] + 1 if hits else 0
    stable = max(0, len(lines) - 1)  # everything but the live prompt line
    entry = {**entry, "last_capture_lines": stable,
             "last_line_sig": _sig(lines[stable - 1]) if stable else None}
    return "\n".join(lines[start:]), entry


async def shell_open(label: str = "") -> dict:
    """Start a new persistent tmux-backed shell session. Returns a session_id
    to use with shell_send/shell_read/shell_close."""
    resolution = depman.resolve("tmux", attempt_install=False)
    if not resolution.available:
        return {
            "status": "unavailable",
            "message": resolution.message,
            "install_hint": resolution.install_hint,
        }

    session_id = uuid.uuid4().hex[:8]
    tmux_name = f"{TMUX_PREFIX}{session_id}"

    result = await run_command(["tmux", "new-session", "-d", "-s", tmux_name, "-x", "220", "-y", "50"], timeout=15)
    if result["returncode"] != 0:
        return {"status": "error", "message": f"tmux new-session failed: {result['stderr']}"}

    reg = _load_registry()
    reg[session_id] = {
        "tmux_name": tmux_name,
        "label": label,
        "created_at": time.time(),
        "last_capture_lines": 0,
    }
    _save_registry(reg)

    return {"status": "opened", "session_id": session_id, "label": label}


async def shell_send(
    session_id: str,
    input: str,
    wait_seconds: float = 2.0,
    wait_for: Optional[str] = None,
    timeout: float = 30.0,
) -> dict:
    """Send a line of input to an open shell session and return new output
    since the last send/read. If `wait_for` is a regex, polls (up to
    `timeout` seconds) until it matches instead of a fixed `wait_seconds`
    sleep — use this for slow commands or waiting on a specific prompt."""
    reg = _load_registry()
    entry = reg.get(session_id)
    if not entry:
        return {"status": "error", "message": f"No open shell session '{session_id}'. Call shell_open() first."}

    tmux_name = entry["tmux_name"]

    denied_reason = _policy_denial(input)
    if denied_reason is not None:
        tracemod.record_shell(input, "denied", denied_reason, session_id)
        return {
            "status": "denied",
            "session_id": session_id,
            "denied_reason": denied_reason,
            "new_output": "",
            "note": "Input not sent — blocked by current mode policy (bugbounty). "
                    "The interactive shell enforces the same scope/intrusive rules as the scanners.",
        }

    warning = _scope_warning(input)
    tracemod.record_shell(input, "ran", None, session_id)

    send_result = await run_command(["tmux", "send-keys", "-t", tmux_name, "-l", "--", input], timeout=15)
    if send_result["returncode"] != 0:
        return {"status": "error", "message": f"tmux send-keys failed: {send_result['stderr']}"}
    await run_command(["tmux", "send-keys", "-t", tmux_name, "Enter"], timeout=15)

    timed_out = False
    if wait_for:
        pattern = re.compile(wait_for, re.MULTILINE)  # ^/$ match per pane line
        deadline = time.monotonic() + timeout
        captured = await _capture_pane(tmux_name)
        # match only output produced since the last read (an old prompt in the
        # scrollback must not satisfy the wait)
        while not pattern.search(new_output(captured, entry)[0]) and time.monotonic() < deadline:
            await asyncio.sleep(0.5)
            captured = await _capture_pane(tmux_name)
        timed_out = not pattern.search(new_output(captured, entry)[0])
    else:
        await asyncio.sleep(wait_seconds)
        captured = await _capture_pane(tmux_name)

    text, entry = new_output(captured, entry)
    reg[session_id] = entry
    _save_registry(reg)

    import redaction
    return {
        "status": "ok",
        "session_id": session_id,
        "new_output": redaction.redact_registered(text),
        "timed_out": timed_out,
        "scope_warning": warning,
    }


async def shell_read(session_id: str) -> dict:
    """Non-blocking read of any new output since the last send/read — for
    polling long-running foreground processes (e.g. a netcat listener)."""
    reg = _load_registry()
    entry = reg.get(session_id)
    if not entry:
        return {"status": "error", "message": f"No open shell session '{session_id}'."}

    captured = await _capture_pane(entry["tmux_name"])
    text, entry = new_output(captured, entry)
    reg[session_id] = entry
    _save_registry(reg)

    import redaction
    return {"status": "ok", "session_id": session_id, "new_output": redaction.redact_registered(text)}


async def shell_list() -> dict:
    """List open shell sessions and whether their tmux backing session is still alive."""
    reg = _load_registry()
    out = []
    for session_id, entry in reg.items():
        alive = await run_command(["tmux", "has-session", "-t", entry["tmux_name"]], timeout=10)
        out.append(
            {
                "session_id": session_id,
                "label": entry.get("label", ""),
                "created_at": entry["created_at"],
                "alive": alive["returncode"] == 0,
            }
        )
    return {"sessions": out}


async def shell_close(session_id: str) -> dict:
    """Kill a shell session's tmux backing process and forget it."""
    reg = _load_registry()
    entry = reg.get(session_id)
    if not entry:
        return {"status": "error", "message": f"No open shell session '{session_id}'."}

    await run_command(["tmux", "kill-session", "-t", entry["tmux_name"]], timeout=15)
    del reg[session_id]
    _save_registry(reg)
    return {"status": "closed", "session_id": session_id}
