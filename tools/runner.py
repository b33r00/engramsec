"""Shared async subprocess runner + NDJSON activity log for tool wrappers.

Commands are always passed as argv lists (never shell=True, never an
interpolated shell string) so target/URL/wordlist values can't break out
into shell metacharacters.
"""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Optional

from config import get_config
from flag_extractor import extract_from_result

LOG_DIR = Path(__file__).parent.parent / "logs"
LOG_DIR.mkdir(exist_ok=True)
ACTIVITY_LOG = LOG_DIR / "activity.ndjson"

# Safety cap only. The COMPLETE output is kept here so it can be stored as
# immutable evidence; what reaches the model context is compacted separately
# (trace.compact_for_context) to a head/tail preview + artifact reference.
MAX_OUTPUT_CHARS = 50_000_000


def _log_activity(event: dict) -> None:
    import redaction
    event = redaction.deep_redact(event)  # v1.0.1: the activity log is persistent too
    event["ts"] = time.time()
    with open(ACTIVITY_LOG, "a") as f:
        f.write(json.dumps(event) + "\n")


def _truncate(text: str) -> tuple[str, bool]:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text, False
    half = MAX_OUTPUT_CHARS // 2
    return (
        text[:half] + f"\n... [truncated {len(text) - MAX_OUTPUT_CHARS} chars] ...\n" + text[-half:],
        True,
    )


def _policy_denial(cmd: list[str], target: Optional[str], intrusive: Optional[bool],
                   enforce_scope: bool, port: Optional[int] = None,
                   protocol: Optional[str] = None) -> Optional[dict]:
    """Wrap the shared config.policy_denial() in a run_command-shaped result so
    execution can be short-circuited. The policy itself lives in config.py and is
    shared with shell.py — the runner is not the only enforcement point."""
    reason = get_config().policy_denial(cmd, target=target, intrusive=intrusive,
                                        check_scope=enforce_scope, port=port, protocol=protocol)
    if reason is None:
        return None
    return {
        "cmd": cmd,
        "returncode": None,
        "stdout": "",
        "stderr": "",
        "duration_s": 0.0,
        "timed_out": False,
        "truncated": False,
        "denied": True,
        "denied_reason": reason,
    }


async def run_command(
    cmd: list[str],
    timeout: int = 300,
    cwd: Optional[str] = None,
    target: Optional[str] = None,
    intrusive: Optional[bool] = None,
    enforce_scope: bool = True,
    secrets: Optional[list] = None,
    stdin_data: Optional[bytes] = None,
    port: Optional[int] = None,
    protocol: Optional[str] = None,
    env: Optional[dict] = None,
) -> dict:
    """Run cmd (argv list) and return a dict with stdout/stderr/returncode/duration.

    Always returns (never raises) so a tool crash is visible to the AI as
    structured output instead of an MCP-level error.

    Mode-aware: in bugbounty mode a command is denied (never executed) if its
    `target` is out of scope or it is intrusive; pass `target` so scope can be
    enforced, and `intrusive=True/False` to override the heuristic. When flag
    extraction is on (CTF mode by default), any flags in the output are attached
    under result["flags"].
    """
    # explicitly supplied credentials: the process gets the real argv, but every
    # recorded copy (result, activity log, evidence, trace) is redacted
    import evidence as _ev  # lazy: evidence imports session/config only
    for sec in secrets or []:
        _ev.register_secret(sec)
    shown = _ev.sanitize_cmd(cmd)
    denial = _policy_denial(cmd, target, intrusive, enforce_scope, port, protocol)
    if denial is not None:
        denial["cmd"] = shown
        _log_activity({"event": "run_command", "result": "denied", "cmd": shown,
                       "reason": denial["denied_reason"]})
        return denial

    start = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=cwd,
            env=env,
            stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(stdin_data), timeout=timeout)
            returncode = proc.returncode
            timed_out = False
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            stdout_b, stderr_b = b"", b""
            returncode = -1
            timed_out = True
        except asyncio.CancelledError:
            # V2.1: a cancelled tool call must not leave its child running (or holding
            # secret files / rate leases); kill, reap, then propagate the cancellation
            if proc.returncode is None:
                proc.kill()
                try:
                    await asyncio.shield(proc.wait())
                except BaseException:  # noqa: BLE001
                    pass
            _log_activity({"event": "run_command", "result": "cancelled", "cmd": shown})
            raise
    except FileNotFoundError as e:
        result = {
            "cmd": shown,
            "returncode": None,
            "stdout": "",
            "stderr": f"binary not found: {e}",
            "duration_s": round(time.monotonic() - start, 2),
            "timed_out": False,
            "truncated": False,
        }
        _log_activity({"event": "run_command", "result": "binary_not_found", **{"cmd": shown}})
        return result

    duration = round(time.monotonic() - start, 2)
    stdout, out_trunc = _truncate(_ev.redact_secrets(stdout_b.decode(errors="replace")))
    stderr, err_trunc = _truncate(_ev.redact_secrets(stderr_b.decode(errors="replace")))
    # NOTE: target output keeps everything but registered secrets (a secret
    # found ON the target is evidence); command/args/trace get full redaction.

    result = {
        "cmd": shown,
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
        "duration_s": duration,
        "timed_out": timed_out,
        "truncated": out_trunc or err_trunc,
    }
    if get_config().flag_extraction_on:
        flags = extract_from_result(result)
        if flags:
            result["flags"] = flags
    _log_activity(
        {
            "event": "run_command",
            "cmd": shown,
            "returncode": returncode,
            "duration_s": duration,
            "timed_out": timed_out,
        }
    )
    return result


def log_dependency_event(tool_requested: str, resolution_source: str, message: str) -> None:
    _log_activity(
        {
            "event": "dependency_resolution",
            "tool_requested": tool_requested,
            "source": resolution_source,
            "message": message,
        }
    )
