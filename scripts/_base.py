"""Shared harness for standalone recon scripts.

Each file under scripts/** is a thin, directly-runnable wrapper over a tools/*.py
core function — the exact same function the MCP server calls. This harness gives
every script the one uniform interface the toolkit relies on (handoff design
decision): common --mode/--scope/--output-dir flags, JSON on stdout, and the
shared exit-code contract, so a script runs identically by hand, via the
`ctf-recon` CLI, and as an MCP tool with no wrapper divergence.

Exit codes: 0 ran | 2 unavailable/no-wordlist | 3 denied by mode policy | 1 error.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dotenv import load_dotenv

load_dotenv(REPO_ROOT / ".env")

from config import load_config, set_config


def add_common_args(p: argparse.ArgumentParser) -> argparse.ArgumentParser:
    p.add_argument("--mode", choices=["ctf", "bugbounty"], help="override config.yaml mode")
    p.add_argument("--scope", help="comma/space-separated scope (CIDRs/hosts) for bugbounty mode")
    p.add_argument("--output-dir", help="override output directory")
    return p


def apply_config(args: argparse.Namespace) -> None:
    scope = [s for s in (getattr(args, "scope", None) or "").replace(",", " ").split()] or None
    set_config(load_config(
        mode=getattr(args, "mode", None),
        scope=scope,
        output_dir=getattr(args, "output_dir", None),
    ))


def emit(obj: dict) -> None:
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def exit_for(result: dict) -> int:
    status = result.get("status")
    if status == "denied":
        return 3
    if status in {"unavailable", "no_wordlist"}:
        return 2
    return 0


def run_sync(add_args, fn, description: str = "") -> int:
    """Like run_script but for synchronous core functions (e.g. finding
    management). fn(args) returns the result dict directly."""
    parser = argparse.ArgumentParser(description=description)
    add_common_args(parser)
    add_args(parser)
    args = parser.parse_args()
    try:
        apply_config(args)
    except ValueError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 1
    try:
        result = fn(args)
    except Exception as e:  # noqa: BLE001
        emit({"status": "error", "message": str(e)})
        return 1
    emit(result)
    return exit_for(result)


def run_script(add_args, core_factory, description: str = "") -> int:
    """Drive a standalone script.

    add_args(parser)   -> add this script's own positional/optional args
    core_factory(args) -> the awaitable core coroutine to run
    """
    parser = argparse.ArgumentParser(description=description)
    add_common_args(parser)
    add_args(parser)
    args = parser.parse_args()

    try:
        apply_config(args)
    except ValueError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 1
    try:
        result = asyncio.run(core_factory(args))
    except Exception as e:  # noqa: BLE001 - surface as structured error
        emit({"status": "error", "message": str(e)})
        return 1
    emit(result)
    return exit_for(result)


def delegate_to_cli(subcommand: str) -> int:
    """Run a ctf-recon subcommand from a standalone script with zero duplicated
    argument/business logic: the script's argv is forwarded to cli.main(), so
    the script, the CLI and the MCP server all execute the same core function.
    Common flags (--mode/--scope/--output-dir) may appear anywhere."""
    pre = argparse.ArgumentParser(add_help=False)
    add_common_args(pre)
    known, rest = pre.parse_known_args(sys.argv[1:])
    glob = []
    for flag, val in (("--mode", known.mode), ("--scope", known.scope), ("--output-dir", known.output_dir)):
        if val:
            glob += [flag, val]
    import cli  # noqa: E402 - repo root is on sys.path above
    return cli.main(glob + [subcommand] + rest)
