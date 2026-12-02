"""EngramSec V2 unified adapter contract.

An adapter turns ONE external binary into a policy-bound capability. The
contract (enforced by adapters.run, never by the adapter itself):

  1. capability + mode      — the adapter's capability must be offered in the mode
  2. gates                  — approval gates need approve=True; config gates need
                              operator configuration; unsupported gates never run
  3. scope, per target      — EVERY input target is authorized by the central
                              policy (Config.authorize / webcore.full_gate) BEFORE
                              it is written to a list file. policy_denial cannot
                              see list-file targets, so this is the boundary.
                              Out-of-scope inputs are dropped and reported; none
                              left -> denied (fail closed).
  4. binary identity        — resolved from PATH (or PENTEST_MCP_BIN_<NAME>), the
                              version probe must match the expected program; never
                              installed or updated (-duc everywhere)
  5. rate                   — a lease on the engagement rate budget; flags derived
                              from the lease, never from the caller
  6. execution              — argv only via tools.runner.run_command (redacted
                              activity log, timeout, scope/intrusive policy)
  7. output                 — parsed from the tool's JSON(L) file, secrets
                              redacted; discovered hosts/URLs/IPs are annotated
                              with a scope decision and NEVER authorized
  8. evidence + trace       — raw output stored as immutable evidence; one trace
                              event; scanner results are candidates only
  9. cache                  — fingerprint over adapter, binary identity, targets,
                              options, pinned inputs (templates) and scope hash
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

MAX_TARGETS = 500
MAX_RECORDS_RETURNED = 50


class AdapterError(RuntimeError):
    pass


@dataclass
class Adapter:
    name: str
    binary: str
    capability: str
    summary: str
    target_kind: str                       # domain | host | url | none
    identity_tokens: tuple                 # one must appear in the version probe output
    build: Callable[["Adapter", Path, dict, Optional[int], int, Path], list]
    parse: Callable[[str], list]
    version_args: tuple = ("-version", "-duc")
    gates: tuple = ()                      # extra gates on top of the capability's gate
    third_party: bool = False              # queries third-party services (passive sources)
    max_targets: int = MAX_TARGETS
    default_timeout: int = 600
    options: dict = field(default_factory=dict)   # allowed option -> type/validator description
    validate_options: Optional[Callable[[dict], Optional[str]]] = None
    pinned_inputs: Optional[Callable[[dict], dict]] = None   # identity of pinned inputs (e.g. templates)
    discovered: Optional[Callable[[dict], list]] = None      # (kind, value) pairs found in one record
    needs_config: Optional[Callable[[], Optional[str]]] = None


def read_jsonl(text: str) -> list[dict]:
    out = []
    for ln in (text or "").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def sha256_files(paths: list[Path]) -> str:
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(str(p).encode() + b"\0")
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 16), b""):
                h.update(chunk)
    return h.hexdigest()


def clean_options(adapter: Adapter, options: Optional[dict]) -> tuple[dict, Optional[str]]:
    opts = dict(options or {})
    unknown = sorted(set(opts) - set(adapter.options))
    if unknown:
        return opts, f"unsupported option(s) for {adapter.name}: {unknown}; allowed: {sorted(adapter.options)}"
    if adapter.validate_options:
        err = adapter.validate_options(opts)
        if err:
            return opts, err
    return opts, None


def summarize(records: list[Any]) -> list[Any]:
    return records[:MAX_RECORDS_RETURNED]
