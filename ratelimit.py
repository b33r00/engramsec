"""Engagement-wide request-rate budget shared by every process (P6 close-out).

Problem: config.rate_limit (req/s) used to be applied independently — each
ffuf/feroxbuster/gobuster/katana process got its own `-rate N` and each Python
process had its own in-memory token bucket, so two concurrent scanners could
send 2N req/s against the target.

Model: *rate leases*. Anything that sends traffic to the target holds a lease
with a granted rate; the sum of all live leases never exceeds the budget.

  * external scanner  -> one lease for the whole run; its granted rate is what
                         gets passed to the tool's own rate flag.
  * native requests   -> the per-process webcore.LIMITER holds a short-lived
                         "native" lease and paces its token bucket at that rate;
                         it is released as soon as the process goes idle.

A released share "cools down" for one second before it can be re-granted, so
the handover between consecutive scanners never puts more than the budget into
any 1-second window. A requester that cannot get at least `min_rate` waits (polling) until enough
budget frees up — scanners therefore run serially at full budget rather than
concurrently above it. State lives in one JSON file per engagement (or in the
output dir when no engagement is active) guarded by an exclusive flock, so CLI
processes, scripts and the MCP server all share it. Leases from dead processes
or past their TTL are pruned automatically.

No rate limit configured (CTF default) => leases are no-ops (rate=None).
"""
from __future__ import annotations

import asyncio
import fcntl
import json
import os
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

import session as sessionmod
from config import get_config


COOLDOWN_S = 1.0   # a released share is re-grantable only after one full window
# Traffic is PACED at this fraction of the leased share: real schedulers jitter
# (measured: ffuf -rate 8 spaces requests 0.124s apart -> 9 in one 1-s window),
# so the 10% margin keeps every 1-second window within the budget.
PACING_MARGIN = 0.9


def paced(rate):
    """Rate a holder should actually send at for a leased share."""
    if not rate:
        return rate
    return max(min(1.0, float(rate)), float(rate) * PACING_MARGIN)


class RateBudgetBusy(RuntimeError):
    pass


def _paths() -> dict:
    base = sessionmod.engagement_dir(None)
    if base is None:
        base = Path(get_config().output_dir).resolve()
        base.mkdir(parents=True, exist_ok=True)
    return {"state": base / "ratelimit.json", "lock": base / "ratelimit.lock"}


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


@contextmanager
def _locked():
    p = _paths()
    lock = open(p["lock"], "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            state = json.loads(p["state"].read_text()) if p["state"].exists() else {}
        except ValueError:
            state = {}
        state.setdefault("leases", {})
        state.setdefault("cooldowns", [])
        now = time.time()
        state["leases"] = {k: v for k, v in state["leases"].items()
                           if v.get("expires_at", 0) > now and _alive(int(v.get("pid", 0)))}
        state["cooldowns"] = [c for c in state["cooldowns"] if c.get("until", 0) > now]
        yield state
        tmp = p["state"].with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, indent=1))
        tmp.replace(p["state"])
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


class Lease:
    def __init__(self, lease_id: Optional[str], rate: Optional[float], tool: str, kind: str):
        self.id, self.rate, self.tool, self.kind = lease_id, rate, tool, kind
        self.released = False

    def release(self) -> None:
        if self.released or self.id is None:
            self.released = True
            return
        with _locked() as st:
            gone = st["leases"].pop(self.id, None)
            if gone:  # the share stays reserved for one window: the departing
                # scanner's last requests and a newcomer's first ones must not
                # land in the same 1-second window above the budget
                st["cooldowns"].append({"rate": gone["rate"], "until": time.time() + COOLDOWN_S,
                                        "tool": gone.get("tool")})
        self.released = True

    def refresh(self, ttl: float) -> None:
        if self.id is None:
            return
        with _locked() as st:
            if self.id in st["leases"]:
                st["leases"][self.id]["expires_at"] = time.time() + ttl

    def __repr__(self):
        return f"Lease({self.tool}, {self.kind}, rate={self.rate})"


def budget() -> Optional[float]:
    """Engagement-wide budget: config rate_limit, else the scope file's
    defaults.rate_limit (per-target caps are applied on top, see webcore)."""
    r = get_config().rate_limit
    if r:
        return float(r)
    try:
        import scope as scopemod
        pol, origin = scopemod.active_policy()
        if pol is not None and pol.defaults.get("rate_limit"):
            return float(pol.defaults["rate_limit"])
    except Exception:  # noqa: BLE001
        pass
    return None


def _try_grant(tool: str, kind: str, want: Optional[float], min_rate: float, ttl: float) -> Optional[Lease]:
    total = budget()
    with _locked() as st:
        used = sum(float(v["rate"]) for v in st["leases"].values()) + \
            sum(float(c["rate"]) for c in st["cooldowns"])
        free = total - used
        grant = min(want or total, free)
        if grant + 1e-9 < min(min_rate, total):
            return None
        lid = uuid.uuid4().hex[:12]
        st["leases"][lid] = {"pid": os.getpid(), "tool": tool, "kind": kind, "rate": round(grant, 4),
                             "granted_at": time.time(), "expires_at": time.time() + ttl}
        return Lease(lid, round(grant, 4), tool, kind)


async def acquire(tool: str, kind: str = "external", want: Optional[float] = None,
                  min_rate: float = 1.0, ttl: float = 900.0, wait_timeout: float = 600.0) -> Lease:
    """Wait (async) until the budget can grant at least min_rate. Raises
    RateBudgetBusy after wait_timeout. Returns a rate=None lease when no rate
    limit is configured."""
    if budget() is None:
        return Lease(None, None, tool, kind)
    if want is not None:
        min_rate = min(min_rate, float(want))
    deadline = time.monotonic() + wait_timeout
    delay = 0.05
    while True:
        lease = _try_grant(tool, kind, want, min_rate, ttl)
        if lease:
            return lease
        if time.monotonic() > deadline:
            raise RateBudgetBusy(f"engagement rate budget ({budget()} req/s) fully leased for "
                                 f"{wait_timeout:.0f}s; {tool} not started")
        await asyncio.sleep(delay)
        delay = min(0.5, delay * 1.5)


def snapshot() -> dict:
    """Current leases (for status/debugging)."""
    with _locked() as st:
        total = budget()
        used = sum(float(v["rate"]) for v in st["leases"].values())
        cooling = sum(float(c["rate"]) for c in st["cooldowns"])
        return {"budget": total, "leased": used, "cooling_down": cooling,
                "leases": list(st["leases"].values())}
