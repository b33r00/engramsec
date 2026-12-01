"""Engagement/session state — target pinning, findings/creds/flags journal,
and a compact status summary so the driving AI doesn't have to re-derive
context from raw command scrollback every turn (our answer to HackSynth's
Summarizer / BoxPwnr's progress.md, minus the bespoke LLM loop).

One engagement = one directory under sessions/<slug>/ with:
  state.json      current target/phase/findings/credentials/flags/writeup
  journal.ndjson  append-only event log (every note, phase change, session start)

sessions/_current.json points at whichever engagement is "active" so most
tools don't need an `engagement` argument on every call.
"""
from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from config import get_config, normalize_scope, scope_entry, set_config

# Session store location; overridable so engagements can live per-project or be
# isolated in tests. Defaults to ./sessions next to this file.
SESSIONS_DIR = Path(os.environ.get("PENTEST_MCP_SESSIONS_DIR") or (Path(__file__).parent / "sessions"))
SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
CURRENT_POINTER = SESSIONS_DIR / "_current.json"

VALID_NOTE_KINDS = {"finding", "credential", "flag", "note"}


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", name.strip().lower()).strip("-")
    return slug or "engagement"


def _dir(engagement_slug: str) -> Path:
    d = SESSIONS_DIR / engagement_slug
    d.mkdir(parents=True, exist_ok=True)
    return d


def _state_path(engagement_slug: str) -> Path:
    return _dir(engagement_slug) / "state.json"


def _journal_path(engagement_slug: str) -> Path:
    return _dir(engagement_slug) / "journal.ndjson"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _append_journal(engagement_slug: str, event: dict) -> None:
    import redaction
    event = redaction.deep_redact({"ts": _now(), **event})  # v1.0.1: no credential in the journal
    with open(_journal_path(engagement_slug), "a") as f:
        f.write(json.dumps(event) + "\n")


def _load_state(engagement_slug: str) -> Optional[dict]:
    path = _state_path(engagement_slug)
    if not path.exists():
        return None
    with open(path) as f:
        return json.load(f)


def _save_state(engagement_slug: str, state: dict) -> None:
    import redaction
    state = redaction.deep_redact(state)  # v1.0.1: credential notes etc. are redacted at rest
    with open(_state_path(engagement_slug), "w") as f:
        json.dump(state, f, indent=2)


# Process-local pin of the active engagement (core architecture: concurrent
# engagements must never share state/scope). The shared _current.json pointer is
# only read once per process (or when this process sets it); afterwards another
# process switching the pointer cannot silently retarget this process's scope,
# evidence or trace. PENTEST_MCP_ENGAGEMENT pins explicitly (e.g. parallel CLIs).
_PIN: Optional[tuple] = None


def get_current_engagement() -> Optional[str]:
    global _PIN
    env = os.environ.get("PENTEST_MCP_ENGAGEMENT")
    if env:
        return _slugify(env)
    if _PIN and _PIN[0] == str(SESSIONS_DIR):
        return _PIN[1]
    if not CURRENT_POINTER.exists():
        return None
    with open(CURRENT_POINTER) as f:
        slug = json.load(f).get("engagement")
    if slug:
        _PIN = (str(SESSIONS_DIR), slug)
    return slug


def set_current_engagement(engagement_slug: str) -> None:
    global _PIN
    with open(CURRENT_POINTER, "w") as f:
        json.dump({"engagement": engagement_slug, "set_at": _now()}, f)
    _PIN = (str(SESSIONS_DIR), engagement_slug)


def clear_pin() -> None:
    """Forget the process-local pin (tests / explicit re-read of the pointer)."""
    global _PIN
    _PIN = None


def engagement_dir(engagement: Optional[str] = None) -> Optional[Path]:
    """Public accessor for an engagement's on-disk directory (created if needed).
    Resolves the current engagement when none is given. Returns None if there is
    no active engagement and none was supplied. Used by evidence.py so all
    evidence/findings stay engagement-specific and local."""
    slug = _slugify(engagement) if engagement else get_current_engagement()
    if not slug:
        return None
    return _dir(slug)


def get_current_session() -> Optional[dict]:
    """Used by other modules (e.g. shell.py's scope guard) without a tool round-trip."""
    slug = get_current_engagement()
    if not slug:
        return None
    return _load_state(slug)


# ---- MCP-facing operations ----


def _resolve_authorized_scope(target: str, scope, slug: Optional[str] = None,
                              has_file: bool = False) -> tuple[Optional[list[str]], Optional[str]]:
    """Decide the authorized scope for a new/resumed engagement, LOCALLY — no
    platform API is consulted. Returns (scope_list, error_message).

    CTF: with no explicit scope, exactly the supplied host (/32 or /128, or
         the exact hostname — no subdomains). With an explicit scope list, the
         list IS the scope (v1.0.1: the bare target is no longer silently added,
         so `host:5000` really restricts to TCP/5000); the target must be
         covered by it. Invalid entries are refused, never dropped.
    Bugbounty: scope must be explicit — passed here or already configured.
               Empty scope fails closed (returns an error, no session started).
    """
    cfg = get_config()
    provided = normalize_scope(scope)
    if cfg.is_bugbounty:
        # never inherit another engagement's inline scope (isolation); a static
        # scope (config.yaml/env/--scope) or this engagement's own saved scope is fine
        inherited = list(cfg.scope) if getattr(cfg, "scope_owner", None) in (None, slug) else []
        saved = ((_load_state(slug) or {}).get("scope") or []) if slug else []
        resolved = provided or inherited or saved
        if has_file:
            return provided or [], None
        if not resolved:
            return None, ("bugbounty mode requires an explicit scope. Pass "
                          "scope=[...] to session_start, or configure it first "
                          "(set_mode / config.yaml). Discovered assets never "
                          "become authorized automatically.")
        return resolved, None
    import scope as scopemod
    if provided:
        errs = scopemod.validate_inline(provided, strict=True)
        if errs:
            return None, "invalid CTF scope (fail-closed): " + "; ".join(errs)
        resolved = list(dict.fromkeys(provided))
        if has_file:
            return resolved, None
        if not scopemod.policy_from_list(resolved, strict=True).check(target).allowed:
            return None, (f"target {target!r} is not covered by the supplied scope {resolved} — "
                          "add it explicitly (fail-closed; the target is never added implicitly "
                          "when a scope list is given)")
        return resolved, None
    saved = [str(x) for x in (((_load_state(slug) or {}).get("scope") or []) if slug else [])]
    if saved:  # resuming: never broaden a persisted scope back to the bare target
        if not scopemod.policy_from_list(saved, strict=True).check(target).allowed:
            return None, (f"target {target!r} is not covered by this engagement's persisted scope {saved} "
                          "— pass scope=[...] explicitly to change it (fail-closed)")
        return saved, None
    return [scope_entry(target)], None


def _record_resolution(scope_list: list) -> tuple[dict, list]:
    """CTF: resolve every hostname rule ONCE at session_start and record the
    operator-visible association {host: [ips]}. Returns (association, errors);
    an unresolvable hostname is an error (fail-closed). Resolution never
    authorizes the addresses for direct use."""
    import scope as scopemod
    pol = scopemod.policy_from_list(scope_list, strict=True)
    assoc, errors = {}, []
    for r in pol.allow:
        if r.kind != "host" or not r.host or r.host in assoc:
            continue
        ips = scopemod.resolve_host(r.host)
        if not ips:
            errors.append(f"{r.host!r} does not resolve")
            continue
        assoc[r.host] = ips
    return assoc, errors


def session_start(engagement: str, target: str, phase: str = "recon", scope=None,
                  scope_file: Optional[str] = None) -> dict:
    """Initialize (or resume) an engagement from a plain target — no HTB API,
    no external request. In CTF mode the scope defaults to the supplied host;
    in bugbounty mode an explicit scope is required (fail-closed): either a
    YAML scope file (`scope_file`, preserved byte-for-byte with its SHA-256 and
    normalized into this engagement only) or an inline list. The engagement is
    pinned to this process so concurrent engagements never share scope."""
    import scope as scopemod
    slug = _slugify(engagement)
    file_info = None
    if scope_file:
        _dir(slug)
        try:
            file_info = scopemod.import_scope_file(scope_file, engagement=slug)
        except (scopemod.ScopeError, OSError) as e:
            errs = getattr(e, "errors", [str(e)])
            scopemod.record_validation(slug, scope_file, False, errs, [])
            return {"status": "error", "message": f"scope file rejected (fail-closed): {e}", "errors": errs}
    has_file = file_info is not None or (scopemod.load_engagement_policy(slug) is not None)
    authorized_scope, err = _resolve_authorized_scope(target, scope, slug, has_file)
    if err:
        return {"status": "error", "message": err}
    if has_file and not authorized_scope:
        pol = scopemod.load_engagement_policy(slug)
        authorized_scope = [r.source for r in pol.allow] if pol else []
    resolution: dict = {}
    if get_config().is_ctf:
        resolution, rerrs = _record_resolution(authorized_scope)
        if rerrs:
            return {"status": "error",
                    "message": "CTF scope hostname resolution failed (fail-closed): " + "; ".join(rerrs)
                               + " — fix name resolution (/etc/hosts) or scope the IP address instead",
                    "errors": rerrs}

    # apply the resolved scope to the live config (local-only side effect); the
    # inline scope is owned by THIS engagement and never leaks into another one
    set_config(get_config().with_overrides(scope=authorized_scope, scope_owner=slug))

    slug = _slugify(engagement)
    state = _load_state(slug)
    resumed = state is not None
    if state is None:
        state = {
            "engagement": engagement,
            "slug": slug,
            "started_at": _now(),
            "target": target,
            "phase": phase,
            "scope": authorized_scope,
            "scope_resolution": resolution,
            "findings": [],
            "credentials": [],
            "flags": [],
            "notes": [],
            "writeup": None,
        }
    else:
        state["target"] = target
        state["phase"] = phase
        state["scope"] = authorized_scope
        state["scope_resolution"] = resolution

    _save_state(slug, state)
    set_current_engagement(slug)
    _append_journal(slug, {"event": "session_resumed" if resumed else "session_start",
                           "target": target, "phase": phase, "scope": authorized_scope,
                           "scope_resolution": resolution})

    cp = None
    try:  # Step 2: explicit session start/resume always refreshes the checkpoint
        import engagement as engmod
        cp = engmod.checkpoint_create(slug, reason="session_resumed" if resumed else "session_start")
    except Exception:  # noqa: BLE001
        cp = None
    return {
        "status": "resumed" if resumed else "started",
        "checkpoint": ({"path": cp["path"], "bytes": cp["checkpoint_bytes"]} if cp else None),
        "resume_hint": "engagement_resume() presents the previous state and next steps (nothing is executed)."
        if resumed else None,
        "engagement": engagement,
        "slug": slug,
        "target": target,
        "phase": phase,
        "scope": authorized_scope,
        "scope_resolution": resolution or None,
        "scope_note": ("CTF scope is enforced: only the listed hosts/IPs (and ports/protocols, when given) "
                       "are authorized. Resolved addresses are recorded for association checks only; "
                       "add an IP to the scope to target it directly.") if get_config().is_ctf else None,
        "scope_file": ({k: file_info[k] for k in ("sha256", "original_path", "normalized_path", "warnings")}
                       if file_info else None),
        "mode": get_config().mode,
        "prior_findings": len(state["findings"]),
        "prior_credentials": len(state["credentials"]),
        "prior_flags": len(state["flags"]),
    }


def _resolve_slug(engagement: Optional[str]) -> tuple[Optional[str], Optional[dict]]:
    slug = _slugify(engagement) if engagement else get_current_engagement()
    if not slug:
        return None, {"status": "error", "message": "No active session. Call session_start(engagement, target) first."}
    return slug, None


def session_note(kind: str, text: str, meta: Optional[dict] = None, engagement: Optional[str] = None) -> dict:
    if kind not in VALID_NOTE_KINDS:
        return {"status": "error", "message": f"kind must be one of {sorted(VALID_NOTE_KINDS)}"}

    slug, err = _resolve_slug(engagement)
    if err:
        return err

    state = _load_state(slug)
    if state is None:
        return {"status": "error", "message": f"No session state for '{slug}'."}

    entry = {"ts": _now(), "text": text, "meta": meta or {}}
    bucket = {"finding": "findings", "credential": "credentials", "flag": "flags", "note": "notes"}[kind]
    state[bucket].append(entry)
    _save_state(slug, state)
    _append_journal(slug, {"event": "note", "kind": kind, "text": text, "meta": meta or {}})

    return {"status": "recorded", "kind": kind, "count_of_kind": len(state[bucket])}


def session_set_phase(phase: str, engagement: Optional[str] = None) -> dict:
    slug, err = _resolve_slug(engagement)
    if err:
        return err
    state = _load_state(slug)
    if state is None:
        return {"status": "error", "message": f"No session state for '{slug}'."}
    old_phase = state["phase"]
    state["phase"] = phase
    _save_state(slug, state)
    _append_journal(slug, {"event": "phase_change", "from": old_phase, "to": phase})
    try:  # Step 2: phase changes (incl. completion) refresh the checkpoint
        import engagement as engmod
        engmod.checkpoint_create(slug, reason="completion" if phase in ("done", "complete", "completed")
                                 else f"phase:{phase}")
    except Exception:  # noqa: BLE001
        pass
    return {"status": "ok", "phase": phase}


def session_status(engagement: Optional[str] = None, note_limit: int = 5) -> dict:
    slug, err = _resolve_slug(engagement)
    if err:
        return err
    state = _load_state(slug)
    if state is None:
        return {"status": "error", "message": f"No session state for '{slug}'."}

    def tail(bucket: str) -> list:
        return state[bucket][-note_limit:][::-1]

    writeup = state.get("writeup")
    writeup_progress = None
    if writeup:
        steps = writeup.get("steps", [])
        done = sum(1 for s in steps if s.get("status") == "done")
        writeup_progress = {"total_steps": len(steps), "done": done}

    return {
        "status": "ok",
        "engagement": state["engagement"],
        "slug": slug,
        "target": state["target"],
        "scope": state.get("scope", []),
        "phase": state["phase"],
        "started_at": state["started_at"],
        "counts": {
            "findings": len(state["findings"]),
            "credentials": len(state["credentials"]),
            "flags": len(state["flags"]),
            "notes": len(state["notes"]),
        },
        "recent_findings": tail("findings"),
        "recent_credentials": tail("credentials"),
        "flags": state["flags"],
        "writeup_progress": writeup_progress,
    }


def get_state(engagement: Optional[str] = None) -> Optional[dict]:
    slug, err = _resolve_slug(engagement)
    if err:
        return None
    return _load_state(slug)


def save_writeup(raw_text: str, steps: list[dict], engagement: Optional[str] = None) -> dict:
    slug, err = _resolve_slug(engagement)
    if err:
        return err
    state = _load_state(slug)
    if state is None:
        return {"status": "error", "message": f"No session state for '{slug}'."}
    state["writeup"] = {"raw": raw_text, "steps": steps, "loaded_at": _now()}
    _save_state(slug, state)
    _append_journal(slug, {"event": "writeup_loaded", "step_count": len(steps)})
    return {"status": "ok", "step_count": len(steps)}


def update_writeup_step(index: int, status: str, note: Optional[str] = None, engagement: Optional[str] = None) -> dict:
    slug, err = _resolve_slug(engagement)
    if err:
        return err
    state = _load_state(slug)
    if state is None or not state.get("writeup"):
        return {"status": "error", "message": "No writeup loaded for this session."}
    steps = state["writeup"]["steps"]
    if index < 0 or index >= len(steps):
        return {"status": "error", "message": f"index out of range (0..{len(steps) - 1})"}
    steps[index]["status"] = status
    if note is not None:
        steps[index]["note"] = note
    _save_state(slug, state)
    _append_journal(slug, {"event": "writeup_step_update", "index": index, "status": status})
    return {"status": "ok", "index": index, "new_status": status}


def session_list() -> list[dict]:
    out = []
    for d in sorted(SESSIONS_DIR.iterdir()):
        if not d.is_dir():
            continue
        state = _load_state(d.name)
        if not state:
            continue
        out.append(
            {
                "slug": d.name,
                "engagement": state["engagement"],
                "target": state["target"],
                "phase": state["phase"],
                "flags": len(state["flags"]),
                "started_at": state["started_at"],
            }
        )
    return out
