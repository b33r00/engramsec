"""smtp_enum — SMTP banner, EHLO capabilities, STARTTLS, AUTH mechanisms.

Native (stdlib smtplib). Read-only: only the greeting, EHLO, STARTTLS and QUIT
are sent. No MAIL/RCPT (no relay testing), no VRFY/EXPN (no user enumeration),
no AUTH attempt.
"""
from __future__ import annotations

import re
import smtplib
from typing import Optional

from tools.services import core

_VER_RE = re.compile(r"(Postfix|Exim|Sendmail|Microsoft ESMTP MAIL Service|OpenSMTPD|qmail|"
                     r"hMailServer|MDaemon|Haraka|Courier|Zimbra|Exchange|aiosmtpd|smtpd)[ /]*(v?[\d][\w.\-]*)?",
                     re.I)


def _features(s: smtplib.SMTP) -> dict:
    return {k.upper(): v for k, v in (s.esmtp_features or {}).items()}


def _probe(host, port, timeout, ehlo_name, implicit_tls, do_starttls) -> dict:
    out: dict = {"implicit_tls": implicit_tls}
    ctx = core.insecure_tls_context()
    if implicit_tls:
        s = smtplib.SMTP_SSL(timeout=timeout, context=ctx)
    else:
        s = smtplib.SMTP(timeout=timeout)
    try:
        code, banner = s.connect(host, port)
        out["greeting"] = {"code": code, "text": banner.decode(errors="replace")}
        if implicit_tls:
            out["cert"] = core.cert_meta(s.sock.getpeercert(binary_form=True), s.sock.version(), s.sock.cipher())
        code, resp = s.ehlo(ehlo_name)
        out["ehlo"] = {"code": code, "text": resp.decode(errors="replace")}
        if code != 250:
            code, resp = s.helo(ehlo_name)
            out["helo"] = {"code": code, "text": resp.decode(errors="replace")}
        out["features_pre_tls"] = _features(s)
        if not implicit_tls and do_starttls and s.has_extn("starttls"):
            try:
                code, resp = s.starttls(context=ctx)
                out["starttls"] = {"code": code, "ok": code == 220}
                out["cert"] = core.cert_meta(s.sock.getpeercert(binary_form=True), s.sock.version(),
                                             s.sock.cipher())
                code, resp = s.ehlo(ehlo_name)
                out["ehlo_post_tls"] = {"code": code, "text": resp.decode(errors="replace")}
                out["features_post_tls"] = _features(s)
            except (smtplib.SMTPException, OSError) as e:
                out["starttls"] = {"ok": False, "error": str(e)[:200]}
        try:
            s.quit()
        except smtplib.SMTPException:
            pass
    finally:
        s.close()
    return out


async def smtp_enum(host: str, port: int = 25, ehlo_name: str = "ctf-recon.invalid",
                    implicit_tls: Optional[bool] = None, starttls: bool = True, timeout: int = 20,
                    observe: bool = True, attach_to: Optional[str] = None,
                    force: bool = False, max_age: Optional[int] = None,
                   parent_run_id: Optional[str] = None) -> dict:
    """SMTP greeting/banner, EHLO capabilities, STARTTLS availability (+cert),
    AUTH mechanisms before/after TLS, and configuration observations.
    implicit_tls defaults to True on port 465."""
    tool = "smtp_enum"
    implicit_tls = (int(port) == 465) if implicit_tls is None else implicit_tls
    args = {"port": port, "implicit_tls": implicit_tls, "starttls": starttls}
    reason = await core.gate(host, port, tool)
    if reason:
        return core.denied(tool, host, port, args, reason, parent_run_id)
    hit = core.reuse(tool, host, port, "tcp", args, secrets=(),
                     force=force, max_age=max_age, parent_run_id=parent_run_id)
    if hit:  # Step 4: equivalent earlier result reused (scope re-validated above)
        return hit
    target = f"{host}:{port}"
    try:
        p = await core.native(_probe, host, port, timeout, ehlo_name, implicit_tls, starttls)
    except (OSError, smtplib.SMTPException) as e:
        out = {"status": "ran", "target": target, "reachable": False, "error": f"{type(e).__name__}: {e}",
               "result": core.native_result(False, str(e))}
        return core.finalize(tool, host, port, "tcp", args, out, observe=False, parent_run_id=parent_run_id)
    ev = [core.store_probe(tool, target, p)]
    pre = p.get("features_pre_tls") or {}
    post = p.get("features_post_tls")
    auth_pre = (pre.get("AUTH") or "").split()
    auth_post = (post.get("AUTH") or "").split() if post is not None else None
    banner = (p.get("greeting") or {}).get("text", "")
    m = _VER_RE.search(banner)
    product, version = (m.group(1), m.group(2)) if m else (None, None)
    tls_ok = implicit_tls or bool((p.get("starttls") or {}).get("ok"))
    obs = []
    if not implicit_tls and "STARTTLS" not in pre:
        obs.append({"title": f"SMTP {target} does not offer STARTTLS",
                    "dedup_key": f"smtp|{host}|{port}|no-starttls", "lead_priority": "low"})
    weak_pre = [a for a in auth_pre if a.upper() in ("PLAIN", "LOGIN", "CRAM-MD5", "NTLM")]
    if not implicit_tls and weak_pre:
        obs.append({"title": f"SMTP {target} offers AUTH {' '.join(weak_pre)} before TLS",
                    "dedup_key": f"smtp|{host}|{port}|auth-before-tls", "lead_priority": "medium",
                    "notes": "Clients may send credentials in cleartext. No AUTH attempt was made."})
    for verb in ("VRFY", "EXPN"):
        if verb in pre:
            obs.append({"title": f"SMTP {target} advertises {verb}",
                        "dedup_key": f"smtp|{host}|{port}|{verb.lower()}", "lead_priority": "low",
                        "notes": f"{verb} was NOT used (no user enumeration)."})
    if product and version:
        obs.append({"title": f"SMTP {target} banner discloses {product} {version}",
                    "dedup_key": f"smtp|{host}|{port}|banner", "lead_priority": "low", "severity": "info"})
    obs += core.cert_observations(p.get("cert"), host, port, "SMTP")
    summary = {"banner": banner, "product": product, "version": version, "starttls": "STARTTLS" in pre,
               "tls_established": tls_ok, "auth_pre_tls": auth_pre, "auth_post_tls": auth_post}
    out = {"status": "ran", "target": target, "reachable": True, "banner": banner, "product": product,
           "version": version, "capabilities_pre_tls": sorted(pre), "capabilities_post_tls":
           sorted(post) if post is not None else None, "auth_mechanisms": {"pre_tls": auth_pre,
                                                                         "post_tls": auth_post},
           "starttls": p.get("starttls"), "implicit_tls": implicit_tls, "certificate": p.get("cert"),
           "size_limit": pre.get("SIZE"), "summary": summary, "result": core.native_result(True)}
    return core.finalize(tool, host, port, "tcp", args, out, evidence_refs=ev, observations=obs,
                         product=product, version=version, banner=banner, service_name="smtp",
                         observe=observe, attach_to=attach_to, parent_run_id=parent_run_id)
