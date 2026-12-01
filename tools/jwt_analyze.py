"""jwt_analyze — passive JWT inspection (P6).

Decodes header and payload, identifies the signing algorithm, inspects
expiry / standard claims and flags suspicious configuration patterns.

Hard limits (by design):
  * NO brute-force / dictionary key recovery, NO automated token forgery, NO
    signature re-computation, NO sending modified tokens anywhere.
  * The token itself is never returned, traced or stored. Output carries a
    SHA-256 fingerprint of the token, the decoded header, and the payload with
    sensitive-looking claim values redacted. Signature bytes are never shown.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from typing import Optional

import evidence
from tools import webcore

_JWT_FIND_RE = re.compile(r"eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)?")
_KNOWN_ALGS = {"HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512",
               "PS256", "PS384", "PS512", "EdDSA", "ES256K", "none"}
_STD_CLAIMS = ["iss", "sub", "aud", "exp", "nbf", "iat", "jti"]
_LONG_LIFETIME_S = 30 * 24 * 3600
_SUSPICIOUS_KID_RE = re.compile(r"(\.\./|/etc/|\\|;|'|\"|\bunion\b|\bselect\b|\|\||`|\$\(|%00|\x00)", re.I)
_SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


def _b64url(seg: str) -> bytes:
    seg = seg.strip()
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def _decode_json(seg: str):
    try:
        return json.loads(_b64url(seg).decode("utf-8", errors="strict")), None
    except Exception as e:  # noqa: BLE001
        return None, f"{type(e).__name__}"


def _redact_claims(obj, depth: int = 0):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if webcore.is_sensitive_name(str(k)) and not isinstance(v, (dict, list)):
                out[k] = "<redacted>"
            else:
                out[k] = _redact_claims(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_redact_claims(v, depth + 1) for v in obj[:20]]
    if isinstance(obj, str):
        s = evidence.sanitize_text(obj)
        return s if len(s) <= 200 else s[:200] + "…"
    return obj


def _issue(code: str, sev: str, desc: str) -> dict:
    return {"code": code, "severity_hint": sev, "description": desc}


def analyze_token(token: str, now: Optional[float] = None) -> dict:
    """Pure analysis of one token. Never returns the token or its signature."""
    now = now or time.time()
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    fp = hashlib.sha256(token.encode()).hexdigest()[:16]
    base = {"token_sha256_16": fp, "segments": len(parts)}
    if len(parts) == 5:
        header, err = _decode_json(parts[0])
        return {**base, "format": "JWE", "header": _redact_claims(header) if header else None,
                "issues": [_issue("encrypted_jwe", "info",
                                  "JWE (encrypted) — payload cannot be inspected without the key.")]}
    if len(parts) != 3:
        return {**base, "format": "invalid", "error": "not a JWS compact token (expected 3 segments)",
                "issues": []}
    header, herr = _decode_json(parts[0])
    payload, perr = _decode_json(parts[1])
    if header is None:
        return {**base, "format": "invalid", "error": f"header not decodable ({herr})", "issues": []}
    issues: list[dict] = []
    alg = header.get("alg") if isinstance(header, dict) else None
    sig = parts[2]
    sig_len = len(_b64url(sig)) if sig else 0

    if alg is None:
        issues.append(_issue("alg_missing", "medium", "No 'alg' header — verifier behaviour is undefined."))
    elif str(alg).lower() == "none":
        issues.append(_issue("alg_none", "high",
                             f"alg='{alg}': unsigned token. If the server accepts it, signatures are not "
                             "enforced (verify manually; no forged token is generated here)."))
    elif alg not in _KNOWN_ALGS:
        issues.append(_issue("alg_unknown", "medium", f"Unrecognized alg {alg!r}."))
    if alg and str(alg).lower() != "none" and not sig:
        issues.append(_issue("missing_signature", "high", "Algorithm set but signature segment is empty."))
    if alg and str(alg).lower() == "none" and sig:
        issues.append(_issue("none_with_signature", "medium", "alg=none but a signature segment is present."))
    if isinstance(alg, str) and alg.startswith("HS"):
        issues.append(_issue("symmetric_hmac", "info",
                             "HMAC (shared secret). Secret strength is unknown — offline key recovery is "
                             "intentionally NOT performed by this tool."))
    if isinstance(header, dict):
        for h, sev, desc in (("jku", "medium", "Remote key-set URL in header (jku) — check the verifier "
                                               "ignores/pins it."),
                             ("x5u", "medium", "Remote certificate URL in header (x5u)."),
                             ("jwk", "medium", "Embedded public key (jwk) — verifier must not trust it."),
                             ("x5c", "low", "Embedded certificate chain (x5c).")):
            if h in header:
                issues.append(_issue(f"header_{h}", sev, desc))
        if "kid" in header:
            kid = str(header["kid"])
            if _SUSPICIOUS_KID_RE.search(kid):
                issues.append(_issue("suspicious_kid", "medium",
                                     "kid contains path/SQL/command metacharacters — key lookup may be "
                                     "injectable (verify manually)."))
            else:
                issues.append(_issue("kid_present", "info", "kid header selects the verification key."))
        if "crit" in header:
            issues.append(_issue("crit_header", "low", f"crit header present: {header['crit']!r}."))
        typ = header.get("typ")
        if typ and str(typ).upper() not in ("JWT", "AT+JWT", "JOSE", "APPLICATION/JWT"):
            issues.append(_issue("unusual_typ", "info", f"typ={typ!r}."))

    claims = {}
    if payload is None:
        issues.append(_issue("payload_undecodable", "low", f"Payload is not JSON ({perr})."))
    elif isinstance(payload, dict):
        exp, nbf, iat = payload.get("exp"), payload.get("nbf"), payload.get("iat")
        for k in _STD_CLAIMS:
            if k in payload:
                claims[k] = payload[k]
        if exp is None:
            issues.append(_issue("no_expiry", "medium", "No 'exp' claim — token never expires."))
        elif isinstance(exp, (int, float)):
            claims["exp_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(exp))
            claims["expired"] = exp < now
            claims["expires_in_s"] = int(exp - now)
            if exp < now:
                issues.append(_issue("expired", "info", "Token is expired (check whether the server "
                                                        "still accepts it — manually)."))
            start = iat if isinstance(iat, (int, float)) else now
            if exp - start > _LONG_LIFETIME_S:
                issues.append(_issue("long_lifetime", "low",
                                     f"Lifetime ≈ {int((exp - start) / 86400)} days."))
        else:
            issues.append(_issue("exp_not_numeric", "low", "'exp' is not a NumericDate."))
        if isinstance(nbf, (int, float)) and nbf > now + 300:
            issues.append(_issue("nbf_future", "info", "'nbf' is in the future."))
        if isinstance(iat, (int, float)) and iat > now + 300:
            issues.append(_issue("iat_future", "low", "'iat' is in the future (clock skew or crafted)."))
        if "iss" not in payload:
            issues.append(_issue("no_issuer", "info", "No 'iss' claim."))
        if "aud" not in payload:
            issues.append(_issue("no_audience", "info", "No 'aud' claim — token may be accepted by "
                                                         "other services sharing the key."))
        sens = [k for k in payload if webcore.is_sensitive_name(str(k))]
        if sens:
            issues.append(_issue("sensitive_claims", "medium",
                                 f"Payload carries sensitive-looking claims: {sens} (values redacted). "
                                 "JWT payloads are only encoded, not encrypted."))
        for k in ("role", "roles", "admin", "is_admin", "scope", "scopes", "groups", "permissions"):
            if k in payload:
                issues.append(_issue("authz_claims", "info",
                                     f"Authorization data in token ({k}) — server must rely on the signature."))
                break
    max_sev = max((_SEV_ORDER[i["severity_hint"]] for i in issues), default=0)
    return {**base, "format": "JWS", "alg": alg, "header": _redact_claims(header),
            "payload": _redact_claims(payload) if payload is not None else None,
            "standard_claims": _redact_claims(claims),
            "signature_present": bool(sig), "signature_bytes": sig_len,
            "issues": issues,
            "max_severity_hint": next(k for k, v in _SEV_ORDER.items() if v == max_sev)}


def find_tokens(text: str, limit: int = 10) -> list[str]:
    out = []
    for m in _JWT_FIND_RE.finditer(text or ""):
        t = m.group(0)
        if t not in out:
            out.append(t)
        if len(out) >= limit:
            break
    return out


async def jwt_analyze(token: Optional[str] = None, evidence_id: Optional[str] = None,
                      target: Optional[str] = None, observe: bool = True,
                      attach_to: Optional[str] = None, parent_run_id: Optional[str] = None) -> dict:
    """Analyze a JWT passed directly, or every JWT found inside a stored
    evidence record (responses, cookies, headers). Decode only — no brute force,
    no forgery. Suspicious patterns become CANDIDATE observations."""
    tool = "jwt_analyze"
    tokens, src_target = [], target
    if token:
        tokens = [token]
    if evidence_id:
        ev = evidence.load_evidence(evidence_id)
        if not ev:
            return {"status": "error", "message": f"no such evidence: {evidence_id}"}
        src_target = src_target or ev.get("target")
        tokens += find_tokens(json.dumps(ev, default=str))
    if not tokens:
        return {"status": "error", "message": "no token supplied and none found in the evidence"}
    src_target = webcore.sanitize_url(src_target or "jwt")
    analyses = [analyze_token(t) for t in dict.fromkeys(tokens)]
    args = {"evidence_id": evidence_id, "tokens": [a["token_sha256_16"] for a in analyses]}
    ana_ev = webcore.store_json("jwt_analysis", tool, src_target,
                                {"source_evidence_id": evidence_id, "analyses": analyses,
                                 "note": "token values intentionally not stored"})
    observations = []
    for a in analyses:
        notable = [i for i in a.get("issues", []) if _SEV_ORDER[i["severity_hint"]] >= _SEV_ORDER["medium"]]
        if notable:
            observations.append({
                "title": f"JWT configuration concern ({', '.join(i['code'] for i in notable)}) "
                         f"[token {a['token_sha256_16']}]",
                "dedup_key": f"jwt_analyze|{a['token_sha256_16']}",
                "lead_priority": "high" if any(i["severity_hint"] == "high" for i in notable) else "medium",
                "evidence_ids": [ana_ev, evidence_id],
                "notes": "Passive decode only; candidate until manually verified against the server."})
    out = {"status": "ran", "target": src_target, "count": len(analyses), "analyses": analyses,
           "analysis_evidence_id": ana_ev,
           "policy": "decode/inspect only — no brute-force key recovery, no token forgery",
           "result": webcore.native_result(True)}
    return webcore.finalize(tool, src_target, args, out, evidence_refs=[ana_ev, evidence_id],
                            observations=observations, observe_flag=observe, attach_to=attach_to,
                            parent_run_id=parent_run_id)
