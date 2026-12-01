"""ldap_enum — LDAP/LDAPS discovery, RootDSE, naming contexts, domain info,
read-only directory enumeration ONLY when explicitly authorized.

Native LDAPv3 client (tools/services/ber.py). Default behaviour reads only the
RootDSE (an anonymous, unauthenticated read every directory exposes by design).
Directory searches require authorized_search=True, are bounded by size_limit,
and sensitive attribute values (passwords, LAPS, hashes, keys) are redacted.
Supplied bind credentials are only sent over TLS (LDAPS or StartTLS) unless
allow_plaintext_bind=True.
"""
from __future__ import annotations

import ssl
from typing import Optional

from tools.services import core
from tools.services.ber import LDAPClient, value_text

STARTTLS_OID = "1.3.6.1.4.1.1466.20037"
ROOTDSE_ATTRS = ["*", "+", "namingContexts", "defaultNamingContext", "rootDomainNamingContext",
                 "configurationNamingContext", "schemaNamingContext", "dnsHostName", "serverName",
                 "ldapServiceName", "supportedLDAPVersion", "supportedSASLMechanisms", "supportedControl",
                 "supportedExtension", "supportedCapabilities", "domainFunctionality", "forestFunctionality",
                 "domainControllerFunctionality", "isGlobalCatalogReady", "vendorName", "vendorVersion",
                 "subschemaSubentry", "currentTime", "highestCommittedUSN"]
FUNC_LEVELS = {"0": "2000", "1": "2003 interim", "2": "2003", "3": "2008", "4": "2008 R2", "5": "2012",
               "6": "2012 R2", "7": "2016", "10": "2025"}
_SENSITIVE_ATTRS = {"userpassword", "unicodepwd", "dbcspwd", "ntpwdhistory", "lmpwdhistory",
                    "supplementalcredentials", "ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword",
                    "msds-managedpassword", "sambantpassword", "sambalmpassword", "krbprincipalkey",
                    "userpkcs12", "mspki-credentialroamingtokens"}


def _session(host, port, timeout, ldaps, use_starttls, bind_dn, password, allow_plaintext_bind,
             search: Optional[dict]) -> dict:
    out: dict = {"ldaps": ldaps}
    raw = core.tcp_connect(host, port, timeout)
    sock = raw
    try:
        if ldaps:
            sock = core.insecure_tls_context().wrap_socket(raw)
            out["cert"] = core.cert_meta(sock.getpeercert(binary_form=True), sock.version(), sock.cipher())
        c = LDAPClient(sock)
        rd = c.search("", 0, "(objectClass=*)", ROOTDSE_ATTRS)
        entry = rd["entries"][0] if rd["entries"] else None
        out["rootdse_result"] = (rd.get("done") or {}).get("code_name")
        out["rootdse"] = {k: [value_text(v) for v in vals] for k, vals in (entry or {}).get(
            "attributes", {}).items()}
        exts = out["rootdse"].get("supportedExtension", [])
        out["starttls_supported"] = STARTTLS_OID in exts
        tls_active = ldaps
        if not ldaps and (use_starttls or (bind_dn and out["starttls_supported"])) and out["starttls_supported"]:
            r = c.starttls()
            out["starttls"] = r.get("code_name")
            if r.get("code") == 0:
                sock = core.insecure_tls_context().wrap_socket(raw)
                c.sock = sock
                tls_active = True
                out["cert"] = core.cert_meta(sock.getpeercert(binary_form=True), sock.version(), sock.cipher())
        if bind_dn is not None:
            if not tls_active and not allow_plaintext_bind:
                out["bind"] = {"skipped": True, "reason": "no TLS available; refusing to send the bind "
                                                          "password in cleartext (allow_plaintext_bind=True overrides)"}
            else:
                b = c.bind(bind_dn, password or "")
                out["bind"] = {"dn": bind_dn, "result": b.get("code_name"), "success": b.get("code") == 0,
                               "tls": tls_active}
        if search is not None and (bind_dn is None or (out.get("bind") or {}).get("success")):
            if bind_dn is None:  # anonymous search needs an (anonymous) simple bind on some servers
                ab = c.bind("", "")
                out["anonymous_bind"] = ab.get("code_name")
            sr = c.search(search["base"], search["scope"], search["filter"], search["attributes"],
                          size_limit=search["size_limit"], max_entries=search["size_limit"])
            ents = []
            for e in sr["entries"]:
                attrs = {}
                for k, vals in e["attributes"].items():
                    if k.lower() in _SENSITIVE_ATTRS:
                        attrs[k] = ["<redacted>"] * len(vals)
                    else:
                        attrs[k] = [value_text(v)[:300] for v in vals[:20]]
                ents.append({"dn": e["dn"], "attributes": attrs})
            out["search"] = {"base": search["base"], "filter": search["filter"],
                             "result": (sr.get("done") or {}).get("code_name"), "entries": ents}
        c.unbind()
        out["tls_active"] = tls_active
        return out
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _domain_from_nc(nc: Optional[str]) -> Optional[str]:
    if not nc:
        return None
    parts = [p.split("=", 1)[1] for p in nc.split(",") if p.strip().lower().startswith("dc=")]
    return ".".join(parts) or None


async def ldap_enum(host: str, port: int = 389, ldaps: Optional[bool] = None, starttls: bool = True,
                    bind_dn: Optional[str] = None, password: Optional[str] = None,
                    allow_plaintext_bind: bool = False, authorized_search: bool = False,
                    search_base: Optional[str] = None, search_filter: str = "(objectClass=*)",
                    search_scope: str = "one", attributes: Optional[list[str]] = None, size_limit: int = 50,
                    timeout: int = 15, observe: bool = True, attach_to: Optional[str] = None,
                    force: bool = False, max_age: Optional[int] = None,
                   parent_run_id: Optional[str] = None) -> dict:
    """LDAP/LDAPS: RootDSE (naming contexts, domain/forest functional levels,
    DNS host name, SASL mechanisms, StartTLS support), LDAPS/StartTLS
    certificate, optional explicitly supplied bind, and — ONLY with
    authorized_search=True — a bounded read-only directory search
    (search_scope base|one|sub, size_limit, sensitive attributes redacted)."""
    tool = "ldap_enum"
    ldaps = (int(port) in (636, 3269)) if ldaps is None else ldaps
    if bind_dn is not None:
        import evidence
        evidence.register_secret(password)
    args = {"port": port, "ldaps": ldaps, "bind_dn": bind_dn, "authorized_search": authorized_search,
            "search_base": search_base, "search_filter": search_filter, "size_limit": size_limit}
    reason = await core.gate(host, port, tool)
    if reason:
        return core.denied(tool, host, port, args, reason, parent_run_id)
    hit = core.reuse(tool, host, port, "tcp", args, secrets=(bind_dn, password),
                     force=force, max_age=max_age, parent_run_id=parent_run_id)
    if hit:  # Step 4: equivalent earlier result reused (scope re-validated above)
        return hit
    target = f"{host}:{port}"
    search = None
    if authorized_search:
        search = {"base": search_base or "", "scope": {"base": 0, "one": 1, "sub": 2}.get(search_scope, 1),
                  "filter": search_filter, "attributes": attributes or [], "size_limit": max(1, min(size_limit, 1000))}
    try:
        s = await core.native(_session, host, port, timeout, ldaps, starttls, bind_dn, password,
                              allow_plaintext_bind, search)
    except (OSError, ssl.SSLError, ValueError, IndexError) as e:
        out = {"status": "ran", "target": target, "reachable": False, "error": f"{type(e).__name__}: {e}",
               "result": core.native_result(False, str(e))}
        return core.finalize(tool, host, port, "tcp", args, out, observe=False, parent_run_id=parent_run_id)
    ev = [core.store_probe(tool, target, s)]
    rd = s.get("rootdse", {})
    one = lambda k: (rd.get(k) or [None])[0]  # noqa: E731
    nc = one("defaultNamingContext") or one("rootDomainNamingContext") or (rd.get("namingContexts") or [None])[0]
    domain = {"naming_contexts": rd.get("namingContexts", []), "default_naming_context": one("defaultNamingContext"),
              "domain": _domain_from_nc(nc), "dns_host_name": one("dnsHostName"),
              "ldap_service_name": one("ldapServiceName"),
              "domain_functional_level": FUNC_LEVELS.get(one("domainFunctionality") or "", one("domainFunctionality")),
              "forest_functional_level": FUNC_LEVELS.get(one("forestFunctionality") or "", one("forestFunctionality")),
              "dc_functional_level": FUNC_LEVELS.get(one("domainControllerFunctionality") or "",
                                                     one("domainControllerFunctionality")),
              "global_catalog_ready": one("isGlobalCatalogReady"),
              "is_active_directory": bool(one("domainFunctionality") or one("dnsHostName")),
              "vendor": one("vendorName"), "vendor_version": one("vendorVersion")}
    obs = []
    if rd:
        obs.append({"title": f"LDAP {target} RootDSE readable anonymously"
                             f"{' — domain ' + domain['domain'] if domain['domain'] else ''}",
                    "dedup_key": f"ldap|{host}|{port}|rootdse", "lead_priority": "low", "severity": "info",
                    "notes": "Standard behaviour; recorded for naming contexts / domain information."})
    if not ldaps and not s.get("starttls_supported"):
        obs.append({"title": f"LDAP {target} offers no StartTLS (binds would be cleartext)",
                    "dedup_key": f"ldap|{host}|{port}|no-starttls", "lead_priority": "medium"})
    srch = s.get("search")
    if srch and bind_dn is None and srch.get("entries"):
        obs.append({"title": f"LDAP {target} allows anonymous directory reads "
                             f"({len(srch['entries'])} entries under '{srch['base'] or '<root>'}')",
                    "dedup_key": f"ldap|{host}|{port}|anonymous-read", "lead_priority": "high",
                    "notes": "Explicitly authorized, size-limited search."})
    if (s.get("bind") or {}).get("success"):
        obs.append({"title": f"LDAP {target}: supplied bind DN '{bind_dn}' authenticated",
                    "dedup_key": f"ldap|{host}|{port}|bind|{bind_dn}", "lead_priority": "medium",
                    "severity": "info"})
    obs += core.cert_observations(s.get("cert"), host, port, "LDAP")
    product = domain["vendor"] or ("Microsoft Active Directory" if domain["is_active_directory"] else None)
    summary = {"rootdse_attributes": len(rd), "domain": domain["domain"], "starttls": s.get("starttls_supported"),
               "ldaps": ldaps, "bind": (s.get("bind") or {}).get("result"),
               "search_entries": len(srch["entries"]) if srch else None}
    out = {"status": "ran", "target": target, "reachable": True, "ldaps": ldaps, "domain_info": domain,
           "rootdse": {k: v[:25] for k, v in rd.items()}, "starttls_supported": s.get("starttls_supported"),
           "tls_active": s.get("tls_active"), "certificate": s.get("cert"), "bind": s.get("bind"),
           "search": ({**srch, "entries": srch["entries"][:25], "entries_returned": len(srch["entries"])}
                      if srch else None),
           "search_policy": "not performed (authorized_search=False)" if not authorized_search else "authorized",
           "summary": summary, "result": core.native_result(True)}
    return core.finalize(tool, host, port, "tcp", args, out, evidence_refs=ev, observations=obs,
                         product=product, version=domain["vendor_version"], service_name="ldap",
                         observe=observe, attach_to=attach_to, parent_run_id=parent_run_id)
