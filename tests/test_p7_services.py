#!/usr/bin/env python3
"""P7 network & service enumeration tests (self-contained; no pytest).

Runs against tests/service_lab.py: real Samba / OpenSSH / net-snmp daemons and
FTP / SMTP / LDAP / RDP protocol emulators on 127.0.0.1, plus an OUT-OF-SCOPE
FTP server on 127.0.0.2 that must never be contacted.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import cve
import evidence
import service_inventory as si
import session as sessionmod
import trace as tracemod
from config import get_config, load_config, nmap_script_violations, set_config
from tests.service_lab import (FTP_PASS, FTP_USER, LDAP_DN, LDAP_PASS, SNMP_COMMUNITY, SNMP_V3, Lab)
from tools import recon, webcore
from tools.services import ber, core, ftp, ldap, rdp, smb, smtp, snmp, ssh
from tools.services.inventory_api import service_inventory

PASS, FAIL, SKIP = [], [], []
LAB: Lab = None  # type: ignore
H = "127.0.0.1"
ACTIVITY_LOG = REPO / "logs" / "activity.ndjson"


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))


def skip(name, why):
    SKIP.append(name)
    print(f"  [SKIP] {name} — {why}")


def run(c):
    return asyncio.run(c)


def need(svc) -> bool:
    if not LAB.available.get(svc):
        skip(f"{svc} lab", "daemon/binary not available on this host "
             + (getattr(LAB, "smb_diag", "") if svc == "smb" else ""))
        return False
    return True


class engagement:
    def __init__(self, mode="ctf", scope=None):
        self.mode, self.scope = mode, scope

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="p7-")
        self._orig = (sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER)
        sessionmod.SESSIONS_DIR = Path(self.tmp)
        sessionmod.CURRENT_POINTER = Path(self.tmp) / "_current.json"
        set_config(load_config(mode=self.mode, scope=self.scope))
        sessionmod.session_start("p7", H, scope=self.scope)
        LAB.clear()
        return Path(self.tmp) / "p7"

    def __exit__(self, *exc):
        sessionmod.SESSIONS_DIR, sessionmod.CURRENT_POINTER = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)
        set_config(load_config(mode="ctf"))


def disk_text(base: Path) -> str:
    parts = []
    for p in list((base / "raw").glob("*.json")) + [base / "trace.ndjson"] + list((base / "findings").glob("*.json")):
        if p.exists():
            parts.append(p.read_text(errors="replace"))
    return "\n".join(parts)


# ============================================================ units


def test_units():
    print("\n[units: policy, parsers, codecs]")
    check("approved scripts pass", nmap_script_violations(["smb-protocols", "ssh2-enum-algos", "ldap-rootdse"]) == [])
    bad = nmap_script_violations(["smb-brute", "smb-vuln-ms17-010", "smb-enum-shares", "ftp-anon"], ["userdb=x"])
    check("brute/vuln/write/unlisted scripts + cred args refused", len(bad) == 5, str(bad))
    raised = False
    try:
        core.nmap_cmd(H, 445, ["smb-psexec"])
    except core.PolicyError:
        raised = True
    check("core.nmap_cmd refuses unapproved scripts", raised)
    cfg = load_config(mode="bugbounty", scope=[H])
    check("bugbounty nmap allowlist accepts approved --script",
          cfg.nmap_flag_violations(["-p", "445", "--script", "smb-protocols", "--script-args", "smbport=445"]) == [])
    check("bugbounty nmap allowlist rejects smb-brute", cfg.nmap_flag_violations(["--script", "smb-brute"]) != [])
    xml = ('<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><ports>'
           '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" '
           'version="8.2p1"><cpe>cpe:/a:openbsd:openssh:8.2p1</cpe></service></port>'
           '<port protocol="udp" portid="161"><state state="open"/><service name="snmp"/></port>'
           '</ports></host></nmaprun>')
    e = si.parse_nmap_xml(xml)
    check("nmap XML parsed (product/version/CPE)", e[0]["product"] == "OpenSSH" and e[0]["cpes"] and e[1]["proto"] == "udp")
    t = si.parse_nmap_text("Nmap scan report for 10.0.0.9\n445/tcp open  microsoft-ds Samba smbd 4\n21/tcp closed ftp\n")
    check("nmap text parsed", len(t) == 2 and t[0]["name"] == "microsoft-ds")
    check("canonical service mapping", si.canonical("microsoft-ds", 445) == "smb" and si.canonical("", 161, "udp") == "snmp"
          and si.canonical("ms-wbt-server", 3389) == "rdp" and si.canonical("unknown", 21) == "ftp")
    f = ber.enc_filter("(&(objectClass=user)(cn=adm*)(!(x=*)))")
    check("LDAP filter BER encoding", f[0] == 0xA0 and len(ber.children(f[2:])) == 3)
    tag, val, _ = ber.decode(ber.enc_int(300))
    check("BER int roundtrip", ber.dec_int(val) == 300)
    big = ber.enc_str("x" * 300)
    check("BER long-form length", ber.decode(big)[1] == b"x" * 300)
    check("RDP confirm parsing", rdp.parse_confirm(bytes([3, 0, 0, 19, 14, 0xD0, 0, 0, 0, 0, 0, 2, 1, 8, 0, 2, 0, 0, 0]))
          ["selected_name"] == "CredSSP (NLA)")
    check("SSH banner parsing", ssh.parse_banner("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")["version"] == "8.2p1")
    rows = snmp.parse_lines('IF-MIB::ifDescr.1 = STRING: lo\nIF-MIB::ifType.1 = INTEGER: softwareLoopback(24)\n'
                            'IF-MIB::ifDescr.2 = STRING: eth0\n')
    check("SNMP line + interface parsing", len(snmp.interfaces(rows)) == 2 and snmp.interfaces(rows)[0]["descr"] == "lo")
    check("CPE 2.2 -> 2.3", cve.cpe23("cpe:/a:openbsd:openssh:8.2p1") ==
          "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*")
    check("versionless CPE refused (no meaningful match)", cve.cpe23("cpe:/a:openbsd:openssh") is None)


# ============================================================ execution logic


def test_scan_drives_enumeration():
    print("\n[execution logic: Nmap results drive recommendations; nothing auto-executed]")
    if not shutil.which("nmap"):
        skip("scan-driven", "nmap missing")
        return
    with engagement() as base:
        tcp = [LAB.ports[k] for k in ("ftp", "smtp", "ssh", "smb", "ldap", "rdp_nla") if LAB.available.get(k)]
        r = run(recon.nmap_scan(H, ports="-p" + ",".join(map(str, tcp)), extra_args="-sV --version-light",
                                timeout=240))
        check("nmap scan ran + ingested services", r["status"] == "ran" and r.get("services", {}).get("ingested", 0) >= 4,
              json.dumps(r.get("services")))
        check("nmap XML stored as evidence", bool(r["services"].get("nmap_xml_evidence_id")))
        run_id = r["run_id"]
        rec = si.find(H, LAB.ports["ftp"], "tcp")
        check("service record linked to originating scan run", rec and run_id in rec["source_runs"])
        recs = service_inventory("recommend")["pending"]
        tools_ = {x["tool"] for x in recs}
        check("ftp/ssh/smtp recommended from actual open ports", {"ftp_enum", "ssh_enum", "smtp_enum"} <= tools_,
              str(tools_))
        check("recommendation explains origin run", any(run_id in x["reason"] for x in recs))
        check("scan output carries recommendations", bool(r.get("recommendations")))
        enum_events = [e for e in tracemod.list_events() if e["tool"].endswith("_enum")]
        check("no enumeration executed automatically", enum_events == [])
        # UDP 161 path (UDP scanning needs root -> ingest a recorded scan text)
        si.ingest(si.parse_nmap_text(f"Nmap scan report for {H}\n161/udp open snmp\n"), "scan_udp", "run-udp", None)
        snmp_rec = [x for x in service_inventory("recommend")["pending"] if x["tool"] == "snmp_enum"]
        check("UDP 161 -> snmp_enum recommended, community must be supplied",
              snmp_rec and "explicitly" in snmp_rec[0]["suggested_call"])
        # enumeration picks up the originating scan as P5 parent
        f = run(ftp.ftp_enum(H, LAB.ports["ftp"]))
        check("enumeration is a P5 child of the nmap scan", f["originating_scan_run"] == run_id
              and tracemod.get_event(f["run_id"])["parent_run_id"] == run_id)
        rp = tracemod.replay(run_id=run_id)
        check("trace_replay(scan run) includes the enumeration", any(s["tool"] == "ftp_enum" for s in rp["replay"]))
        show = service_inventory("show", host=H, port=LAB.ports["ftp"])
        ch = show["chain"]
        check("service chain: scan -> enumeration -> observations",
              ch["originating_scans"][0]["run_id"] == run_id and "ftp_enum" in ch["enumerations"]
              and len(ch["observations"]) >= 1)
        rec2 = [x for x in service_inventory("recommend")["done"] if x["tool"] == "ftp_enum"]
        check("enumerated service moves to 'done'", bool(rec2))
        prog = tracemod.progress()
        check("progress: service_enumeration stage + pending list", prog["completed_stages"]["service_enumeration"]
              and prog["service_inventory"]["pending_recommendations"])
        check("resume suggests (not executes) next enumeration",
              any("recommended (not executed)" in s for s in tracemod.resume()["suggested_next_angles"]))


# ============================================================ per-service


def test_smb():
    print("\n[SMB shares, permissions, signing, null session — real Samba]")
    if not need("smb"):
        return
    with engagement() as base:
        r = run(smb.smb_enum(H, LAB.ports["smb"]))
        acc = {s["share"]: s for s in r["share_access"]}
        check("shares enumerated", {"public", "private"} <= {s["name"] for s in r["shares"]}, str(r["shares"]))
        check("public share READABLE anonymously, root entries listed", acc["public"]["read"] and
              {"readme.txt", "docs"} <= {e["name"] for e in acc["public"]["entries"]}, str(acc.get("public")))
        check("private share denied", acc["private"]["read"] is False and "ACCESS_DENIED" in (acc["private"]["error"] or ""),
              str(acc.get("private")))
        check("write never tested", all(s["write"].startswith("not tested") for s in r["share_access"]))
        check("null-session RPC + domain/workgroup", r["null_session"] and r["domain_info"].get("domain_name") == "LABGROUP",
              str(r["domain_info"]))
        if shutil.which("nmap"):
            check("dialects incl. SMBv1 detected", r["smbv1"] is True and any("3.1.1" in d for d in r["dialects"]),
                  str(r["dialects"]))
            check("signing not required detected", r["signing"]["required"] is False)
        titles = " | ".join(evidence.get_finding(f)["title"] for f in r["observation_ids"])
        check("observations: readable share, null session, SMBv1, signing", all(k in titles for k in (
            "readable", "null-session", "SMBv1", "signing")), titles)
        cmds = [evidence.load_evidence(e).get("command") for e in r["evidence_refs"]
                if evidence.load_evidence(e).get("kind") == "command"]
        smbc = [c for c in cmds if c and c[0] == "smbclient" and "-c" in c]
        check("only read-only smbclient commands ('ls')", smbc and all(c[c.index("-c") + 1] == "ls" for c in smbc))
        nm = [c for c in cmds if c and c[0] == "nmap"]
        check("nmap used approved scripts only", all(not nmap_script_violations(
            c[c.index("--script") + 1].split(",")) for c in nm))
        check("enum4linux-ng absence reported", any("enum4linux-ng" in n for n in r["dependency_notes"])
              or shutil.which("enum4linux-ng"))
        # supplied credentials: authfile, redaction
        pw = "SmbSecret!9xQ"
        r2 = run(smb.smb_enum(H, LAB.ports["smb"], username="labuser", password=pw, use_nmap=False))
        cmds2 = [evidence.load_evidence(e).get("command") for e in r2["evidence_refs"]]
        check("credentials passed via authfile (-A), never argv", all(pw not in json.dumps(c) for c in cmds2)
              and any(c and "-A" in c for c in cmds2))
        check("SMB password absent from trace/evidence/findings", pw not in disk_text(base))
        check("SMB password absent from activity log", pw not in ACTIVITY_LOG.read_text(errors="replace"))
        check("authfile removed", not any(Path(get_config().output_dir).resolve().glob("smbenum-*")))


def test_ftp():
    print("\n[FTP banner, TLS, anonymous, authorized listing]")
    with engagement() as base:
        r = run(ftp.ftp_enum(H, LAB.ports["ftp"]))
        log = LAB.log.get("ftp", [])
        check("banner + version", r["product"] == "vsFTPd" and r["version"] == "3.0.3")
        check("FEAT parsed", "AUTH TLS" in r["features"])
        check("TLS availability + cert metadata", r["tls"]["auth_tls"] and r["tls"]["cert"]["subject"] == "CN=lab.test")
        check("anonymous login detected", r["anonymous"]["success"])
        check("NO listing without explicit authorization", r["listing"] is None and "LIST" not in log and "PASV" not in log,
              str(log))
        titles = " | ".join(evidence.get_finding(f)["title"] for f in r["observation_ids"])
        check("anonymous-login observation (candidate)", "anonymous login" in titles)
        LAB.clear()
        r2 = run(ftp.ftp_enum(H, LAB.ports["ftp"], username=FTP_USER, password=FTP_PASS, list_files=True))
        log = LAB.log.get("ftp", [])
        check("authorized listing returned", r2["listing"] and any("welcome.txt" in x for x in r2["listing"]["entries"]))
        check("supplied credentials checked over TLS", r2["credential_check"]["success"] and r2["credential_check"]["tls"])
        i_auth = log.index("AUTH") if "AUTH" in log else 10 ** 6
        check("AUTH TLS negotiated before credentials", "USER" in log and i_auth < len(log))
        check("FTP password redacted everywhere", FTP_PASS not in json.dumps(r2) and FTP_PASS not in disk_text(base))
        check("no STOR/DELE/RETR ever sent", not any(c in log for c in ("STOR", "DELE", "RETR", "RNFR", "MKD")))


def test_snmp():
    print("\n[SNMP read-only enumeration — real snmpd]")
    if not need("snmp") or not shutil.which("snmpget"):
        return
    with engagement() as base:
        r0 = run(snmp.snmp_enum(H, LAB.ports["snmp"]))
        cmds0 = [evidence.load_evidence(e).get("command") for e in r0.get("evidence_refs", [])]
        check("no community supplied -> only v3 discovery, no guessing",
              r0["access"] == {} and all("-c" not in (c or []) for c in cmds0) and len(cmds0) == 1, str(cmds0))
        check("SNMPv3 identified without credentials", r0["versions"]["3"] is True)
        check("no-guessing note present", any("never guessed" in n for n in r0["dependency_notes"]))
        r = run(snmp.snmp_enum(H, LAB.ports["snmp"], community=SNMP_COMMUNITY))
        check("v1 + v2c access with supplied community", r["access"] == {"v1": True, "v2c": True})
        check("system information", r["system"].get("sysName") == "snmplab" and r["system"].get("sysLocation") == "LabRack1")
        check("interface inventory", r["interfaces_total"] >= 1 and any(i.get("descr") == "lo" for i in r["interfaces"]))
        check("read-only MIB walk rows", r["mib_rows"] > 20)
        cmds = [evidence.load_evidence(e).get("command") for e in r["evidence_refs"]]
        check("only snmpget/snmpwalk (never snmpset)", all(c[0] in ("snmpget", "snmpwalk") for c in cmds if c))
        check("community redacted in recorded commands", all(SNMP_COMMUNITY not in json.dumps(c) for c in cmds)
              and any("<redacted:credential>" in json.dumps(c) for c in cmds))
        check("community absent from trace/evidence/findings/output", SNMP_COMMUNITY not in disk_text(base)
              and SNMP_COMMUNITY not in json.dumps(r))
        walk_ev = [e for e in r["evidence_refs"] if (evidence.load_evidence(e).get("command") or [""])[0] == "snmpwalk"]
        full = evidence.load_evidence(walk_ev[0])["stdout"]
        check("complete raw walk preserved as evidence", full.count("\n") + 1 >= 10 and "sysName" in full)
        u, a, p = SNMP_V3
        r3 = run(snmp.snmp_enum(H, LAB.ports["snmp"], v3_user=u, v3_auth_pass=a, v3_priv_pass=p, walk="none"))
        check("SNMPv3 authPriv access with supplied credentials", r3["access"].get("v3") is True, str(r3.get("access")))
        check("v3 passphrases redacted", a not in disk_text(base) and p not in disk_text(base)
              and a not in ACTIVITY_LOG.read_text(errors="replace"))


def test_ssh():
    print("\n[SSH algorithm discovery — real OpenSSH]")
    if not need("ssh"):
        return
    with engagement():
        r = run(ssh.ssh_enum(H, LAB.ports["ssh"]))
        check("banner + version", r["software"]["product"] == "OpenSSH" and r["software"]["version"])
        check("KEX / hostkey / cipher / MAC lists", all(r["algorithms"].get(k) for k in (
            "kex_algorithms", "server_host_key_algorithms", "encryption_server_to_client", "mac_server_to_client")))
        check("weak cipher + MAC flagged", "aes128-cbc" in r["weak_algorithms"].get("cipher", [])
              and "hmac-sha1-96" in r["weak_algorithms"].get("mac", []), str(r["weak_algorithms"]))
        fps = {k["fingerprint"] for k in r["host_keys"]}
        expected = set()
        for pub in LAB.ssh_host_keys.values():
            out = subprocess.run(["ssh-keygen", "-lf", pub], capture_output=True, text=True).stdout.split()
            expected.add(out[1])
        check("host key fingerprints match ssh-keygen", expected <= fps, f"{expected} vs {fps}")
        check("RSA key size", any(k["bits"] == 2048 for k in r["host_keys"]))
        check("auth methods advertised (no credentials sent)", r["auth_methods"] == ["publickey", "password"],
              str(r["auth_methods"]))
        titles = " | ".join(evidence.get_finding(f)["title"] for f in r["observation_ids"])
        check("weak-algorithm + password-auth observations", "weak algorithms" in titles and "password" in titles)


def test_smtp():
    print("\n[SMTP capability discovery]")
    with engagement():
        r = run(smtp.smtp_enum(H, LAB.ports["smtp"]))
        log = LAB.log.get("smtp", [])
        check("banner + version", r["product"] == "Exim" and r["version"] == "4.94.2")
        check("EHLO capabilities", {"STARTTLS", "AUTH", "SIZE", "VRFY"} <= set(r["capabilities_pre_tls"]))
        check("STARTTLS negotiated + cert", r["starttls"]["ok"] and r["certificate"]["subject"] == "CN=lab.test")
        check("AUTH mechanisms before/after TLS", r["auth_mechanisms"]["pre_tls"] == ["PLAIN", "LOGIN"]
              and "CRAM-MD5" in r["auth_mechanisms"]["post_tls"])
        titles = " | ".join(evidence.get_finding(f)["title"] for f in r["observation_ids"])
        check("plaintext-AUTH + VRFY observations", "before TLS" in titles and "VRFY" in titles)
        check("only EHLO/STARTTLS/QUIT sent (no MAIL/RCPT/VRFY/AUTH)", set(log) <= {"EHLO", "STARTTLS", "QUIT"}, str(log))


def test_ldap():
    print("\n[LDAP RootDSE, StartTLS, authorized search]")
    with engagement() as base:
        r = run(ldap.ldap_enum(H, LAB.ports["ldap"]))
        log = LAB.log.get("ldap", [])
        d = r["domain_info"]
        check("RootDSE naming contexts", "DC=lab,DC=test" in d["naming_contexts"])
        check("domain information", d["domain"] == "lab.test" and d["dns_host_name"] == "dc01.lab.test"
              and d["domain_functional_level"] == "2016" and d["is_active_directory"])
        check("StartTLS support detected", r["starttls_supported"] is True)
        check("no directory search without authorization",
              not any(x.startswith("SEARCH base='DC=") for x in log) and r["search"] is None, str(log))
        LAB.clear()
        r2 = run(ldap.ldap_enum(H, LAB.ports["ldap"], authorized_search=True, search_base="DC=lab,DC=test"))
        ents = r2["search"]["entries"]
        check("authorized search returns entries", len(ents) == 2)
        check("sensitive attributes redacted", ents[0]["attributes"]["userPassword"] == ["<redacted>"]
              and "AlicePlain#1" not in json.dumps(r2) and "AlicePlain#1" not in disk_text(base))
        check("anonymous-read observation", any("anonymous directory reads" in evidence.get_finding(f)["title"]
                                                for f in r2["observation_ids"]))
        LAB.clear()
        r3 = run(ldap.ldap_enum(H, LAB.ports["ldap"], bind_dn=LDAP_DN, password=LDAP_PASS))
        log = LAB.log.get("ldap", [])
        check("supplied bind over StartTLS", r3["bind"]["success"] and r3["bind"]["tls"]
              and log.index("STARTTLS") < log.index(f"BIND {LDAP_DN}"), str(log))
        r4 = run(ldap.ldap_enum(H, LAB.ports["ldap"], bind_dn=LDAP_DN, password="wrong-Pass-77"))
        check("wrong password -> invalidCredentials (single attempt)", r4["bind"]["result"] == "invalidCredentials")
        check("LDAP passwords redacted", LDAP_PASS not in disk_text(base) and "wrong-Pass-77" not in disk_text(base))


def test_rdp():
    print("\n[RDP metadata]")
    with engagement():
        a = run(rdp.rdp_enum(H, LAB.ports["rdp_nla"]))
        check("RDP detected, NLA available + required", a["is_rdp"] and a["nla"] == {"available": True, "required": True})
        check("legacy security refused", a["standard_rdp_security_allowed"] is False)
        check("certificate metadata", a["certificate"]["subject"] == "CN=lab.test" and a["certificate"]["self_signed"])
        check("server negotiation flags", "RESTRICTED_ADMIN_MODE_SUPPORTED" in a["server_flags"])
        b = run(rdp.rdp_enum(H, LAB.ports["rdp_legacy"]))
        check("legacy server: NLA not required, standard RDP allowed",
              b["nla"]["required"] is False and b["standard_rdp_security_allowed"])
        check("expired certificate detected", b["certificate"]["expired"] is True)
        titles = " | ".join(evidence.get_finding(f)["title"] for f in b["observation_ids"])
        check("NLA / standard-security / expired-cert observations",
              "does not require NLA" in titles and "standard RDP security" in titles and "expired" in titles, titles)
        n = run(rdp.rdp_enum(H, LAB.ports["ftp"]))
        check("non-RDP service recognised as such", n["is_rdp"] is False)


# ============================================================ cross-cutting


def test_scope():
    print("\n[scope enforcement]")
    off = LAB.ports.get("ftp_offscope")
    with engagement(mode="bugbounty", scope=[f"{H}/32"]):
        for name, coro in [("ftp_enum", ftp.ftp_enum("127.0.0.2", off or 21)),
                           ("smtp_enum", smtp.smtp_enum("127.0.0.2", 25)),
                           ("ssh_enum", ssh.ssh_enum("127.0.0.2", 22)),
                           ("ldap_enum", ldap.ldap_enum("127.0.0.2", 389)),
                           ("rdp_enum", rdp.rdp_enum("127.0.0.2", 3389)),
                           ("snmp_enum", snmp.snmp_enum("127.0.0.2", 161, community="x")),
                           ("smb_enum", smb.smb_enum("127.0.0.2", 445))]:
            r = run(coro)
            check(f"{name}: out-of-scope denied", r["status"] == "denied", r.get("status"))
        check("off-scope server never contacted", LAB.log.get("ftp_offscope", []) == [])
        check("denials traced", len([e for e in tracemod.list_events() if e["status"] == "denied"]) >= 7)
        check("out-of-scope host not added to inventory", si.find("127.0.0.2", off or 21) is None)
        ok = run(ftp.ftp_enum(H, LAB.ports["ftp"]))
        check("in-scope host allowed", ok["status"] == "ran")
        bad = run(recon.nmap_scan(H, ports="-p 445", extra_args="--script smb-brute"))
        check("unapproved NSE script denied by central nmap policy", bad["status"] == "denied")
    with engagement(mode="bugbounty", scope=[f"{H}/32"]):
        set_config(get_config().with_overrides(scope=[]))
        r = run(ftp.ftp_enum(H, LAB.ports["ftp"]))
        check("missing bugbounty scope fails closed", r["status"] == "denied" and LAB.log.get("ftp", []) == [])

    async def fake(host):
        return {"ftp.lab.test": ["ftp.thirdparty.example"]}.get(host, [])
    webcore.CNAME_RESOLVER = fake
    try:
        with engagement(mode="bugbounty", scope=["lab.test", f"{H}/32"]):
            r = run(ftp.ftp_enum("ftp.lab.test", 21))
            check("CNAME pointing out of scope refused", r["status"] == "denied" and "CNAME" in r["reason"])
    finally:
        webcore.CNAME_RESOLVER = None


def test_missing_dependencies():
    print("\n[missing dependencies]")
    with engagement():
        orig = core.depman.is_available
        core.depman.is_available = lambda t: False
        try:
            r = run(snmp.snmp_enum(H, 161, community="x"))
            check("snmpget missing -> unavailable", r["status"] == "unavailable" and "snmpget" in r["dependency_message"])
            check("traced as missing_dependency", tracemod.list_events(tool="snmp_enum")[-1]["status"] == "missing_dependency")
            r = run(smb.smb_enum(H, 445))
            check("no SMB tooling -> unavailable", r["status"] == "unavailable")
            r = run(ssh.ssh_enum(H, LAB.ports["ssh"])) if LAB.available.get("ssh") else {"dependency_notes": ["ssh-keyscan", "ssh"]}
            check("ssh: native probe still works, missing helpers reported",
                  any("ssh-keyscan" in n for n in r["dependency_notes"]) and any(n.startswith("ssh not") for n in r["dependency_notes"]))
        finally:
            core.depman.is_available = orig


def test_evidence_immutability():
    print("\n[evidence preservation & immutability]")
    with engagement() as base:
        r = run(ftp.ftp_enum(H, LAB.ports["ftp"]))
        before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in (base / "raw").glob("*.json")}
        fid = r["observation_ids"][0]
        evidence.update_finding(fid, verification_status="false_positive", note="test")
        run(ftp.ftp_enum(H, LAB.ports["ftp"]))
        changed = [p for p, h in before.items() if hashlib.sha256(p.read_bytes()).hexdigest() != h]
        check("raw evidence never rewritten", not changed)
        tr = evidence.load_evidence(r["evidence_refs"][0])
        check("protocol transcript preserved", tr["kind"] == "service_probe" and "basic" in tr["transcript"])
        check("all P7 observations are candidates (never auto-verified)",
              all(f["verification_status"] in ("candidate", "false_positive") for f in evidence.list_findings()))


def test_cve():
    print("\n[CVE enrichment: optional, cached, unverified]")
    sent = []
    fixture = {"totalResults": 2, "vulnerabilities": [
        {"cve": {"id": "CVE-2099-0001", "published": "2099-01-01", "descriptions": [{"lang": "en", "value": "low one"}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 3.1, "baseSeverity": "LOW"}}]},
                 "references": [{"url": "https://example.invalid/a"}]}},
        {"cve": {"id": "CVE-2099-0002", "published": "2099-01-02", "descriptions": [{"lang": "en", "value": "bad"}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                 "weaknesses": [{"description": [{"value": "CWE-787"}]}], "references": []}}]}

    def fetcher(params):
        sent.append(params)
        return fixture
    cve.FETCHER = fetcher
    try:
        with engagement(), tempfile.TemporaryDirectory() as od:
            set_config(get_config().with_overrides(output_dir=od))
            si.upsert("10.20.30.40", 22, "tcp", "open", "ssh", "OpenSSH", "8.2p1",
                      cpes=["cpe:/a:openbsd:openssh:8.2p1"], source_tool="nmap", run_id="run-src")
            off = run(cve.cve_enrich(host="10.20.30.40", port=22))
            check("offline by default: no external call, not_cached", off["status"] == "not_cached" and sent == [])
            on = run(cve.cve_enrich(host="10.20.30.40", port=22, online=True))
            check("online lookup via CPE version range", on["status"] == "ran" and on["match_basis"] == "cpe_version_range"
                  and on["confidence"] == "medium")
            check("only product/version/CPE sent (no host)", "10.20.30.40" not in json.dumps(sent))
            check("sorted by CVSS, references kept", on["cves"][0]["cve"] == "CVE-2099-0002"
                  and on["cves"][0]["advisory"].startswith("https://nvd.nist.gov/"))
            f = evidence.get_finding(on["observation_ids"][0])
            check("observation is an UNVERIFIED candidate, severity not claimed",
                  f["verification_status"] == "candidate" and f["severity"] == "unknown" and "UNVERIFIED" in f["title"])
            rec = si.find("10.20.30.40", 22)
            check("CVE refs stored on service with confidence", rec["cve_refs"][0]["confidence"] == "medium"
                  and rec["cve_refs"][0]["status"].startswith("unverified"))
            n = len(sent)
            again = run(cve.cve_enrich(host="10.20.30.40", port=22))
            check("local cache reused offline", again["source"] == "cache" and len(sent) == n)
            check("cve run correlated to originating scan", tracemod.get_event(on["run_id"])["parent_run_id"] == "run-src")
            si.upsert("10.20.30.41", 21, "tcp", "open", "ftp", None, None, source_tool="nmap")
            ins = run(cve.cve_enrich(host="10.20.30.41", port=21, online=True))
            check("no version -> insufficient_data (no guessing)", ins["status"] == "insufficient_data")
            kw = run(cve.cve_enrich(product="vsftpd", version="3.0.3", online=True))
            check("keyword fallback = low confidence", kw["match_basis"] == "keyword" and kw["confidence"] == "low")
    finally:
        cve.FETCHER = None


def test_interfaces():
    print("\n[interfaces: MCP, CLI, standalone scripts]")
    import server
    names = {t.name for t in run(server.mcp.list_tools())}
    p7 = {"smb_enum", "ftp_enum", "snmp_enum", "ssh_enum", "smtp_enum", "ldap_enum", "rdp_enum",
          "service_inventory", "cve_enrich"}
    check("all P7 tools exposed via MCP", p7 <= names, str(p7 - names))
    tmp = tempfile.mkdtemp(prefix="p7cli-")
    env = {**os.environ, "PENTEST_MCP_SESSIONS_DIR": tmp, "LDAPPW": LDAP_PASS}
    try:
        subprocess.run([sys.executable, str(REPO / "cli.py"), "session-start", "cli", H], env=env,
                       capture_output=True, timeout=60)
        c = subprocess.run([sys.executable, str(REPO / "cli.py"), "ldap-enum", H, "--port", str(LAB.ports["ldap"]),
                            "--bind-dn", LDAP_DN, "--password-env", "LDAPPW"], env=env, capture_output=True,
                           text=True, timeout=60)
        out = json.loads(c.stdout)
        check("CLI ldap-enum with --password-env", c.returncode == 0 and out["bind"]["success"], c.stderr[-200:])
        check("CLI output free of the password", LDAP_PASS not in c.stdout)
        s = subprocess.run([sys.executable, str(REPO / "scripts/services/service_inventory.py"), "list"], env=env,
                           capture_output=True, text=True, timeout=60)
        check("standalone script reads the same inventory", s.returncode == 0 and json.loads(s.stdout)["total"] >= 1)
        d = subprocess.run([sys.executable, str(REPO / "scripts/services/ftp_enum.py"), "--mode", "bugbounty",
                            "--scope", "10.0.0.0/8", H, "--port", str(LAB.ports["ftp"])], env=env,
                           capture_output=True, text=True, timeout=60)
        check("script honours --mode/--scope (denied, exit 3)", d.returncode == 3, f"rc={d.returncode}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    global LAB
    print("=" * 70)
    LAB = Lab().start()
    print(f"P7 service tests — lab ports {LAB.ports}\navailable {LAB.available}")
    print("=" * 70)
    try:
        for t in [test_units, test_scan_drives_enumeration, test_smb, test_ftp, test_snmp, test_ssh, test_smtp,
                  test_ldap, test_rdp, test_scope, test_missing_dependencies, test_evidence_immutability,
                  test_cve, test_interfaces]:
            try:
                t()
            except Exception as e:  # noqa: BLE001
                FAIL.append(t.__name__)
                import traceback
                traceback.print_exc()
                print(f"  [FAIL] {t.__name__} raised: {e!r}")
    finally:
        LAB.stop()
    print("\n" + "=" * 70)
    print(f"PASS={len(PASS)}  FAIL={len(FAIL)}  SKIP={len(SKIP)}")
    if FAIL:
        print("FAILED:", ", ".join(FAIL))
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
