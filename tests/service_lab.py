"""Controlled service labs for P7 (localhost only, unprivileged, no internet).

Real daemons (isolated configs under a short temp dir, high ports):
  * Samba smbd + samba-dcerpcd : workgroup LABGROUP, share 'public' (guest
    read-only, contains readme.txt + docs/), share 'private' (no guest)
  * OpenSSH sshd               : ed25519 + rsa host keys, password auth on,
    deliberately weak cipher (aes128-cbc) and MAC (hmac-sha1-96) enabled
  * net-snmp snmpd             : v2c community 'labro' (read-only), v3 user
    'labv3' (SHA/AES authPriv)
Protocol emulators (threads):
  * FTP   vsFTPd-like banner, AUTH TLS, anonymous + alice/S3cretFTP!, PASV/LIST
  * SMTP  Exim-like banner, EHLO (VRFY, STARTTLS, AUTH PLAIN LOGIN), STARTTLS
  * LDAP  AD-like RootDSE, StartTLS, simple bind (cn=reader / LdapPw!23),
          anonymous search of dc=lab,dc=test (userPassword present -> redaction)
  * RDP   two instances: NLA required (valid self-signed cert) and legacy
          (standard RDP security allowed, EXPIRED cert)
  * FTP on 127.0.0.2 = OUT-OF-SCOPE server (must never be contacted)
Every emulator records the commands it received (LAB.log[<service>]).
"""
from __future__ import annotations

import datetime as dt
import os
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.services import ber  # noqa: E402

FTP_USER, FTP_PASS = "alice", "S3cretFTP!"
LDAP_DN, LDAP_PASS = "cn=reader,dc=lab,dc=test", "LdapPw!23"
SNMP_COMMUNITY = "labro"
SNMP_V3 = ("labv3", "v3AuthPass!", "v3PrivPass!")


def free_port(host="127.0.0.1", udp=False) -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.bind((host, 0))
    p = s.getsockname()[1]
    s.close()
    return p


def make_cert(d: Path, cn: str, expired: bool = False) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    nb, na = (now - dt.timedelta(days=400), now - dt.timedelta(days=35)) if expired else \
        (now - dt.timedelta(days=1), now + dt.timedelta(days=365))
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(nb).not_valid_after(na)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    c, k = d / f"{cn}.crt", d / f"{cn}.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption()))
    return str(c), str(k)


def server_ctx(cert) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*cert)
    return ctx


class _TS(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass  # nmap -sV / cross-protocol probes send garbage; emulators just drop it


class Lab:
    def __init__(self):
        self.dir = Path(tempfile.mkdtemp(prefix="svl", dir="/tmp"))
        self.procs: list[subprocess.Popen] = []
        self.servers = []
        self.ports: dict = {}
        self.log: dict[str, list] = {}
        self.lock = threading.Lock()
        self.available: dict[str, bool] = {}
        self.cert = make_cert(self.dir, "lab.test")
        self.expired = make_cert(self.dir, "legacy-rdp.lab.test", expired=True)

    def rec(self, svc, item):
        with self.lock:
            self.log.setdefault(svc, []).append(item)

    def clear(self):
        with self.lock:
            self.log.clear()

    # ---------- real daemons ----------

    def _wait(self, port, udp=False, timeout=8.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if udp:
                return True
            try:
                socket.create_connection(("127.0.0.1", port), 0.3).close()
                return True
            except OSError:
                time.sleep(0.15)
        return False

    def start_sshd(self):
        sshd = shutil.which("sshd") or "/usr/bin/sshd"
        if not (Path(sshd).exists() and shutil.which("ssh-keygen")):
            self.available["ssh"] = False
            return
        d = self.dir / "ssh"
        d.mkdir()
        for t, extra in (("ed25519", []), ("rsa", ["-b", "2048"])):
            subprocess.run(["ssh-keygen", "-q", "-t", t, *extra, "-N", "", "-f", str(d / f"hk_{t}")], check=True)
        port = free_port()
        (d / "cfg").write_text(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/hk_ed25519\n"
                               f"HostKey {d}/hk_rsa\nPidFile {d}/pid\nUsePAM no\nPasswordAuthentication yes\n"
                               "KbdInteractiveAuthentication no\nStrictModes no\n"
                               "Ciphers aes128-cbc,aes256-ctr,chacha20-poly1305@openssh.com\n"
                               "MACs hmac-sha1-96,hmac-sha2-256,hmac-sha2-512-etm@openssh.com\n")
        self.procs.append(subprocess.Popen([sshd, "-D", "-e", "-f", str(d / "cfg")],
                                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                           start_new_session=True))
        self.ports["ssh"] = port
        self.available["ssh"] = self._wait(port)
        self.ssh_host_keys = {t: str(d / f"hk_{t}.pub") for t in ("ed25519", "rsa")}

    def start_snmpd(self):
        if not shutil.which("snmpd"):
            self.available["snmp"] = False
            return
        d = self.dir / "snmp"
        d.mkdir()
        u, a, p = SNMP_V3
        (d / "snmpd.conf").write_text(f"rocommunity {SNMP_COMMUNITY} 127.0.0.1\nsysLocation LabRack1\n"
                                      "sysContact lab-admin@lab.test\nsysName snmplab\n"
                                      f"createUser {u} SHA \"{a}\" AES \"{p}\"\nrouser {u} priv\n")
        port = free_port(udp=True)
        env = {**os.environ, "SNMP_PERSISTENT_DIR": str(d), "SNMPCONFPATH": str(d)}
        self.procs.append(subprocess.Popen(["snmpd", "-f", "-Lo", "-C", "-c", str(d / "snmpd.conf"),
                                            "-p", str(d / "pid"), f"udp:127.0.0.1:{port}"],
                                           env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                           start_new_session=True))
        self.ports["snmp"] = port
        time.sleep(1.2)
        self.available["snmp"] = True

    def start_smbd(self):
        for attempt in range(3):  # free_port() can race; retry on a fresh port/dir
            self._start_smbd_once(attempt)
            if self.available.get("smb") or self.available.get("smb") is False and not shutil.which("smbd"):
                return
            for p in self.procs[-2:]:
                try:
                    import signal
                    os.killpg(p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            log = self.dir / f"smb{attempt}" / "log.smbd"
            self.smb_diag = log.read_text()[-500:] if log.exists() else "no smbd log"

    def _start_smbd_once(self, attempt: int):
        smbd = shutil.which("smbd")
        dce = next((p for p in ("/usr/lib/samba/samba/samba-dcerpcd", "/usr/libexec/samba/samba-dcerpcd",
                                "/usr/lib/x86_64-linux-gnu/samba/samba-dcerpcd") if Path(p).exists()), None)
        if not smbd:
            self.available["smb"] = False
            return
        d = self.dir / f"smb{attempt}"
        for sub in ("share/docs", "priv", "lock", "state", "cache"):
            (d / sub).mkdir(parents=True)
        (d / "share" / "readme.txt").write_text("lab public share\n")
        (d / "share" / "docs" / "notes.txt").write_text("notes\n")
        port = free_port()
        import getpass
        (d / "smb.conf").write_text(f"""[global]
 workgroup = LABGROUP
 server string = Lab Samba
 netbios name = LABSMB
 smb ports = {port}
 bind interfaces only = yes
 interfaces = 127.0.0.1
 lock directory = {d}/lock
 state directory = {d}/state
 cache directory = {d}/cache
 private dir = {d}/priv
 pid directory = {d}/lock
 ncalrpc dir = {d}/lock/ncalrpc
 log file = {d}/log.%m
 map to guest = Bad User
 guest account = {getpass.getuser()}
 server min protocol = NT1
 server signing = auto
 disable spoolss = yes
 load printers = no
 restrict anonymous = 0
 rpc start on demand helpers = no
[public]
 path = {d}/share
 read only = yes
 guest ok = yes
[private]
 path = {d}/share
 guest ok = no
""")
        if dce:
            self.procs.append(subprocess.Popen([dce, "-s", str(d / "smb.conf"), "--libexec-rpcds", "-F"],
                                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                           start_new_session=True))
        self.procs.append(subprocess.Popen([smbd, "-F", "--no-process-group", "-s", str(d / "smb.conf")],
                                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                           start_new_session=True))
        self.ports["smb"] = port
        self.available["smb"] = self._wait(port, timeout=12)
        time.sleep(1.5)

    # ---------- emulators ----------

    def _serve(self, name, handler_cls, host="127.0.0.1"):
        srv = _TS((host, 0), handler_cls)
        srv.lab = self
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.servers.append(srv)
        self.ports[name] = srv.server_address[1]
        self.available[name] = True

    def start_emulators(self):
        self._serve("ftp", FTPHandler)
        self._serve("smtp", SMTPHandler)
        self._serve("ldap", LDAPHandler)
        self._serve("rdp_nla", RDPHandlerNLA)
        self._serve("rdp_legacy", RDPHandlerLegacy)
        try:
            self._serve("ftp_offscope", FTPHandler, host="127.0.0.2")
        except OSError:
            self.available["ftp_offscope"] = False

    def start(self):
        self.start_emulators()
        self.start_sshd()
        self.start_snmpd()
        self.start_smbd()
        return self

    def stop(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
        # each daemon runs in its own session/process group (sshd signals its
        # whole group on shutdown; smbd forks helpers) -> signal the group
        import signal
        for p in self.procs:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        for p in self.procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        shutil.rmtree(self.dir, ignore_errors=True)


# ================= FTP =================

class FTPHandler(socketserver.StreamRequestHandler):
    def setup(self):
        super().setup()
        self.tls = False
        self.prot_p = False
        self.user = None
        self.authed = False
        self.pasv = None

    def _send(self, line):
        self.wfile.write((line + "\r\n").encode())
        self.wfile.flush()

    def _rec(self, cmd):
        name = "ftp_offscope" if self.server.server_address[0] == "127.0.0.2" else "ftp"
        self.server.lab.rec(name, cmd)

    def handle(self):
        lab = self.server.lab
        self._send("220 (vsFTPd 3.0.3)")
        while True:
            try:
                raw = self.rfile.readline()
            except (OSError, ssl.SSLError):
                return
            if not raw:
                return
            line = raw.decode(errors="replace").strip()
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            self._rec(cmd if cmd != "PASS" else "PASS ****")
            if cmd == "USER":
                self.user = arg
                self._send("331 Please specify the password.")
            elif cmd == "PASS":
                if self.user == "anonymous" or (self.user == FTP_USER and arg == FTP_PASS):
                    self.authed = True
                    self._send("230 Login successful.")
                else:
                    self._send("530 Login incorrect.")
            elif cmd == "SYST":
                self._send("215 UNIX Type: L8")
            elif cmd == "FEAT":
                self.wfile.write(b"211-Features:\r\n AUTH TLS\r\n PASV\r\n PBSZ\r\n PROT\r\n UTF8\r\n211 End\r\n")
                self.wfile.flush()
            elif cmd == "HELP":
                self._send("214 Help OK.")
            elif cmd == "AUTH" and arg.upper() in ("TLS", "SSL"):
                self._send("234 Proceed with negotiation.")
                conn = server_ctx(lab.cert).wrap_socket(self.request, server_side=True)
                self.request = conn
                self.rfile = conn.makefile("rb")
                self.wfile = conn.makefile("wb")
                self.tls = True
            elif cmd == "PBSZ":
                self._send("200 PBSZ=0")
            elif cmd == "PROT":
                self.prot_p = arg.upper() == "P"
                self._send("200 PROT now Private.")
            elif cmd == "PWD":
                self._send('257 "/" is the current directory')
            elif cmd in ("CWD", "TYPE"):
                self._send("250 OK." if cmd == "CWD" else "200 Switching to Binary mode.")
            elif cmd == "PASV":
                ls = socket.socket()
                ls.bind((self.server.server_address[0], 0))
                ls.listen(1)
                self.pasv = ls
                p = ls.getsockname()[1]
                h = self.server.server_address[0].replace(".", ",")
                self._send(f"227 Entering Passive Mode ({h},{p >> 8},{p & 255}).")
            elif cmd in ("LIST", "NLST", "MLSD"):
                if not self.authed or not self.pasv:
                    self._send("425 Use PASV first.")
                    continue
                self._send("150 Here comes the directory listing.")
                dc, _ = self.pasv.accept()
                if self.prot_p:
                    dc = server_ctx(lab.cert).wrap_socket(dc, server_side=True)
                dc.sendall(b"-rw-r--r--    1 0        0              42 Jan 01 12:00 welcome.txt\r\n"
                           b"drwxr-xr-x    2 0        0            4096 Jan 01 12:00 pub\r\n")
                dc.close()
                self.pasv.close()
                self.pasv = None
                self._send("226 Directory send OK.")
            elif cmd == "QUIT":
                self._send("221 Goodbye.")
                return
            else:
                self._send("502 Command not implemented.")


# ================= SMTP =================

class SMTPHandler(socketserver.StreamRequestHandler):
    def _send(self, data: str):
        self.wfile.write(data.encode())
        self.wfile.flush()

    def handle(self):
        lab = self.server.lab
        tls = False
        self._send("220 mail.lab.test ESMTP Exim 4.94.2 Ubuntu\r\n")
        while True:
            try:
                raw = self.rfile.readline()
            except (OSError, ssl.SSLError):
                return
            if not raw:
                return
            line = raw.decode(errors="replace").strip()
            cmd = line.split(" ")[0].upper()
            lab.rec("smtp", cmd)
            if cmd in ("EHLO", "HELO"):
                if tls:
                    self._send("250-mail.lab.test Hello\r\n250-SIZE 52428800\r\n250-AUTH PLAIN LOGIN CRAM-MD5\r\n"
                               "250 8BITMIME\r\n")
                else:
                    self._send("250-mail.lab.test Hello\r\n250-SIZE 52428800\r\n250-VRFY\r\n250-STARTTLS\r\n"
                               "250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n")
            elif cmd == "STARTTLS" and not tls:
                self._send("220 TLS go ahead\r\n")
                conn = server_ctx(lab.cert).wrap_socket(self.request, server_side=True)
                self.request = conn
                self.rfile = conn.makefile("rb")
                self.wfile = conn.makefile("wb")
                tls = True
            elif cmd == "QUIT":
                self._send("221 bye\r\n")
                return
            else:
                self._send("500 unrecognized command\r\n")


# ================= LDAP =================

ROOTDSE = {"namingContexts": ["DC=lab,DC=test", "CN=Configuration,DC=lab,DC=test"],
           "defaultNamingContext": ["DC=lab,DC=test"], "rootDomainNamingContext": ["DC=lab,DC=test"],
           "dnsHostName": ["dc01.lab.test"], "serverName": ["CN=DC01,CN=Servers,DC=lab,DC=test"],
           "ldapServiceName": ["lab.test:dc01$@LAB.TEST"], "supportedLDAPVersion": ["3", "2"],
           "supportedSASLMechanisms": ["GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5"],
           "supportedExtension": ["1.3.6.1.4.1.1466.20037", "1.3.6.1.4.1.4203.1.11.3"],
           "domainFunctionality": ["7"], "forestFunctionality": ["7"], "domainControllerFunctionality": ["7"],
           "isGlobalCatalogReady": ["TRUE"]}
DIRECTORY = [("CN=alice,CN=Users,DC=lab,DC=test", {"objectClass": ["user"], "sAMAccountName": ["alice"],
                                                  "userPassword": ["AlicePlain#1"]}),
             ("CN=bob,CN=Users,DC=lab,DC=test", {"objectClass": ["user"], "sAMAccountName": ["bob"]})]


def _entry(mid, dn, attrs):
    al = b"".join(ber.seq(ber.enc_str(k), ber.seq(*[ber.enc_str(v) for v in vals], tag=0x31))
                  for k, vals in attrs.items())
    return ber.msg(mid, ber.tlv(0x64, ber.enc_str(dn) + ber.seq(al)))


def _result(mid, tag, code, diag=""):
    return ber.msg(mid, ber.tlv(tag, ber.enc_int(code, 0x0A) + ber.enc_str("") + ber.enc_str(diag)))


class LDAPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        lab = self.server.lab
        sock = self.request
        bound_dn = ""
        while True:
            try:
                raw = ber.read_message(sock)
            except (OSError, ssl.SSLError):
                return
            if not raw:
                return
            _t, body, _ = ber.decode(raw)
            parts = ber.children(body)
            mid = ber.dec_int(parts[0][1])
            op, val = parts[1]
            if op == 0x60:
                ch = ber.children(val)
                dn, pw = ch[1][1].decode(), ch[2][1].decode()
                lab.rec("ldap", f"BIND {dn or '<anonymous>'}")
                ok = (dn == "" and pw == "") or (dn == LDAP_DN and pw == LDAP_PASS)
                bound_dn = dn if ok else bound_dn
                sock.sendall(_result(mid, 0x61, 0 if ok else 49, "" if ok else "invalid credentials"))
            elif op == 0x63:
                ch = ber.children(val)
                base, scope = ch[0][1].decode(), ber.dec_int(ch[1][1])
                lab.rec("ldap", f"SEARCH base={base!r} scope={scope}")
                if base == "" and scope == 0:
                    sock.sendall(_entry(mid, "", ROOTDSE))
                elif base.lower() == "dc=lab,dc=test" and scope in (1, 2):
                    for dn, attrs in DIRECTORY:
                        sock.sendall(_entry(mid, dn, attrs))
                sock.sendall(_result(mid, 0x65, 0))
            elif op == 0x77:
                lab.rec("ldap", "STARTTLS")
                sock.sendall(_result(mid, 0x78, 0))
                sock = server_ctx(lab.cert).wrap_socket(sock, server_side=True)
            elif op == 0x42:
                lab.rec("ldap", "UNBIND")
                return
            else:
                lab.rec("ldap", f"OP {op:#x}")
                return


# ================= RDP =================

class _RDPBase(socketserver.BaseRequestHandler):
    nla_required = True
    standard_allowed = False
    cert_attr = "cert"

    def handle(self):
        lab = self.server.lab
        data = self.request.recv(1024)
        if len(data) < 11 or data[0] != 3:
            return
        req = struct.unpack("<I", data[-4:])[0] if len(data) >= 19 else 0
        lab.rec(self.name, f"CR requested={req}")
        if req & 0x0A:                               # HYBRID / HYBRID_EX
            neg = struct.pack("<BBHI", 0x02, 0x01 | 0x08, 8, 2)
            sel = 2
        elif req & 0x01 and not self.nla_required:   # TLS only
            neg = struct.pack("<BBHI", 0x02, 0x01, 8, 1)
            sel = 1
        elif req == 0 and self.standard_allowed:     # legacy standard RDP security
            neg = struct.pack("<BBHI", 0x02, 0x00, 8, 0)
            sel = 0
        else:
            neg = struct.pack("<BBHI", 0x03, 0x00, 8, 5 if self.nla_required else 1)
            sel = None
        body = bytes([0xD0, 0, 0, 0x12, 0x34, 0]) + neg
        x224 = bytes([len(body)]) + body
        self.request.sendall(struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224)
        if sel in (1, 2):
            try:
                t = server_ctx(getattr(lab, self.cert_attr)).wrap_socket(self.request, server_side=True)
                t.recv(1)
            except (ssl.SSLError, OSError):
                pass


class RDPHandlerNLA(_RDPBase):
    name = "rdp_nla"


class RDPHandlerLegacy(_RDPBase):
    name = "rdp_legacy"
    nla_required = False
    standard_allowed = True
    cert_attr = "expired"


if __name__ == "__main__":
    lab = Lab().start()
    print("ports:", lab.ports, "available:", lab.available, "dir:", lab.dir)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        lab.stop()
