"""Minimal BER codec + LDAPv3 message helpers (RFC 4511), stdlib only.

Covers exactly what read-only enumeration needs: simple Bind, Search
(base/one/sub, present/equality/substring/and/or/not filters), StartTLS
extended operation, Unbind — and decoding of the corresponding responses.
Also used by the controlled LDAP test lab.
"""
from __future__ import annotations

import re
import socket
from typing import Optional

# ---- BER primitives ----


def enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + enc_len(len(content)) + content


def enc_int(v: int, tag: int = 0x02) -> bytes:
    n = max(1, (v.bit_length() + 8) // 8)
    return tlv(tag, v.to_bytes(n, "big", signed=True))


def enc_str(s, tag: int = 0x04) -> bytes:
    return tlv(tag, s.encode() if isinstance(s, str) else bytes(s))


def enc_bool(b: bool) -> bytes:
    return tlv(0x01, b"\xff" if b else b"\x00")


def seq(*items: bytes, tag: int = 0x30) -> bytes:
    return tlv(tag, b"".join(items))


def decode(buf: bytes, off: int = 0) -> tuple[int, bytes, int]:
    """Return (tag, value, next_offset)."""
    tag = buf[off]
    ln = buf[off + 1]
    off += 2
    if ln & 0x80:
        nb = ln & 0x7F
        ln = int.from_bytes(buf[off:off + nb], "big")
        off += nb
    return tag, buf[off:off + ln], off + ln


def children(value: bytes) -> list[tuple[int, bytes]]:
    out, off = [], 0
    while off < len(value):
        tag, v, off = decode(value, off)
        out.append((tag, v))
    return out


def dec_int(v: bytes) -> int:
    return int.from_bytes(v, "big", signed=True) if v else 0


def read_message(sock) -> Optional[bytes]:
    """Read one complete BER TLV from a socket (or SSL socket)."""
    head = _recv_exact(sock, 2)
    if not head:
        return None
    ln = head[1]
    extra = b""
    if ln & 0x80:
        nb = ln & 0x7F
        extra = _recv_exact(sock, nb)
        ln = int.from_bytes(extra, "big")
    body = _recv_exact(sock, ln)
    return head + extra + body


def _recv_exact(sock, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return data
        data += chunk
    return data


# ---- LDAP filters (RFC 4515 subset) ----


def _split_filters(s: str) -> list[str]:
    out, depth, start = [], 0, None
    for i, ch in enumerate(s):
        if ch == "(":
            if depth == 0:
                start = i
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                out.append(s[start:i + 1])
    return out


def enc_filter(f: str) -> bytes:
    f = f.strip()
    if not (f.startswith("(") and f.endswith(")")):
        f = f"({f})"
    inner = f[1:-1]
    if inner[:1] in "&|":
        return tlv(0xA0 if inner[0] == "&" else 0xA1, b"".join(enc_filter(x) for x in _split_filters(inner[1:])))
    if inner[:1] == "!":
        return tlv(0xA2, enc_filter(inner[1:]))
    m = re.match(r"^([\w.\-;]+)(>=|<=|~=|=)(.*)$", inner)
    if not m:
        raise ValueError(f"unsupported LDAP filter: {f}")
    attr, op, val = m.groups()
    if op == "=" and val == "*":
        return enc_str(attr, 0x87)
    if op == "=" and "*" in val:
        parts = val.split("*")
        subs = []
        if parts[0]:
            subs.append(enc_str(parts[0], 0x80))
        for p in parts[1:-1]:
            if p:
                subs.append(enc_str(p, 0x81))
        if parts[-1]:
            subs.append(enc_str(parts[-1], 0x82))
        return tlv(0xA4, enc_str(attr) + seq(*subs))
    tag = {"=": 0xA3, ">=": 0xA5, "<=": 0xA6, "~=": 0xA8}[op]
    return tlv(tag, enc_str(attr) + enc_str(val))


# ---- LDAP requests ----


def msg(mid: int, op: bytes) -> bytes:
    return seq(enc_int(mid), op)


def bind_request(mid: int, dn: str = "", password: str = "") -> bytes:
    return msg(mid, tlv(0x60, enc_int(3) + enc_str(dn) + enc_str(password, 0x80)))


def search_request(mid: int, base: str, scope: int = 0, flt: str = "(objectClass=*)",
                   attrs: Optional[list[str]] = None, size_limit: int = 0, time_limit: int = 10) -> bytes:
    body = (enc_str(base) + enc_int(scope, 0x0A) + enc_int(0, 0x0A) + enc_int(size_limit) +
            enc_int(time_limit) + enc_bool(False) + enc_filter(flt) +
            seq(*[enc_str(a) for a in (attrs or [])]))
    return msg(mid, tlv(0x63, body))


def starttls_request(mid: int) -> bytes:
    return msg(mid, tlv(0x77, enc_str("1.3.6.1.4.1.1466.20037", 0x80)))


def unbind_request(mid: int) -> bytes:
    return msg(mid, tlv(0x42, b""))


# ---- LDAP response parsing ----

RESULT_CODES = {0: "success", 1: "operationsError", 2: "protocolError", 4: "sizeLimitExceeded",
                7: "authMethodNotSupported", 8: "strongerAuthRequired", 13: "confidentialityRequired",
                32: "noSuchObject", 34: "invalidDNSyntax", 48: "inappropriateAuthentication",
                49: "invalidCredentials", 50: "insufficientAccessRights", 53: "unwillingToPerform"}


def parse_message(raw: bytes) -> dict:
    _t, body, _ = decode(raw)
    parts = children(body)
    mid = dec_int(parts[0][1])
    op_tag, op_val = parts[1]
    out = {"id": mid, "op": op_tag}
    if op_tag == 0x64:  # SearchResultEntry
        ch = children(op_val)
        attrs = {}
        for _tag, a in children(ch[1][1]):
            ac = children(a)
            name = ac[0][1].decode(errors="replace")
            vals = [v for _t2, v in children(ac[1][1])] if len(ac) > 1 else []
            attrs[name] = vals
        out.update({"type": "entry", "dn": ch[0][1].decode(errors="replace"), "attributes": attrs})
    elif op_tag in (0x61, 0x65, 0x78):  # Bind/SearchDone/Extended response
        ch = children(op_val)
        code = dec_int(ch[0][1])
        out.update({"type": {0x61: "bind", 0x65: "done", 0x78: "extended"}[op_tag], "code": code,
                    "code_name": RESULT_CODES.get(code, str(code)),
                    "matched_dn": ch[1][1].decode(errors="replace") if len(ch) > 1 else "",
                    "message": ch[2][1].decode(errors="replace") if len(ch) > 2 else ""})
    elif op_tag == 0x73:
        out["type"] = "reference"
    else:
        out["type"] = f"op_{op_tag:#x}"
    return out


def value_text(v: bytes) -> str:
    try:
        s = v.decode("utf-8")
        if all(ch.isprintable() or ch in "\t\r\n" for ch in s):
            return s
    except UnicodeDecodeError:
        pass
    return "hex:" + v.hex()


class LDAPClient:
    """Tiny synchronous LDAP client over a (TLS-)socket."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.mid = 0

    def _next(self) -> int:
        self.mid += 1
        return self.mid

    def bind(self, dn: str = "", password: str = "") -> dict:
        self.sock.sendall(bind_request(self._next(), dn, password))
        return parse_message(read_message(self.sock))

    def starttls(self) -> dict:
        self.sock.sendall(starttls_request(self._next()))
        return parse_message(read_message(self.sock))

    def search(self, base: str, scope: int = 0, flt: str = "(objectClass=*)", attrs=None,
               size_limit: int = 0, max_entries: int = 1000) -> dict:
        self.sock.sendall(search_request(self._next(), base, scope, flt, attrs, size_limit))
        entries, done = [], None
        while True:
            raw = read_message(self.sock)
            if not raw:
                break
            m = parse_message(raw)
            if m["type"] == "entry":
                if len(entries) < max_entries:
                    entries.append(m)
            elif m["type"] == "done":
                done = m
                break
        return {"entries": entries, "done": done}

    def unbind(self) -> None:
        try:
            self.sock.sendall(unbind_request(self._next()))
        except OSError:
            pass
