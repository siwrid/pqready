"""Check if a TLS server supports post-quantum key exchange.

The trick: in TLS 1.3 the client lists the key exchange groups it supports and usually sends
a key for one of them. If we offer exactly one group and send NO key, a server that supports
that group has to answer with a HelloRetryRequest asking for a key for it (RFC 8446, 4.1.4).
A server that doesn't support it just closes the connection.

So one small hand-built ClientHello per group tells us the answer, and we never have to
implement ML-KEM ourselves.
"""
from __future__ import annotations

import os
import socket
import struct

from ..algorithms import get
from ..models import Finding

# Group ids from the IANA "TLS Supported Groups" registry
PQ_GROUPS = {
    0x11EC: "X25519MLKEM768",       # what Chrome, Firefox and Cloudflare use
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x0201: "ML-KEM-768",           # pure ML-KEM, no classical part
    0x0202: "ML-KEM-1024",
}
X25519 = 0x001D

# Signature algorithms we say we accept, so the server doesn't reject us for that reason
SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808]


def _ext(ext_type: int, data: bytes) -> bytes:
    """A TLS extension: 2 bytes type, 2 bytes length, then the data."""
    return struct.pack("!HH", ext_type, len(data)) + data


def _is_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return True
    except OSError:
        return False


def build_client_hello(host: str, group: int) -> bytes:
    exts = b""
    if host and not _is_ip(host):                                         # server_name (SNI)
        name = host.encode("idna")
        entry = struct.pack("!BH", 0, len(name)) + name
        exts += _ext(0x0000, struct.pack("!H", len(entry)) + entry)
    exts += _ext(0x002B, b"\x02\x03\x04")                                 # supported_versions: TLS 1.3 only
    exts += _ext(0x000A, struct.pack("!HH", 2, group))                    # supported_groups: just one
    exts += _ext(0x000D, struct.pack("!H", 2 * len(SIG_ALGS)) + b"".join(struct.pack("!H", s) for s in SIG_ALGS))
    exts += _ext(0x0033, b"\x00\x00")                                     # key_share: empty, this forces the retry
    exts += _ext(0x002D, b"\x01\x01")                                     # psk_key_exchange_modes (required in 1.3)
    body = (b"\x03\x03" + os.urandom(32)                                  # legacy version, random
            + b"\x20" + os.urandom(32)                                    # session id
            + b"\x00\x06\x13\x01\x13\x02\x13\x03"                         # the three TLS 1.3 cipher suites
            + b"\x01\x00"                                                 # no compression
            + struct.pack("!H", len(exts)) + exts)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body             # type 1 = ClientHello
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake  # record type 22 = handshake


def parse_server_hello(record: bytes) -> int | None:
    """Return the group the server picked, or None if it refused (alert, or not TLS 1.3)."""
    if len(record) < 5 or record[0] != 0x16:
        return None
    d = record[5:]
    if len(d) < 4 or d[0] != 0x02:                    # type 2 = ServerHello (a retry is also a ServerHello)
        return None
    p = 4 + 2 + 32                                    # handshake header, version, random
    p += 1 + d[p]                                     # session id
    p += 2 + 1                                        # cipher suite, compression
    if p + 2 > len(d):
        return None
    end = p + 2 + struct.unpack_from("!H", d, p)[0]
    p += 2
    group = version = None
    while p + 4 <= min(end, len(d)):                  # walk the extensions
        etype, elen = struct.unpack_from("!HH", d, p)
        data = d[p + 4:p + 4 + elen]
        if etype == 0x0033 and len(data) >= 2:        # key_share: the group the server wants
            group = struct.unpack_from("!H", data)[0]
        elif etype == 0x002B and len(data) >= 2:      # supported_versions
            version = struct.unpack_from("!H", data)[0]
        p += 4 + elen
    return group if version == 0x0304 else None


def _recv_record(sock: socket.socket) -> bytes:
    """Read one TLS record: 5 byte header, then as many bytes as it says."""
    buf = b""
    while len(buf) < 5:
        chunk = sock.recv(5 - len(buf))
        if not chunk:
            return buf
        buf += chunk
    need = 5 + struct.unpack_from("!H", buf, 3)[0]
    while len(buf) < need:
        chunk = sock.recv(need - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def probe_group(host: str, port: int, group: int, timeout: float = 5.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(build_client_hello(host, group))
            return parse_server_hello(_recv_record(s)) == group
    except OSError:
        return False


def scan(host: str, port: int = 443, timeout: float = 5.0) -> list[Finding]:
    loc = f"{host}:{port}"
    pq = [name for gid, name in PQ_GROUPS.items() if probe_group(host, port, gid, timeout)]
    if pq:
        return [Finding(get(pq[0]), "tls", loc, evidence=f"server accepts {', '.join(pq)}",
                        context="key exchange (post-quantum)")]
    if probe_group(host, port, X25519, timeout):
        return [Finding(get("X25519"), "tls", loc, evidence="TLS 1.3 with X25519, no ML-KEM group accepted",
                        context="key exchange (classical only)")]
    if not probe_group(host, port, 0x0017, timeout):  # secp256r1: if even this fails, probably no TLS 1.3
        raise ConnectionError("no TLS 1.3 key exchange accepted (TLS 1.2 only, or not a TLS server)")
    return [Finding(get("ECDH"), "tls", loc, evidence="TLS 1.3 with P-256, no ML-KEM group accepted",
                    context="key exchange (classical only)")]
