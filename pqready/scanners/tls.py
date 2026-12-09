"""Check a TLS server: cipher, certificate, and whether it supports post-quantum key exchange.

For the PQ check we send a TLS 1.3 ClientHello that offers one group and no key share.
If the server supports that group it has to reply with a HelloRetryRequest for it
(RFC 8446, 4.1.4). If not, it closes the connection. One connection per group.
"""
from __future__ import annotations

import os
import socket
import ssl
import struct

from ..algorithms import get
from ..models import Finding

# IANA TLS Supported Groups registry
PQ_GROUPS = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x0201: "ML-KEM-768",
    0x0202: "ML-KEM-1024",
}
X25519, SECP256R1 = 0x001D, 0x0017

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
            0x0807, 0x0808, 0x0904, 0x0905, 0x0906]  # last three: ML-DSA-44/65/87


# --------------------------------------------------------------------------- probe

def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def _is_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return True
    except OSError:
        return False


def build_client_hello(host: str, group: int) -> bytes:
    exts = b""
    if host and not _is_ip(host):
        name = host.encode("idna")
        entry = struct.pack("!BH", 0, len(name)) + name
        exts += _ext(0x0000, struct.pack("!H", len(entry)) + entry)
    exts += _ext(0x002B, b"\x02\x03\x04")                                  # supported_versions: TLS 1.3
    exts += _ext(0x000A, struct.pack("!HH", 2, group))                     # supported_groups: one group
    exts += _ext(0x000D, struct.pack("!H", 2 * len(SIG_ALGS)) + b"".join(struct.pack("!H", s) for s in SIG_ALGS))
    exts += _ext(0x0033, b"\x00\x00")                                      # key_share: empty -> forces HRR
    exts += _ext(0x002D, b"\x01\x01")                                      # psk_key_exchange_modes
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def parse_server_hello(record: bytes) -> int | None:
    """Return the group a ServerHello/HelloRetryRequest selected, or None if the server refused."""
    if len(record) < 5 or record[0] != 0x16:
        return None                                    # alert or garbage: group not supported
    d = record[5:]
    if len(d) < 4 or d[0] != 0x02:
        return None
    p = 4 + 2                                          # handshake header, legacy_version
    p += 32                                            # random (HRR_RANDOM for a retry)
    p += 1 + d[p]                                      # session id
    p += 2 + 1                                         # cipher suite, compression
    if p + 2 > len(d):
        return None
    end = p + 2 + struct.unpack_from("!H", d, p)[0]
    p += 2
    group, version = None, None
    while p + 4 <= min(end, len(d)):
        etype, elen = struct.unpack_from("!HH", d, p)
        data = d[p + 4:p + 4 + elen]
        if etype == 0x0033 and len(data) >= 2:
            group = struct.unpack_from("!H", data)[0]
        elif etype == 0x002B and len(data) >= 2:
            version = struct.unpack_from("!H", data)[0]
        p += 4 + elen
    return group if version == 0x0304 else None


def _recv_record(sock: socket.socket) -> bytes:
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


# --------------------------------------------------------------------------- certificate

def _der(buf: bytes, i: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_end) for the DER element at i."""
    tag, ln = buf[i], buf[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, i, i + ln


def _children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, i = [], start
    while i < end:
        el = _der(buf, i)
        out.append(el)
        i = el[2]
    return out


def _oid(b: bytes) -> str:
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for byte in b[1:]:
        v = (v << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA",
    "1.2.840.10045.2.1": "ECDSA", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
CURVES = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521"}
WEAK_SIG_OIDS = {"1.2.840.113549.1.1.5": "SHA-1", "1.2.840.10045.4.1": "SHA-1",
                 "1.2.840.113549.1.1.4": "MD5"}


def parse_certificate(der: bytes) -> dict:
    """Minimal X.509 reader: key algorithm, key size / curve, signature algorithm OID."""
    _, cs, ce = _der(der, 0)
    tbs, sig_alg, _ = _children(der, cs, ce)
    fields = _children(der, tbs[1], tbs[2])
    if fields[0][0] == 0xA0:                       # explicit version tag
        fields = fields[1:]
    spki = fields[5]
    alg_seq, bitstr = _children(der, spki[1], spki[2])
    alg_parts = _children(der, alg_seq[1], alg_seq[2])
    key_oid = _oid(der[alg_parts[0][1]:alg_parts[0][2]])
    info = {"key": KEY_OIDS.get(key_oid, key_oid), "detail": ""}
    if info["key"] == "RSA":
        seq = _der(der, bitstr[1] + 1)             # skip unused-bits byte
        modulus = _children(der, seq[1], seq[2])[0]
        bits = int.from_bytes(der[modulus[1]:modulus[2]], "big").bit_length()
        info["bits"] = bits
        info["detail"] = f"RSA-{bits}"
    elif info["key"] == "ECDSA" and len(alg_parts) > 1 and alg_parts[1][0] == 0x06:
        info["detail"] = CURVES.get(_oid(der[alg_parts[1][1]:alg_parts[1][2]]), "unknown curve")
    sig_oid_el = _children(der, sig_alg[1], sig_alg[2])[0]
    info["sig_oid"] = _oid(der[sig_oid_el[1]:sig_oid_el[2]])
    return info


# --------------------------------------------------------------------------- scan

def _cipher_alg(name: str) -> str | None:
    n = name.upper()
    for needle, alg in (("CHACHA20", "ChaCha20"), ("AES_256", "AES-256"), ("AES256", "AES-256"),
                        ("AES_128", "AES-128"), ("AES128", "AES-128"), ("3DES", "3DES"),
                        ("DES-CBC3", "3DES"), ("RC4", "RC4")):
        if needle in n:
            return alg
    return None


def handshake_info(host: str, port: int, timeout: float) -> dict:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # inventory, not trust: we want to see every server
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=None if _is_ip(host) else host) as s:
            return {"version": s.version(), "cipher": s.cipher()[0],
                    "cert": s.getpeercert(binary_form=True)}


def scan(host: str, port: int = 443, timeout: float = 5.0) -> list[Finding]:
    loc = f"{host}:{port}"
    info = handshake_info(host, port, timeout)
    out: list[Finding] = []
    ev = f"{info['version']} {info['cipher']}"

    # Key exchange
    pq = [name for gid, name in PQ_GROUPS.items() if probe_group(host, port, gid, timeout)]
    if pq:
        out.append(Finding(get(pq[0]),
                           "tls", loc, evidence=f"server accepts {', '.join(pq)}",
                           context="key exchange (post-quantum hybrid supported)"))
    else:
        cipher = info["cipher"].upper()
        if info["version"] == "TLSv1.3":
            alg = "X25519" if probe_group(host, port, X25519, timeout) else "ECDH"
        elif cipher.startswith(("ECDHE", "TLS_ECDHE")):
            alg = "ECDH"
        elif cipher.startswith(("DHE", "TLS_DHE", "EDH")):
            alg = "DH"
        else:
            alg = "RSA"   # static RSA key transport: no forward secrecy at all
        out.append(Finding(get(alg), "tls", loc,
                           evidence=f"{ev}; no ML-KEM group accepted ({', '.join(PQ_GROUPS.values())})",
                           context="key exchange (classical only)"))

    # Bulk cipher
    if (c := _cipher_alg(info["cipher"])):
        out.append(Finding(get(c), "tls", loc, evidence=ev, context="session cipher"))

    # Certificate
    if info["cert"]:
        try:
            cert = parse_certificate(info["cert"])
        except (IndexError, ValueError):
            cert = None
        if cert:
            key = cert["key"]
            if key == "RSA":
                key = "RSA-1024" if cert.get("bits", 2048) < 2048 else "RSA-SIGN"
            if key in ("RSA-SIGN", "RSA-1024", "ECDSA", "Ed25519", "Ed448") or key.startswith("ML-DSA"):
                out.append(Finding(get(key), "tls", loc, evidence=cert["detail"] or key,
                                   context="certificate public key (leaf)"))
            if (weak := WEAK_SIG_OIDS.get(cert["sig_oid"])):
                out.append(Finding(get(weak), "tls", loc, evidence=f"signature OID {cert['sig_oid']}",
                                   context="certificate signature hash"))
    return out
