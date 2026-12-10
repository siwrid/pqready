"""Work out which algorithm a PEM key or certificate file holds.

Headers like "BEGIN RSA PRIVATE KEY" say it directly (source.py handles those). The
generic ones ("BEGIN PRIVATE KEY", "BEGIN PUBLIC KEY", "BEGIN CERTIFICATE") don't, so we
decode them and read the algorithm OID. OpenSSH keys keep the key type in plain text,
even when the key itself is encrypted.
"""
from __future__ import annotations

import base64
import binascii
import re

from ..algorithms import get
from ..models import Finding
from .tls import KEY_OIDS, WEAK_SIG_OIDS, _children, _der, _oid, parse_certificate

OIDS = {**KEY_OIDS,
        "1.3.101.110": "X25519", "1.3.101.111": "X448",
        "2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
        "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
        "1.2.840.10040.4.1": "DSA", "1.2.840.113549.1.3.1": "DH", "1.2.840.10046.2.1": "DH"}
OPENSSH_TYPES = [(b"ssh-ed25519", "Ed25519"), (b"ecdsa-sha2-", "ECDSA"), (b"ssh-rsa", "RSA"), (b"ssh-dss", "DSA")]
BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)
HANDLED_BY_HEADER = {"RSA PRIVATE KEY", "RSA PUBLIC KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"}


def _rsa_bits(der: bytes, seq_start: int, skip: int = 0) -> int:
    """Bit length of the modulus: the INTEGER at position `skip` in the SEQUENCE at seq_start."""
    seq = _der(der, seq_start)
    modulus = _children(der, seq[1], seq[2])[skip]
    return int.from_bytes(der[modulus[1]:modulus[2]], "big").bit_length()


def _key(der: bytes, kind: str) -> tuple[str, str]:
    """Return (algorithm, detail) for a PUBLIC KEY (SPKI) or PRIVATE KEY (PKCS#8) block."""
    _, cs, ce = _der(der, 0)
    parts = _children(der, cs, ce)
    alg_seq, body = (parts[0], parts[1]) if kind == "PUBLIC KEY" else (parts[1], parts[2])
    oid_el = _children(der, alg_seq[1], alg_seq[2])[0]
    oid = _oid(der[oid_el[1]:oid_el[2]])
    name = OIDS.get(oid, "")
    if name == "RSA":
        bits = _rsa_bits(der, body[1] + 1) if kind == "PUBLIC KEY" else _rsa_bits(der, body[1], skip=1)
        return ("RSA-1024" if bits < 2048 else "RSA"), f"RSA-{bits}"
    return name, oid


def scan_text(text: str, display: str) -> list[Finding]:
    out: list[Finding] = []
    for m in BLOCK.finditer(text):
        kind, line = m.group(1), text.count("\n", 0, m.start()) + 1
        if kind in HANDLED_BY_HEADER:
            continue
        body = "".join(l for l in m.group(2).split() if ":" not in l)   # drop "Proc-Type:" style headers
        try:
            der = base64.b64decode(body, validate=True)
        except (binascii.Error, ValueError):
            continue
        found: list[tuple[str, str, str]] = []                          # (algorithm, context, evidence)
        try:
            if kind == "CERTIFICATE":
                cert = parse_certificate(der)
                key = cert["key"]
                if key == "RSA":
                    key = "RSA-1024" if cert.get("bits", 2048) < 2048 else "RSA-SIGN"
                found.append((key, "certificate public key", cert["detail"] or key))
                if (weak := WEAK_SIG_OIDS.get(cert["sig_oid"])):
                    found.append((weak, "certificate signature hash", f"signature OID {cert['sig_oid']}"))
            elif kind in ("PUBLIC KEY", "PRIVATE KEY"):
                key, detail = _key(der, kind)
                found.append((key, f"{kind.lower()} file", detail))
            elif kind == "OPENSSH PRIVATE KEY":
                key = next((alg for marker, alg in OPENSSH_TYPES if marker in der), "")
                found.append((key, "OpenSSH private key file", key))
        except Exception:       # a broken or hostile key file must never stop the scan
            continue
        for alg, context, evidence in found:
            if alg in ("RSA", "RSA-SIGN", "RSA-1024", "ECDSA", "Ed25519", "Ed448", "X25519", "X448", "DSA", "DH",
                       "SHA-1", "MD5") or alg.startswith(("ML-KEM", "ML-DSA")):
                out.append(Finding(get(alg), "source", display, line,
                                   evidence=f"-----BEGIN {kind}----- ({evidence})", context=context))
    return out
