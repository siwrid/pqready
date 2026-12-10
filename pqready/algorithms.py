"""Known algorithms and how quantum computers affect them.

quantum: "broken" (Shor breaks it), "weakened" (Grover halves the key strength), "safe"
classical: "broken" if it's already insecure today (MD5, SHA-1, DES, RC4)
use: tells risk.py whether harvest-now-decrypt-later applies
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Algorithm:
    name: str
    primitive: str          # CycloneDX 1.6 primitive enum
    use: str
    quantum: str
    classical: str = "ok"
    classical_bits: int = 0  # classical security level in bits
    nist_level: int = 0      # NIST PQ security level (0 = not quantum safe)
    replacement: str = ""


_A = Algorithm
CATALOGUE: dict[str, Algorithm] = {a.name: a for a in [
    # Public key: broken by Shor
    _A("RSA", "pke", "encryption", "broken", classical_bits=112,
       replacement="ML-KEM-768 (FIPS 203) for key transport; ML-DSA-65 (FIPS 204) for signatures"),
    _A("RSA-1024", "pke", "encryption", "broken", "broken", 80,
       replacement="ML-KEM-768 / ML-DSA-65; RSA-1024 is already below current minimums"),
    _A("RSA-SIGN", "signature", "signature", "broken", classical_bits=112,
       replacement="ML-DSA-65 (FIPS 204) or a hybrid ML-DSA + ECDSA/RSA composite"),
    _A("DSA", "signature", "signature", "broken", "broken", 80,
       replacement="ML-DSA-65 (FIPS 204); DSA is withdrawn in FIPS 186-5"),
    _A("ECDSA", "signature", "signature", "broken", classical_bits=128,
       replacement="ML-DSA-65 (FIPS 204), or hybrid ECDSA + ML-DSA during transition"),
    _A("Ed25519", "signature", "signature", "broken", classical_bits=128,
       replacement="ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for long-lived roots"),
    _A("Ed448", "signature", "signature", "broken", classical_bits=224,
       replacement="ML-DSA-87 (FIPS 204) or SLH-DSA (FIPS 205)"),
    _A("ECDH", "key-agree", "key-establishment", "broken", classical_bits=128,
       replacement="Hybrid X25519MLKEM768 / SecP256r1MLKEM768 key exchange"),
    _A("X25519", "key-agree", "key-establishment", "broken", classical_bits=128,
       replacement="Hybrid X25519MLKEM768 key exchange"),
    _A("X448", "key-agree", "key-establishment", "broken", classical_bits=224,
       replacement="Hybrid key exchange with ML-KEM-1024"),
    _A("DH", "key-agree", "key-establishment", "broken", classical_bits=112,
       replacement="Hybrid X25519MLKEM768 key exchange"),
    # Symmetric / hash: Grover only
    _A("AES-128", "block-cipher", "symmetric", "weakened", classical_bits=128,
       replacement="AES-256"),
    _A("AES-256", "block-cipher", "symmetric", "safe", classical_bits=256, nist_level=5),
    _A("AES", "block-cipher", "symmetric", "weakened", classical_bits=128,
       replacement="AES-256 (key size not determinable statically; verify)"),
    _A("ChaCha20", "stream-cipher", "symmetric", "safe", classical_bits=256, nist_level=5),
    _A("3DES", "block-cipher", "symmetric", "weakened", "broken", 112,
       replacement="AES-256-GCM; 3DES is disallowed by NIST SP 800-131A after 2023"),
    _A("DES", "block-cipher", "symmetric", "broken", "broken", 56, replacement="AES-256-GCM"),
    _A("RC4", "stream-cipher", "symmetric", "broken", "broken", 0,
       replacement="AES-256-GCM or ChaCha20-Poly1305"),
    _A("ECB", "block-cipher", "symmetric", "weakened", "broken", 0,
       replacement="An authenticated mode: GCM or ChaCha20-Poly1305"),
    _A("MD5", "hash", "hash", "broken", "broken", 0, replacement="SHA-256 or SHA3-256"),
    _A("SHA-1", "hash", "hash", "broken", "broken", 63, replacement="SHA-256 or SHA3-256"),
    _A("SHA-256", "hash", "hash", "safe", classical_bits=128, nist_level=2),
    _A("SHA-384", "hash", "hash", "safe", classical_bits=192, nist_level=4),
    _A("SHA-512", "hash", "hash", "safe", classical_bits=256, nist_level=5),
    _A("SHA3-256", "hash", "hash", "safe", classical_bits=128, nist_level=2),
    _A("HMAC-SHA256", "mac", "mac", "safe", classical_bits=256, nist_level=2),
    # Post-quantum standards
    _A("ML-KEM-512", "kem", "key-establishment", "safe", classical_bits=128, nist_level=1),
    _A("ML-KEM-768", "kem", "key-establishment", "safe", classical_bits=192, nist_level=3),
    _A("ML-KEM-1024", "kem", "key-establishment", "safe", classical_bits=256, nist_level=5),
    _A("X25519MLKEM768", "kem", "key-establishment", "safe", classical_bits=192, nist_level=3),
    _A("SecP256r1MLKEM768", "kem", "key-establishment", "safe", classical_bits=192, nist_level=3),
    _A("SecP384r1MLKEM1024", "kem", "key-establishment", "safe", classical_bits=256, nist_level=5),
    _A("mlkem768x25519-sha256", "kem", "key-establishment", "safe", classical_bits=192, nist_level=3),
    _A("sntrup761x25519-sha512", "kem", "key-establishment", "safe", classical_bits=128, nist_level=1),
    _A("ML-DSA-44", "signature", "signature", "safe", classical_bits=128, nist_level=2),
    _A("ML-DSA-65", "signature", "signature", "safe", classical_bits=192, nist_level=3),
    _A("ML-DSA-87", "signature", "signature", "safe", classical_bits=256, nist_level=5),
    _A("SLH-DSA", "signature", "signature", "safe", classical_bits=128, nist_level=1),
]}


def get(name: str) -> Algorithm:
    return CATALOGUE[name]
