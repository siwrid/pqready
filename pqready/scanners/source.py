"""Find crypto in source code with regexes, one line at a time.

Each rule says: in these languages, this pattern means this algorithm. Before matching, the
scanner skips lines that mention crypto without using it: comments, imports, Python
docstrings and TypeScript type lists. That is most of the false alarms I saw on real projects.

The big limit: if the algorithm name is in a variable, a regex can't see it.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from ..algorithms import get
from ..models import Finding

LANGS = {
    ".py": "py",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".jsx": "js",
    ".java": "java", ".kt": "java",
    ".go": "go",
    ".pem": "pem", ".key": "pem", ".crt": "pem", ".cer": "pem", ".pub": "pem",
}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist",
             "build", ".tox", ".mypy_cache", ".pytest_cache", "vendor", "target"}
MAX_FILE_BYTES = 2_000_000


@dataclass(frozen=True)
class Rule:
    langs: str        # space-separated language keys
    pattern: re.Pattern
    algorithm: str
    context: str


def _r(langs: str, regex: str, algorithm: str, context: str, flags: int = 0) -> Rule:
    return Rule(langs, re.compile(regex, flags), algorithm, context)


I = re.IGNORECASE
RULES: list[Rule] = [
    # --- Python (cryptography, pycryptodome, hashlib, PyJWT, liboqs) ---
    _r("py", r"rsa\.generate_private_key|RSA\.generate\(|RSA\.import_key", "RSA", "RSA key generation/loading"),
    _r("py", r"\w*rsa\.(newkeys|sign|verify|encrypt|decrypt)\(", "RSA", "RSA (python-rsa library)"),
    _r("py", r"PKCS1_OAEP|PKCS1_v1_5|padding\.OAEP", "RSA", "RSA encryption"),
    _r("py", r"padding\.PSS|pss\.new\(|pkcs1_15\.new\(", "RSA-SIGN", "RSA signature"),
    _r("py", r"\.(sign|verify)\(.*padding\.PKCS1v15\(", "RSA-SIGN", "RSA PKCS#1 v1.5 signature"),
    _r("py", r"\.(encrypt|decrypt)\(.*padding\.PKCS1v15\(", "RSA", "RSA PKCS#1 v1.5 encryption"),
    _r("py", r"(?<![\w.])ECDSA\(", "ECDSA", "elliptic-curve signature"),
    _r("py", r"ec\.generate_private_key|ec\.ECDSA\(|ECC\.generate|DSS\.new", "ECDSA", "elliptic-curve signature"),
    _r("py", r"ecdsa\.(keys\.)?(SigningKey|VerifyingKey)\.(from_\w+|generate)\(", "ECDSA", "ECDSA (python-ecdsa library)"),
    _r("py", r"(?<![\w])(ec\.)?ECDH\(", "ECDH", "elliptic-curve key agreement"),
    _r("py", r"X25519PrivateKey\.(generate|from_private_bytes)\(", "X25519", "X25519 key agreement"),
    _r("py", r"X448PrivateKey\.(generate|from_private_bytes)\(", "X448", "X448 key agreement"),
    _r("py", r"Ed448PrivateKey\.(generate|from_private_bytes)\(", "Ed448", "Ed448 signature"),
    _r("py", r"Ed25519PrivateKey\.(generate|from_private_bytes)\(|nacl\.signing\.SigningKey\(", "Ed25519", "Ed25519 signature"),
    _r("py", r"dsa\.generate_private_key|DSA\.generate\(", "DSA", "DSA signature"),
    _r("py", r"dh\.generate_parameters", "DH", "finite-field Diffie-Hellman"),
    _r("py", r"hashlib\.md5|MD5\.new|hashes\.MD5|new\(\s*['\"]md5|(?<![\w.])md5\(", "MD5", "MD5 hash"),
    _r("py", r"hashlib\.sha1\b|\bSHA1?\.new|hashes\.SHA1\b|new\(\s*['\"]sha1|(?<![\w.])sha1\(", "SHA-1", "SHA-1 hash"),
    _r("py", r"\bDES3\.new|TripleDES", "3DES", "Triple-DES cipher"),
    _r("py", r"\bDES\.new", "DES", "DES cipher"),
    _r("py", r"\bARC4\.new|algorithms\.ARC4", "RC4", "RC4 cipher"),
    _r("py", r"AES\.MODE_ECB|modes\.ECB", "ECB", "ECB mode"),
    _r("py js go java", r"['\"](RS|PS)(256|384|512)['\"]", "RSA-SIGN", "JWT RSA signature"),
    _r("py js go java", r"['\"]ES(256|384|512)['\"]", "ECDSA", "JWT ECDSA signature"),
    _r("py js go java", r"['\"]EdDSA['\"]", "Ed25519", "JWT EdDSA signature (Ed25519 or Ed448)"),
    _r("py js go java", r"['\"]RSA(1_5|-OAEP(-256|-384|-512)?)['\"]", "RSA", "JWE RSA key encryption"),
    _r("py js go java", r"['\"]ECDH-(ES|1PU)(\+A(128|192|256)KW)?['\"]", "ECDH", "JWE ECDH key agreement"),
    _r("py", r"oqs\.KeyEncapsulation\(|MLKEM\d+(Private|Public)Key\.\w+\(|\.(encapsulate|decapsulate)\(|['\"](mlkem768x25519-sha256|X25519MLKEM768)['\"]", "ML-KEM-768", "post-quantum KEM"),
    _r("py", r"oqs\.Signature\(|MLDSA\d+(Private|Public)Key\.\w+\(", "ML-DSA-65", "post-quantum signature"),

    # --- JavaScript / TypeScript (node:crypto, WebCrypto, libraries) ---
    _r("js", r"generateKeyPair(Sync)?\(\s*['\"]rsa", "RSA", "RSA key generation"),
    _r("js", r"generateKeyPair(Sync)?\(\s*['\"]ec['\"]|name:\s*['\"]ECDSA", "ECDSA", "elliptic-curve signature"),
    _r("js", r"generateKeyPair(Sync)?\(\s*['\"]ed25519|name:\s*['\"]Ed25519", "Ed25519", "Ed25519 signature"),
    _r("js", r"generateKeyPair(Sync)?\(\s*['\"]x25519|['\"]X25519['\"]", "X25519", "X25519 key agreement"),
    _r("js", r"generateKeyPair(Sync)?\(\s*['\"]x448|['\"]X448['\"]", "X448", "X448 key agreement"),
    _r("js", r"createECDH\(|['\"]ECDH['\"]", "ECDH", "elliptic-curve key agreement"),
    _r("js", r"createDiffieHellman\(|getDiffieHellman\(", "DH", "finite-field Diffie-Hellman"),
    _r("js", r"new\s+NodeRSA|publicEncrypt\(|privateDecrypt\(|name:\s*['\"]RSA-OAEP", "RSA", "RSA encryption"),
    _r("js", r"['\"](RSASSA-PKCS1-v1_5|RSA-PSS)['\"]", "RSA-SIGN", "RSA signature"),
    *[_r("js go", rf"['\"]ML-DSA-{n}['\"]", f"ML-DSA-{n}", "post-quantum signature") for n in (44, 65, 87)],
    _r("js", r"createHash\(\s*['\"]md5|CryptoJS\.MD5", "MD5", "MD5 hash"),
    _r("js", r"createHash\(\s*['\"]sha1|CryptoJS\.SHA1|['\"]SHA-1['\"]", "SHA-1", "SHA-1 hash"),
    _r("js", r"createCipheriv\(\s*['\"]des-ede3|CryptoJS\.TripleDES", "3DES", "Triple-DES cipher"),
    _r("js", r"createCipheriv\(\s*['\"]des-(cbc|ecb)|CryptoJS\.DES\b", "DES", "DES cipher"),
    _r("js", r"createCipheriv\(\s*['\"]rc4|CryptoJS\.RC4", "RC4", "RC4 cipher"),
    _r("js", r"createCipheriv\(\s*['\"]aes-\d+-ecb|mode\.ECB", "ECB", "ECB mode"),
    _r("js", r"createCipheriv\(\s*['\"]aes-128-(gcm|cbc|ctr)", "AES-128", "AES-128 cipher"),
    _r("js", r"ml_kem(512|768|1024)\.\w+\(|['\"](X25519MLKEM768|mlkem768x25519-sha256|ML-KEM-\d+)['\"]", "ML-KEM-768", "post-quantum KEM"),

    # --- Java / Kotlin (JCA) ---
    _r("java", r"KeyPairGenerator\.getInstance\(\s*\"RSA\"", "RSA", "RSA key generation"),
    _r("java", r"Cipher\.getInstance\(\s*\"RSA", "RSA", "RSA encryption"),
    _r("java", r"Signature\.getInstance\(\s*\"\w*with(RSA|RSA/PSS)\"", "RSA-SIGN", "RSA signature"),
    _r("java", r"KeyPairGenerator\.getInstance\(\s*\"EC\"|Signature\.getInstance\(\s*\"\w*withECDSA\"", "ECDSA", "elliptic-curve signature"),
    _r("java", r"KeyAgreement\.getInstance\(\s*\"(ECDH|X25519|XDH)\"", "ECDH", "elliptic-curve key agreement"),
    _r("java", r"KeyAgreement\.getInstance\(\s*\"(DH|DiffieHellman)\"", "DH", "finite-field Diffie-Hellman"),
    _r("java", r"getInstance\(\s*\"(DSA|SHA\d*withDSA)\"", "DSA", "DSA signature"),
    _r("java", r"getInstance\(\s*\"Ed25519\"", "Ed25519", "Ed25519 signature"),
    _r("java", r"MessageDigest\.getInstance\(\s*\"MD5\"", "MD5", "MD5 hash"),
    _r("java", r"MessageDigest\.getInstance\(\s*\"SHA-?1\"", "SHA-1", "SHA-1 hash"),
    _r("java", r"Cipher\.getInstance\(\s*\"DESede", "3DES", "Triple-DES cipher"),
    _r("java", r"Cipher\.getInstance\(\s*\"DES[/\"]", "DES", "DES cipher"),
    _r("java", r"Cipher\.getInstance\(\s*\"(ARCFOUR|RC4)", "RC4", "RC4 cipher"),
    # Plain "AES" in JCA defaults to AES/ECB/PKCS5Padding
    _r("java", r"Cipher\.getInstance\(\s*\"AES(/ECB[^\"]*)?\"", "ECB", "ECB mode (JCA default for \"AES\")"),
    _r("java", r"\"(ML-KEM(-\d+)?|Kyber\d*)\"|MLKEMParameterSpec|KyberParameterSpec", "ML-KEM-768", "post-quantum KEM"),
    _r("java", r"\"(ML-DSA(-\d+)?|Dilithium\d*)\"|MLDSAParameterSpec|DilithiumParameterSpec", "ML-DSA-65", "post-quantum signature"),

    # --- Go (standard library) ---
    _r("go", r"rsa\.(GenerateKey|EncryptOAEP|EncryptPKCS1v15|DecryptOAEP)", "RSA", "RSA key generation/encryption"),
    _r("go", r"rsa\.(SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\(", "RSA-SIGN", "RSA signature"),
    _r("go", r"ecdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\(", "ECDSA", "elliptic-curve signature"),
    _r("go", r"ed25519\.(GenerateKey|Sign|Verify|VerifyWithOptions)\(", "Ed25519", "Ed25519 signature"),
    _r("go", r"ecdh\.(P256|P384|P521)\(\)|\.ECDH\(", "ECDH", "elliptic-curve key agreement"),
    _r("go", r"ecdh\.X25519\(\)|curve25519\.(X25519|ScalarMult|ScalarBaseMult)\(", "X25519", "X25519 key agreement"),
    _r("go", r"(?<!curve25519)\.ScalarMult\(", "ECDH", "elliptic-curve point multiplication (crypto/elliptic, usually ECDH)"),
    _r("go", r"\bmd5\.(New|Sum)", "MD5", "MD5 hash"),
    _r("go", r"\bsha1\.(New|Sum)", "SHA-1", "SHA-1 hash"),
    _r("go", r"des\.NewTripleDESCipher", "3DES", "Triple-DES cipher"),
    _r("go", r"des\.NewCipher", "DES", "DES cipher"),
    _r("go", r"rc4\.NewCipher", "RC4", "RC4 cipher"),
    _r("go", r"mlkem\.(GenerateKey|NewEncapsulationKey)|X25519MLKEM768", "ML-KEM-768", "post-quantum KEM"),

    # --- SSH algorithm names (any language): servers and clients list these to pick algorithms ---
    _r("py js java go", r"['\"](ssh-rsa|rsa-sha2-(256|512))(-cert-v01@openssh\.com)?['\"]", "RSA-SIGN", "SSH RSA host key / signature"),
    _r("py js java go", r"['\"]ssh-dss['\"]", "DSA", "SSH DSA host key"),
    _r("py js java go", r"['\"]ecdsa-sha2-nistp\d+(-cert-v01@openssh\.com)?['\"]", "ECDSA", "SSH ECDSA host key / signature"),
    _r("py js java go", r"['\"]ssh-ed25519(-cert-v01@openssh\.com)?['\"]", "Ed25519", "SSH Ed25519 host key / signature"),
    _r("py js java go", r"['\"]ecdh-sha2-nistp\d+['\"]", "ECDH", "SSH ECDH key exchange"),
    _r("py js java go", r"['\"]curve25519-sha256(@libssh\.org)?['\"]", "X25519", "SSH X25519 key exchange"),
    _r("py js java go", r"['\"]diffie-hellman-group[\w-]*['\"]", "DH", "SSH Diffie-Hellman key exchange"),
    _r("py js java go", r"['\"]diffie-hellman-group(1|14|-exchange)-sha1['\"]", "SHA-1", "SSH key exchange hash (SHA-1)"),
    _r("py js java go", r"['\"]sntrup761x25519-sha512(@openssh\.com)?['\"]", "sntrup761x25519-sha512", "SSH post-quantum key exchange"),
    _r("js java go", r"['\"]mlkem768x25519-sha256['\"]", "ML-KEM-768", "SSH post-quantum key exchange"),

    # --- Key material on disk ---
    _r("pem", r"^(ssh-rsa) AAAA", "RSA-SIGN", "SSH public key file"),
    _r("pem", r"^(ecdsa-sha2-nistp\d+) AAAA", "ECDSA", "SSH public key file"),
    _r("pem", r"^(ssh-ed25519) AAAA", "Ed25519", "SSH public key file"),
    _r("pem", r"^(ssh-dss) AAAA", "DSA", "SSH public key file"),
    _r("pem", r"-----BEGIN RSA (PRIVATE|PUBLIC) KEY-----", "RSA", "RSA key file"),
    _r("pem", r"-----BEGIN EC PRIVATE KEY-----", "ECDSA", "EC key file"),
    _r("pem", r"-----BEGIN DSA PRIVATE KEY-----", "DSA", "DSA key file"),
]

COMMENT = re.compile(r"^\s*(#|//|\*|/\*)")
# Import statements name an API but do not use it; the call site is the finding.
IMPORT = re.compile(r"^\s*(from\s+\S+\s+import\s|import\s+[\w.{*]|import\s*\(|package\s)")
# a small RSA key size, only where a key size is set (not "RSA-OAEP-512", which means SHA-512)
SMALL_RSA = re.compile(r"(modulusLength|key_?[sS]ize|bits|GenerateKey\([^,]*,|RSA\.generate\(|newkeys\(|initialize\()"
                       r"\s*[:=]?\s*(512|768|1024)\b")
# TypeScript type declarations list algorithms but don't use them: "| 'ES256'" or "type X = ..."
TS_TYPE = re.compile(r"^\s*(\|\s*['\"]|(export\s+)?type\s+\w+\s*=)|['\"]\s*\|\s*['\"]")


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            yield Path(dirpath) / name


def scan_file(path: Path, display: str) -> list[Finding]:
    lang = LANGS.get(path.suffix.lower())
    if not lang:
        return []
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return []
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    rules = [r for r in RULES if lang in r.langs.split()]
    findings: list[Finding] = []
    closer = ""                     # inside a multi-line import: skip until this character
    in_doc = ""                     # inside a Python docstring: the quote that ends it
    in_block = False                # inside a /* ... */ comment (JS, Java, Go)
    for lineno, line in enumerate(text.splitlines(), 1):
        if lang == "py":
            stripped = line.strip()
            if in_doc:
                if in_doc in line:
                    in_doc = ""
                continue
            quote = next((q for q in ('"""', "'''") if q in line), "")
            if quote and line.count(quote) % 2 == 1:
                in_doc = quote       # a triple-quoted string continues on the next lines
            if stripped.startswith(('"""', "'''")):
                continue             # a docstring line is documentation, not code
        if lang in ("js", "java", "go"):
            if in_block:
                if "*/" in line:
                    in_block = False
                continue
            start = line.find("/*")
            if start != -1 and not line[:start].strip() and "*/" not in line[start:]:
                in_block = True      # a comment that continues on the next lines
                continue
        if closer:
            if closer in line:
                closer = ""
            continue
        if lang != "pem" and IMPORT.match(line):
            for opener, close in (("(", ")"), ("{", "}")):
                if line.count(opener) > line.count(close):
                    closer = close
            continue
        if lang == "js" and TS_TYPE.search(line):
            continue
        if lang != "pem" and COMMENT.match(line):
            continue
        seen: set[str] = set()
        for rule in rules:
            if not rule.pattern.search(line):
                continue
            name = rule.algorithm
            if name == "RSA" and SMALL_RSA.search(line):
                name = "RSA-1024"
            if name in seen:
                continue
            seen.add(name)
            findings.append(Finding(get(name), "source", display, lineno,
                                    evidence=line.strip()[:200], context=rule.context))
    return findings


def scan(root: Path) -> list[Finding]:
    root = root.resolve()
    base = root if root.is_dir() else root.parent
    out: list[Finding] = []
    for path in iter_files(root):
        out.extend(scan_file(path, path.relative_to(base).as_posix()))
    return out
