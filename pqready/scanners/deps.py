"""Look for known crypto libraries in dependency files.

Having a library doesn't mean the weak part is used, so risk.py scores these lower."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from ..algorithms import get
from ..models import Finding
from .source import SKIP_DIRS

# ecosystem -> package -> (algorithm, note)
KNOWN: dict[str, dict[str, tuple[str, str]]] = {
    "pypi": {
        "rsa": ("RSA", "pure-Python RSA"),
        "ecdsa": ("ECDSA", "pure-Python ECDSA"),
        "pycrypto": ("RSA", "unmaintained since 2013; RSA/DSA/DES APIs"),
        "pycryptodome": ("RSA", "general crypto toolkit; RSA/ECC APIs"),
        "pyjwt": ("RSA-SIGN", "JWT signing; RS*/ES* algorithms are quantum-vulnerable"),
        "python-jose": ("RSA-SIGN", "JWT/JWS signing"),
        "paramiko": ("ECDH", "SSH client; classical key exchange unless configured"),
        "pyopenssl": ("RSA", "OpenSSL bindings; certificate/key handling"),
        "liboqs-python": ("ML-KEM-768", "Open Quantum Safe bindings"),
        "pqcrypto": ("ML-KEM-768", "post-quantum primitives"),
    },
    "npm": {
        "node-rsa": ("RSA", "RSA encryption/signing"),
        "node-forge": ("RSA", "pure-JS TLS/PKI toolkit"),
        "jsonwebtoken": ("RSA-SIGN", "JWT signing; RS*/ES* algorithms are quantum-vulnerable"),
        "jose": ("RSA-SIGN", "JWT/JWS/JWE"),
        "elliptic": ("ECDSA", "elliptic-curve signatures"),
        "tweetnacl": ("X25519", "NaCl box (X25519) and sign (Ed25519)"),
        "crypto-js": ("AES", "legacy symmetric toolkit; also exposes MD5/SHA-1/DES"),
        "ssh2": ("ECDH", "SSH client/server"),
        "@noble/post-quantum": ("ML-KEM-768", "ML-KEM / ML-DSA / SLH-DSA"),
    },
    "golang": {
        "github.com/golang-jwt/jwt": ("RSA-SIGN", "JWT signing"),
        "github.com/golang-jwt/jwt/v5": ("RSA-SIGN", "JWT signing"),
        "github.com/cloudflare/circl": ("ML-KEM-768", "post-quantum primitives"),
        "golang.org/x/crypto": ("ECDH", "x/crypto: SSH, NaCl, legacy ciphers"),
    },
    "maven": {
        "bcprov-jdk18on": ("RSA", "Bouncy Castle provider (also ships ML-KEM/ML-DSA)"),
        "jjwt-api": ("RSA-SIGN", "JWT signing"),
        "nimbus-jose-jwt": ("RSA-SIGN", "JWT/JWS/JWE"),
    },
}

_REQ = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*([=<>!~]=?\s*[^;#\s]+)?")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _find(eco: str, name: str, version: str, manifest: str, line: int) -> Finding | None:
    hit = KNOWN[eco].get(_norm(name) if eco == "pypi" else name)
    if not hit:
        return None
    alg, note = hit
    exact = re.fullmatch(r"(==)?\s*v?[0-9][\w.\-+]*", version.strip())
    pkg = _norm(name) if eco == "pypi" else name
    purl = f"pkg:{eco}/{pkg}" + (f"@{version.strip().lstrip('= ')}" if exact else "")
    return Finding(get(alg), "dependency", manifest, line,
                   evidence=f"{name}{(' ' + version) if version else ''}", context=note, purl=purl)


def _line_of(text: str, needle: str) -> int:
    for i, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return i
    return 0


def scan_requirements(path: Path, rel: str) -> list[Finding]:
    out = []
    for i, line in enumerate(path.read_text().splitlines(), 1):
        if line.strip().startswith(("#", "-")):
            continue
        m = _REQ.match(line)
        if m and (f := _find("pypi", m.group(1), (m.group(2) or "").strip(), rel, i)):
            out.append(f)
    return out


def scan_pyproject(path: Path, rel: str) -> list[Finding]:
    text = path.read_text()
    data = tomllib.loads(text)
    deps = list(data.get("project", {}).get("dependencies", []))
    for group in data.get("project", {}).get("optional-dependencies", {}).values():
        deps.extend(group)
    out = []
    for spec in deps:
        m = _REQ.match(spec)
        if m and (f := _find("pypi", m.group(1), (m.group(2) or "").strip(), rel, _line_of(text, spec))):
            out.append(f)
    return out


def scan_package_json(path: Path, rel: str) -> list[Finding]:
    text = path.read_text()
    data = json.loads(text)
    out = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, ver in (data.get(section) or {}).items():
            if f := _find("npm", name, str(ver), rel, _line_of(text, f'"{name}"')):
                out.append(f)
    return out


def scan_go_mod(path: Path, rel: str) -> list[Finding]:
    out = []
    for i, line in enumerate(path.read_text().splitlines(), 1):
        parts = line.replace("require", "").split()
        if len(parts) >= 2 and (f := _find("golang", parts[0], parts[1], rel, i)):
            out.append(f)
    return out


def _tag(block: str, name: str) -> str:
    m = re.search(rf"<{name}>\s*([^<\s]+)\s*</{name}>", block)
    return m.group(1) if m else ""


def scan_pom(path: Path, rel: str) -> list[Finding]:
    text = path.read_text()
    # The project's own groupId (or its parent's): dependencies on sibling modules aren't third-party crypto.
    head = re.sub(r"<dependencies>.*|<build>.*", "", text, flags=re.S)
    own = {_tag(head, "groupId"), "${project.groupId}"} - {""}
    out = []
    for m in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
        block = m.group(1)
        if _tag(block, "groupId") in own:
            continue
        line = text.count("\n", 0, m.start()) + 1 + block[:block.find("<artifactId>")].count("\n")
        if f := _find("maven", _tag(block, "artifactId"), _tag(block, "version"), rel, line):
            out.append(f)
    return out


PARSERS = {
    "requirements.txt": scan_requirements,
    "pyproject.toml": scan_pyproject,
    "package.json": scan_package_json,
    "go.mod": scan_go_mod,
    "pom.xml": scan_pom,
}


def scan(root: Path) -> list[Finding]:
    root = root.resolve()
    if root.is_file():
        return []
    out: list[Finding] = []
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        parser = PARSERS.get(path.name) or (scan_requirements if re.fullmatch(r"requirements.*\.txt", path.name) else None)
        if parser and path.is_file():
            try:
                out.extend(parser(path, path.relative_to(root).as_posix()))
            except (ValueError, OSError, tomllib.TOMLDecodeError):
                continue  # malformed manifest: skip rather than abort the scan
    return out
