"""Check an SSH server's algorithms.

The server sends its KEXINIT (list of supported algorithms) unencrypted right after the
banner, so we read that and disconnect."""
from __future__ import annotations

import socket
import struct

from ..algorithms import get
from ..models import Finding

BANNER = b"SSH-2.0-pqready_0.1\r\n"
PQ_KEX = {
    "mlkem768x25519-sha256": "mlkem768x25519-sha256",
    "sntrup761x25519-sha512": "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com": "sntrup761x25519-sha512",
}
NAME_LISTS = ["kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
              "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c"]


class _Reader:
    def __init__(self, sock: socket.socket):
        self.sock, self.buf = sock, b""

    def _fill(self, n: int) -> None:
        while len(self.buf) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("server closed connection")
            self.buf += chunk

    def line(self) -> bytes:
        while b"\n" not in self.buf:
            if len(self.buf) > 8192:
                raise ConnectionError("no SSH banner")
            self._fill(len(self.buf) + 1)
        line, _, self.buf = self.buf.partition(b"\n")
        return line.rstrip(b"\r")

    def take(self, n: int) -> bytes:
        self._fill(n)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def parse_kexinit(packet: bytes) -> dict[str, list[str]]:
    """packet = uint32 length | byte padding | payload | padding."""
    length, pad = struct.unpack_from("!IB", packet)
    payload = packet[5:5 + length - pad - 1]
    if not payload or payload[0] != 20:
        raise ValueError("not a KEXINIT packet")
    p, out = 17, {}                           # msg byte + 16-byte cookie
    for name in NAME_LISTS:
        n = struct.unpack_from("!I", payload, p)[0]
        out[name] = [x for x in payload[p + 4:p + 4 + n].decode("ascii").split(",") if x]
        p += 4 + n
    return out


def fetch_kexinit(host: str, port: int, timeout: float) -> tuple[str, dict[str, list[str]]]:
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(BANNER)
        r = _Reader(s)
        banner = r.line()
        while not banner.startswith(b"SSH-"):
            banner = r.line()
        head = r.take(4)
        length = struct.unpack("!I", head)[0]
        if length > 65536:
            raise ConnectionError("implausible packet length")
        return banner.decode(errors="replace"), parse_kexinit(head + r.take(length))


def findings_from_kexinit(loc: str, banner: str, lists: dict[str, list[str]]) -> list[Finding]:
    out: list[Finding] = []
    kex = lists["kex"]
    pq = [k for k in kex if k in PQ_KEX]
    if pq:
        out.append(Finding(get(PQ_KEX[pq[0]]), "ssh", loc, evidence=f"{banner}; offers {', '.join(pq)}",
                           context="key exchange (post-quantum hybrid supported)"))
    else:
        if any("curve25519" in k for k in kex):
            alg = "X25519"
        elif any(k.startswith("ecdh-sha2") for k in kex):
            alg = "ECDH"
        else:
            alg = "DH"
        out.append(Finding(get(alg), "ssh", loc, evidence=f"{banner}; kex: {', '.join(kex[:4])}",
                           context="key exchange (classical only)"))
    if any(k.endswith("-sha1") for k in kex):
        out.append(Finding(get("SHA-1"), "ssh", loc, evidence=", ".join(k for k in kex if k.endswith("-sha1")),
                           context="key exchange hash"))

    hostkeys = lists["hostkey"]
    families = {"RSA-SIGN": [h for h in hostkeys if h in ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512")],
                "ECDSA": [h for h in hostkeys if h.startswith("ecdsa-sha2")],
                "Ed25519": [h for h in hostkeys if h == "ssh-ed25519"]}
    for alg, names in families.items():
        if names:
            out.append(Finding(get(alg), "ssh", loc, evidence=", ".join(names), context="host key"))
    if "ssh-rsa" in hostkeys:
        out.append(Finding(get("SHA-1"), "ssh", loc, evidence="ssh-rsa", context="host key signature hash"))

    ciphers = set(lists["enc_c2s"]) | set(lists["enc_s2c"])
    for name, alg in (("3des-cbc", "3DES"), ("arcfour", "RC4"), ("arcfour128", "RC4"), ("arcfour256", "RC4")):
        if name in ciphers:
            out.append(Finding(get(alg), "ssh", loc, evidence=name, context="session cipher"))
    return out


def scan(host: str, port: int = 22, timeout: float = 5.0) -> list[Finding]:
    banner, lists = fetch_kexinit(host, port, timeout)
    return findings_from_kexinit(f"{host}:{port}", banner, lists)
