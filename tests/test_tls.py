import shutil
import socket
import struct
import subprocess
import time

import pytest

from pqready.scanners import tls

OPENSSL = shutil.which("openssl")
needs_openssl = pytest.mark.skipif(not OPENSSL, reason="openssl CLI not available")


def _ext(t, data):
    return struct.pack("!HH", t, len(data)) + data


def _server_hello(group, hrr=True, version=0x0304):
    exts = _ext(0x002B, struct.pack("!H", version)) + _ext(0x0033, struct.pack("!H", group))
    body = (b"\x03\x03" + (tls.HRR_RANDOM if hrr else b"\x00" * 32) + b"\x20" + b"\x11" * 32
            + b"\x13\x01" + b"\x00" + struct.pack("!H", len(exts)) + exts)
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def test_client_hello_offers_one_group_and_empty_key_share():
    ch = tls.build_client_hello("example.com", 0x11EC)
    assert ch[0] == 0x16 and ch[5] == 0x01
    assert struct.pack("!HHHH", 0x000A, 4, 2, 0x11EC) in ch      # supported_groups
    assert struct.pack("!HHH", 0x0033, 2, 0) in ch               # empty key_share
    assert b"example.com" in ch
    assert b"\x7f\x00\x00\x01" not in tls.build_client_hello("127.0.0.1", 0x11EC)  # no SNI for IPs
    assert struct.unpack_from("!H", ch, 3)[0] == len(ch) - 5


def test_parse_hello_retry_request():
    assert tls.parse_server_hello(_server_hello(0x11EC)) == 0x11EC


def test_parse_alert_and_tls12():
    assert tls.parse_server_hello(b"\x15\x03\x03\x00\x02\x02\x28") is None
    assert tls.parse_server_hello(_server_hello(0x11EC, version=0x0303)) is None
    assert tls.parse_server_hello(b"") is None


def _cert(tmp_path, keyargs, digest="-sha256"):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", *keyargs, "-nodes", "-keyout", key, "-out", crt,
                    "-subj", "/CN=localhost", "-days", "1", *([digest] if digest else [])],
                   check=True, capture_output=True)
    der = subprocess.run([OPENSSL, "x509", "-in", crt, "-outform", "DER"], check=True, capture_output=True).stdout
    return key, crt, der


@needs_openssl
@pytest.mark.parametrize("keyargs,digest,key,detail,weak", [
    (["rsa:2048"], "-sha256", "RSA", "RSA-2048", False),
    (["rsa:2048"], "-sha1", "RSA", "RSA-2048", True),
    (["ec", "-pkeyopt", "ec_paramgen_curve:P-384"], "-sha384", "ECDSA", "P-384", False),
    (["ed25519"], None, "Ed25519", "", False),
])
def test_parse_certificate(tmp_path, keyargs, digest, key, detail, weak):
    _, _, der = _cert(tmp_path, keyargs, digest)
    info = tls.parse_certificate(der)
    assert info["key"] == key and info["detail"] == detail
    assert (info["sig_oid"] in tls.WEAK_SIG_OIDS) is weak


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def s_server(tmp_path):
    procs = []

    def start(groups):
        key, crt, _ = _cert(tmp_path, ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"])
        port = _free_port()
        p = subprocess.Popen([OPENSSL, "s_server", "-accept", str(port), "-cert", crt, "-key", key,
                              "-groups", groups, "-www", "-quiet"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        procs.append(p)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                return port
            except OSError:
                time.sleep(0.1)
        pytest.skip(f"s_server did not start: {p.stderr.read1(500) if p.poll() is not None else ''}")

    yield start
    for p in procs:
        p.kill()


def _openssl_has_mlkem():
    if not OPENSSL:
        return False
    out = subprocess.run([OPENSSL, "list", "-kem-algorithms"], capture_output=True, text=True).stdout
    return "ML-KEM" in out.upper()


@pytest.mark.skipif(not _openssl_has_mlkem(), reason="openssl without ML-KEM")
def test_live_probe_against_local_servers(s_server):
    pq_port = s_server("X25519MLKEM768:X25519")
    classic_port = s_server("X25519:P-256")
    assert tls.probe_group("127.0.0.1", pq_port, 0x11EC)
    assert not tls.probe_group("127.0.0.1", classic_port, 0x11EC)
    assert tls.probe_group("127.0.0.1", classic_port, tls.X25519)

    pq = {f.algorithm.name: f for f in tls.scan("127.0.0.1", pq_port)}
    classic = {f.algorithm.name: f for f in tls.scan("127.0.0.1", classic_port)}
    assert "X25519MLKEM768" in pq and "ECDSA" in pq
    assert "X25519" in classic and "classical only" in classic["X25519"].context
