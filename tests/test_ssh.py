import socket
import struct
import threading

from pqready.scanners import ssh


def _kexinit(kex, hostkey, enc="aes256-gcm@openssh.com"):
    lists = [kex, hostkey, enc, enc, "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]
    payload = b"\x14" + b"\x00" * 16
    for item in lists:
        payload += struct.pack("!I", len(item)) + item.encode()
    payload += b"\x00" + b"\x00\x00\x00\x00"
    pad = 8 - (len(payload) + 5) % 8 + 8
    return struct.pack("!IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


def _fake_server(packet):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"Welcome\r\nSSH-2.0-FakeSSH_1.0\r\n" + packet)
            conn.recv(100)
        srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def test_pq_server():
    port = _fake_server(_kexinit("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519"))
    got = {f.algorithm.name: f for f in ssh.scan("127.0.0.1", port)}
    assert set(got) == {"mlkem768x25519-sha256", "Ed25519"}
    assert "FakeSSH" in got["mlkem768x25519-sha256"].evidence


def test_legacy_server():
    port = _fake_server(_kexinit("diffie-hellman-group14-sha1,ecdh-sha2-nistp256",
                                 "ssh-rsa,ecdsa-sha2-nistp256", enc="3des-cbc,aes128-ctr"))
    names = sorted(f.algorithm.name for f in ssh.scan("127.0.0.1", port))
    assert names == ["3DES", "ECDH", "ECDSA", "RSA-SIGN", "SHA-1", "SHA-1"]
