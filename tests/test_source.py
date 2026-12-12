import shutil
import subprocess

import pytest

from pqready.scanners import source


def _index(findings):
    return {(f.location, f.line, f.algorithm.name) for f in findings}


def test_demo_findings(demo):
    got = _index(source.scan(demo))
    expected = {
        ("payments/tokenize.py", 7, "RSA"),
        ("payments/tokenize.py", 12, "RSA"),
        ("payments/tokenize.py", 17, "SHA-1"),
        ("payments/tokenize.py", 21, "ECB"),
        ("auth/tokens.py", 9, "RSA-SIGN"),
        ("legacy/export.js", 4, "RSA-1024"),
        ("legacy/export.js", 7, "3DES"),
        ("legacy/export.js", 12, "MD5"),
        ("api/RequestSigner.java", 7, "ECDSA"),
        ("api/RequestSigner.java", 14, "ECB"),
        ("internal/kex.go", 11, "X25519"),
        ("internal/kex.go", 15, "ML-KEM-768"),
    }
    assert expected <= got


def test_imports_and_comments_ignored(tmp_path):
    (tmp_path / "a.py").write_text(
        "from Crypto.Cipher import PKCS1_OAEP\n"
        "# hashlib.md5 is banned here\n"
        "import hashlib\n"
        "h = hashlib.md5(b'x')\n")
    got = _index(source.scan(tmp_path))
    assert got == {("a.py", 4, "MD5")}


def test_skips_vendor_dirs(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("crypto.createHash('md5')\n")
    assert source.scan(tmp_path) == []


def test_one_finding_per_algorithm_per_line(tmp_path):
    (tmp_path / "a.py").write_text("k = RSA.generate(2048); c = PKCS1_OAEP.new(k)\n")
    assert len(source.scan(tmp_path)) == 1


def test_small_rsa_upgraded(tmp_path):
    (tmp_path / "a.go").write_text("k, _ := rsa.GenerateKey(rand.Reader, 1024)\n")
    assert [f.algorithm.name for f in source.scan(tmp_path)] == ["RSA-1024"]


# Regression tests from the real-project benchmark (bench/)

def test_multiline_imports_skipped(tmp_path):
    (tmp_path / "a.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric.x25519 import (\n"
        "    X25519PrivateKey,\n"
        ")\n"
        "k = X25519PrivateKey.generate()\n")
    assert _index(source.scan(tmp_path)) == {("a.py", 4, "X25519")}


def test_type_hints_and_isinstance_are_not_usage(tmp_path):
    (tmp_path / "a.py").write_text(
        "PrivateKey = Union[RSAPrivateKey, Ed25519PrivateKey]\n"
        "if isinstance(k, Ed25519PrivateKey): pass\n"
        "key = load_pem_private_key(data, None)\n")
    assert source.scan(tmp_path) == []


def test_mlkem_needs_a_real_call(tmp_path):
    (tmp_path / "a.py").write_text(
        '"""Implements mlkem768x25519 hybrid kex."""\n'
        "_MLKEM_PUBKEY_BYTES = 1184\n"
        "k = mlkem.MLKEM768PrivateKey.generate()\n"
        'name = "mlkem768x25519-sha256"\n')
    assert {line for _, line, _ in _index(source.scan(tmp_path))} == {3, 4}


def test_bare_hash_calls_and_other_libraries(tmp_path):
    (tmp_path / "a.py").write_text(
        "h = sha1(data).digest()\n"
        "m = md5(data)\n"
        "obj.sha1(data)\n"
        "key = ecdsa.SigningKey.from_pem(pem)\n"
        "sig = pyrsa.sign(msg, key, 'SHA-256')\n")
    assert [f.algorithm.name for f in source.scan(tmp_path)] == ["SHA-1", "MD5", "ECDSA", "RSA"]


def test_ssh_algorithm_names(tmp_path):
    (tmp_path / "a.js").write_text(
        "const kex = ['curve25519-sha256', 'diffie-hellman-group14-sha1', 'sntrup761x25519-sha512@openssh.com'];\n"
        "if (key.type === 'ssh-rsa') {}\n"
        "const hostKeys = ['ecdsa-sha2-nistp256', 'ssh-ed25519'];\n")
    got = _index(source.scan(tmp_path))
    assert {(1, "X25519"), (1, "DH"), (1, "SHA-1"), (1, "sntrup761x25519-sha512"),
            (2, "RSA-SIGN"), (3, "ECDSA"), (3, "Ed25519")} == {(l, a) for _, l, a in got}


def test_pkcs1v15_and_bare_ecdsa(tmp_path):
    (tmp_path / "a.py").write_text(
        "sig = key.sign(msg, padding.PKCS1v15(), hashes.SHA256())\n"
        "ct = pub.encrypt(data, padding.PKCS1v15())\n"
        "der = key.sign(msg, ECDSA(self.hash_alg()))\n")
    assert [f.algorithm.name for f in source.scan(tmp_path)] == ["RSA-SIGN", "RSA", "ECDSA"]


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl CLI not available")
@pytest.mark.parametrize("args,expected", [
    (["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "RSA"),
    (["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024"], "RSA-1024"),
    (["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "ECDSA"),
    (["genpkey", "-algorithm", "ED25519"], "Ed25519"),
    (["genpkey", "-algorithm", "X25519"], "X25519"),
])
def test_generic_pem_keys(tmp_path, args, expected):
    priv = tmp_path / "k.pem"
    subprocess.run(["openssl", *args, "-out", str(priv)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(tmp_path / "k.pub.pem")],
                   check=True, capture_output=True)
    got = {(loc, alg) for loc, _, alg in _index(source.scan(tmp_path))}
    assert got == {("k.pem", expected), ("k.pub.pem", expected)}


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl CLI not available")
def test_certificate_and_openssh_key(tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp_path / "k.key"),
                    "-out", str(tmp_path / "c.crt"), "-subj", "/CN=x", "-days", "1", "-sha1"], check=True, capture_output=True)
    (tmp_path / "id.pem").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\n"
                                     + __import__("base64").b64encode(b"openssh-key-v1\0....ssh-ed25519....").decode()
                                     + "\n-----END OPENSSH PRIVATE KEY-----\n")
    got = {(loc, alg) for loc, _, alg in _index(source.scan(tmp_path))}
    assert {("c.crt", "RSA-SIGN"), ("c.crt", "SHA-1"), ("k.key", "RSA"), ("id.pem", "Ed25519")} == got


def test_python_docstrings_skipped(tmp_path):
    (tmp_path / "a.py").write_text(
        'def f():\n'
        '    """Sign with a key.\n'
        '\n'
        '    :param algorithm: e.g. ``"ES256"`` or ``"ssh-rsa"``\n'
        '    """\n'
        '    """One-line docstring with "ssh-rsa"."""\n'
        '    return jwt.encode(p, k, algorithm="ES256")\n')
    assert _index(source.scan(tmp_path)) == {("a.py", 7, "ECDSA")}


def test_code_after_multiline_string_is_scanned(tmp_path):
    (tmp_path / "a.py").write_text(
        'KEY = """\\\n'
        'abc\n'
        '"""\n'
        'assert k.get_name() == "ssh-ed25519"\n')
    assert _index(source.scan(tmp_path)) == {("a.py", 4, "Ed25519")}


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl CLI not available")
def test_corrupted_key_files_never_crash(tmp_path):
    import base64
    import random
    from pqready.scanners import pem
    key = tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:1024", "-nodes", "-keyout", str(key),
                    "-out", str(tmp_path / "c.crt"), "-subj", "/CN=x", "-days", "1"], check=True, capture_output=True)
    seeds = []
    for f, kind in ((key, "PRIVATE KEY"), (tmp_path / "c.crt", "CERTIFICATE")):
        seeds.append((kind, base64.b64decode("".join(f.read_text().splitlines()[1:-1]))))
    rng = random.Random(0)
    for _ in range(3000):
        kind, der = rng.choice(seeds)
        b = bytearray(der)
        for _ in range(rng.randint(1, 5)):
            if rng.random() < 0.6 and b:
                b[rng.randrange(len(b))] = rng.randrange(256)
            else:
                b = b[:rng.randrange(len(b) + 1)]
        text = f"-----BEGIN {kind}-----\n{base64.b64encode(bytes(b)).decode()}\n-----END {kind}-----\n"
        pem.scan_text(text, "x.pem")      # must not raise


def test_key_agreement_and_verify(tmp_path):
    (tmp_path / "a.py").write_text(
        "shared = priv.exchange(ECDH(), peer)\n"
        "k = X448PrivateKey.generate()\n"
        "s = Ed448PrivateKey.generate()\n")
    (tmp_path / "b.go").write_text(
        "err := rsa.VerifyPSS(pub, h, d, sig, nil)\n"
        "ok := ecdsa.Verify(pub, d, r, s)\n"
        "ok = ed25519.Verify(pub, msg, sig)\n"
        "z, _ := priv.Curve.ScalarMult(pub.X, pub.Y, priv.D.Bytes())\n"
        "out, _ := curve25519.X25519(scalar, point)\n"
        "secret, _ := priv.ECDH(peer)\n")
    got = {(loc, line, alg) for loc, line, alg in _index(source.scan(tmp_path))}
    assert got == {("a.py", 1, "ECDH"), ("a.py", 2, "X448"), ("a.py", 3, "Ed448"),
                   ("b.go", 1, "RSA-SIGN"), ("b.go", 2, "ECDSA"), ("b.go", 3, "Ed25519"),
                   ("b.go", 4, "ECDH"), ("b.go", 5, "X25519"), ("b.go", 6, "ECDH")}


def test_jwe_and_eddsa_names(tmp_path):
    (tmp_path / "a.go").write_text(
        'RSA_OAEP = KeyAlgorithm("RSA-OAEP")\n'
        'ECDH_ES_A128KW = KeyAlgorithm("ECDH-ES+A128KW")\n'
        'EdDSA = SignatureAlgorithm("EdDSA")\n'
        'A128GCM = ContentEncryption("A128GCM")\n')
    assert [f.algorithm.name for f in source.scan(tmp_path)] == ["RSA", "ECDH", "Ed25519"]


def test_oaep_512_is_not_a_small_key(tmp_path):
    (tmp_path / "a.ts").write_text(
        "'RSA-OAEP-512': rsaes(512),\n"
        "const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 1024 })\n")
    assert [f.algorithm.name for f in source.scan(tmp_path)] == ["RSA", "RSA-1024"]


def test_typescript_type_lists_skipped(tmp_path):
    (tmp_path / "a.ts").write_text(
        "export type Alg =\n"
        "  | 'ES256'\n"
        "  | 'RSA-OAEP'\n"
        "export type Seed = 'ML-DSA-44' | 'ML-DSA-65'\n"
        "const name = saltLength ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5'\n"
        "'ML-DSA-44': mldsa(44),\n"
        "if (key.algorithm.name !== 'ECDH' && key.algorithm.name !== 'X25519') {}\n")
    got = {(line, alg) for _, line, alg in _index(source.scan(tmp_path))}
    assert got == {(5, "RSA-SIGN"), (6, "ML-DSA-44"), (7, "ECDH"), (7, "X25519")}


def test_one_line_typescript_unions_skipped(tmp_path):
    (tmp_path / "a.ts").write_text(
        "crv: 'P-256' | 'P-384' | 'X25519' | (string & {})\n"
        "name: 'RSA-OAEP' | 'ECDH' | 'AES-KW'\n"
        "const alg = opts.alg || 'ES256'\n")
    assert _index(source.scan(tmp_path)) == {("a.ts", 3, "ECDSA")}
