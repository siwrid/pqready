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
        ("internal/kex.go", 11, "ECDH"),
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
