import json

from pqready.scanners import deps


def names(findings):
    return {(f.evidence.split()[0], f.algorithm.name) for f in findings}


def test_requirements_and_package_json(demo):
    got = names(deps.scan(demo))
    assert ("pyjwt", "RSA-SIGN") in got
    assert ("pycryptodome", "RSA") in got
    assert ("jsonwebtoken", "RSA-SIGN") in got
    assert ("node-forge", "RSA") in got


def test_pyproject_gomod_pom(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname="x"\ndependencies=["PyJWT[crypto]>=2", "requests"]\n')
    (tmp_path / "go.mod").write_text("module x\n\nrequire (\n\tgithub.com/cloudflare/circl v1.4.0\n)\n")
    (tmp_path / "pom.xml").write_text("<project><dependency><artifactId>nimbus-jose-jwt</artifactId>"
                                      "<version>9.40</version></dependency></project>")
    got = names(deps.scan(tmp_path))
    assert got == {("PyJWT", "RSA-SIGN"), ("github.com/cloudflare/circl", "ML-KEM-768"), ("nimbus-jose-jwt", "RSA-SIGN")}


def test_purl_and_malformed_manifest(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"elliptic": "^6.5.4"}}))
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "package.json").write_text("{ not json")
    [f] = deps.scan(tmp_path)
    assert f.purl == "pkg:npm/elliptic"          # ^6.5.4 is a range, not a version


def test_purl_exact_pins(tmp_path):
    (tmp_path / "requirements.txt").write_text("PyJWT==2.8.0\necdsa>=0.18\n")
    assert sorted(f.purl for f in deps.scan(tmp_path)) == ["pkg:pypi/ecdsa", "pkg:pypi/pyjwt@2.8.0"]


def test_pom_skips_own_modules_and_plugins(tmp_path):
    (tmp_path / "pom.xml").write_text("""<project>
  <groupId>io.jsonwebtoken</groupId><artifactId>jjwt-root</artifactId>
  <dependencies>
    <dependency><groupId>io.jsonwebtoken</groupId><artifactId>jjwt-api</artifactId></dependency>
    <dependency><groupId>com.nimbusds</groupId><artifactId>nimbus-jose-jwt</artifactId><version>9.40</version></dependency>
  </dependencies>
</project>""")
    [f] = deps.scan(tmp_path)
    assert f.purl == "pkg:maven/nimbus-jose-jwt@9.40" and f.line == 5
