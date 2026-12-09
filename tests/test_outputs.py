import json

import pytest

from pqready.cli import main
from pqready.output import cbom, report, sarif
from pqready.risk import load_config, readiness, score_all
from pqready.scanners import deps, source


@pytest.fixture
def scored(demo):
    cfg = load_config(demo / ".pqready.toml")
    return score_all(source.scan(demo) + deps.scan(demo), cfg), cfg


def test_cbom_validates_against_cyclonedx_1_6(scored):
    validation = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    bom = cbom.build(scored[0], "vulnerable-shop")
    err = validation.JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    assert err is None, err


def test_cbom_content(scored):
    bom = cbom.build(scored[0], "vulnerable-shop")
    refs = {c["bom-ref"]: c for c in bom["components"]}
    rsa = refs["crypto/algorithm/RSA"]
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert {"location": "payments/tokenize.py", "line": 12} .items() <= rsa["evidence"]["occurrences"][1].items()
    assert any(d["ref"].startswith("pkg:pypi/pyjwt") for d in bom["dependencies"])


def test_sarif(scored):
    doc = sarif.build(scored[0])
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in rule_ids for r in run["results"])
    assert "PQR-ML-KEM-768" not in rule_ids            # safe findings not reported
    assert any(r["level"] == "error" for r in run["results"])


def test_html_escapes(scored):
    findings, cfg = scored
    findings[0].evidence = "<script>alert(1)</script>"
    html = report.build(findings, readiness(findings), cfg, "demo")
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_cli_end_to_end(demo, tmp_path, capsys):
    rc = main(["scan", str(demo), "--cbom", str(tmp_path / "c.json"), "--sarif", str(tmp_path / "s.sarif"),
               "--html", str(tmp_path / "r.html"), "--fail-on", "critical"])
    assert rc == 1
    assert (tmp_path / "r.html").read_text().startswith("<!DOCTYPE html>")
    assert "quantum-safe" in capsys.readouterr().out
    # short-lived data, quick migration: ECDH drops below "high"
    assert main(["scan", str(demo / "internal"), "--shelf-life", "1", "--migration-years", "2", "--fail-on", "high"]) == 0


def test_cli_json(demo, capsys):
    main(["scan", str(demo), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["findings"][0]["priority"] >= data["findings"][-1]["priority"]


def test_sarif_paths_relative_to_repo_root(demo, tmp_path, monkeypatch):
    monkeypatch.chdir(demo.parent.parent)
    out = tmp_path / "s.sarif"
    main(["scan", "demo/vulnerable-shop", "--sarif", str(out)])
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in json.loads(out.read_text())["runs"][0]["results"]}
    assert "demo/vulnerable-shop/payments/tokenize.py" in uris


def test_endpoint_parsing():
    from pqready.cli import _endpoint
    assert _endpoint("example.com", 443) == ("example.com", 443)
    assert _endpoint("example.com:8443", 443) == ("example.com", 8443)
    assert _endpoint("[::1]:22", 443) == ("::1", 22)
    assert _endpoint("::1", 443) == ("::1", 443)
