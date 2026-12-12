import json

import pytest

from pqready.cli import _endpoint, main
from pqready.output import cbom
from pqready.risk import Settings, score_all
from pqready.scanners import source


@pytest.fixture
def findings(demo):
    return score_all(source.scan(demo), Settings())


def test_cbom_validates_against_cyclonedx_1_6(findings):
    validation = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    bom = cbom.build(findings, "vulnerable-shop")
    err = validation.JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    assert err is None, err


def test_cbom_content(findings):
    refs = {c["bom-ref"]: c for c in cbom.build(findings, "vulnerable-shop")["components"]}
    rsa = refs["crypto/algorithm/RSA"]
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert {"location": "payments/tokenize.py", "line": 12}.items() <= rsa["evidence"]["occurrences"][1].items()


def test_cli(demo, tmp_path, capsys):
    assert main(["scan", str(demo), "--cbom", str(tmp_path / "c.json")]) == 0
    assert "quantum-safe" in capsys.readouterr().out
    assert json.loads((tmp_path / "c.json").read_text())["specVersion"] == "1.6"


def test_cli_json_sorted_by_priority(demo, capsys):
    main(["scan", str(demo), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["findings"][0]["priority"] >= data["findings"][-1]["priority"]


def test_endpoint_parsing():
    assert _endpoint("example.com", 443) == ("example.com", 443)
    assert _endpoint("example.com:8443", 443) == ("example.com", 8443)
    assert _endpoint("[::1]:22", 443) == ("::1", 22)
    assert _endpoint("::1", 443) == ("::1", 443)
