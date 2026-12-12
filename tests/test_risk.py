from pqready.algorithms import get
from pqready.models import Finding
from pqready.risk import Settings, score, summary


def cfg(x=10, y=5, crqc=2035, year=2026):
    return Settings(x, y, crqc, year)


def f(alg, scanner="source", loc="a.py"):
    return Finding(get(alg), scanner, loc, 1)


def test_mosca_at_risk_vs_not():
    hot = score(f("RSA"), cfg(x=10, y=5))     # x + y = 15 > z = 9
    cold = score(f("RSA"), cfg(x=1, y=2))     # x + y = 3 < z = 9
    assert hot.priority > cold.priority
    assert "already at risk" in hot.reasons[0] and "not at risk yet" in cold.reasons[0]


def test_already_broken_ignores_quantum_timeline():
    assert score(f("MD5"), cfg(x=0, y=0, crqc=2100)).priority == 9.0


def test_safe_algorithms_are_inventory_only():
    s = score(f("ML-KEM-768"), cfg())
    assert s.priority == 0 and s.severity == "info"


def test_signatures_ignore_shelf_life():
    assert score(f("ECDSA"), cfg(x=1)).priority == score(f("ECDSA"), cfg(x=30)).priority


def test_live_server_ranks_higher():
    base = score(f("X25519"), cfg()).priority
    assert score(f("X25519", "tls", "h:443"), cfg()).priority == min(10, base + 1)


def test_test_code_ranks_lower():
    prod = score(f("RSA", loc="src/crypto.py"), cfg()).priority
    for loc in ("tests/test_x.py", "test/rsa.tests.js", "rsa_test.go", "src/test/java/RsaTest.java"):
        assert score(f("RSA", loc=loc), cfg()).priority == prod - 2, loc


def test_summary():
    r = summary([score(f("RSA"), cfg()), score(f("ML-KEM-768"), cfg())])
    assert r["percent_safe"] == 50 and r["total"] == 2
