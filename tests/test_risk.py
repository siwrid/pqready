from pqready.algorithms import get
from pqready.models import Finding
from pqready.risk import Config, Profile, load_config, readiness, score


def cfg(x=10, y=5, crqc=2035, year=2026):
    return Config(default=Profile(x, y, crqc), year=year)


def f(alg, scanner="source", loc="a.py"):
    return Finding(get(alg), scanner, loc, 1)


def test_mosca_at_risk_vs_not():
    # x + y = 15 > z = 9 -> at risk
    hot = score(f("RSA"), cfg(x=10, y=5))
    # x + y = 3 < z = 9 -> not yet
    cold = score(f("RSA"), cfg(x=1, y=2))
    assert hot.priority > cold.priority
    assert "already at risk" in hot.reasons[0]
    assert "not yet at risk" in cold.reasons[0]


def test_classical_broken_ignores_quantum_timeline():
    assert score(f("MD5"), cfg(x=0, y=0, crqc=2100)).priority == 9.0


def test_safe_algorithms_are_inventory_only():
    s = score(f("ML-KEM-768"), cfg())
    assert s.priority == 0 and s.severity == "info"


def test_signatures_ignore_shelf_life_unless_long_lived():
    short = score(f("ECDSA"), cfg(x=1))
    mid = score(f("ECDSA"), cfg(x=10))
    long = score(f("ECDSA"), cfg(x=20))
    assert short.priority == mid.priority < long.priority


def test_network_bonus_and_dependency_discount():
    base = score(f("X25519"), cfg()).priority
    assert score(f("X25519", "tls", "h:443"), cfg()).priority == min(10, base + 1)
    assert score(f("X25519", "dependency"), cfg()).priority == base - 1.5


def test_path_profiles(demo):
    c = load_config(demo / ".pqready.toml")
    c.year = 2026
    pay = score(f("RSA", loc="payments/tokenize.py"), c)
    other = score(f("RSA", loc="auth/tokens.py"), c)
    assert pay.priority > other.priority
    assert any("cardholder" in r for r in pay.reasons)


def test_cli_overrides_beat_file(demo):
    c = load_config(demo / ".pqready.toml", {"crqc_year": 2050, "migration_years": None})
    assert c.default.crqc_year == 2050 and c.default.migration_years == 4


def test_readiness():
    fs = [score(f("RSA"), cfg()), score(f("ML-KEM-768"), cfg())]
    r = readiness(fs)
    assert r["percent_safe"] == 50 and r["total"] == 2


def test_test_code_ranks_below_production():
    prod = score(f("RSA", loc="src/crypto.py"), cfg()).priority
    for loc in ("tests/test_x.py", "test/rsa.tests.js", "rsa_test.go", "src/test/java/RsaTest.java"):
        s = score(f("RSA", loc=loc), cfg())
        assert s.priority == prod - 2 and "Test code" in s.reasons[-1], loc
