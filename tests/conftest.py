from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo" / "vulnerable-shop"


@pytest.fixture
def demo() -> Path:
    return DEMO
