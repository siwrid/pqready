"""Score findings using Mosca's theorem: at risk if x + y > z.

x = years the data must stay secret, y = years to migrate, z = years until a quantum
computer can break RSA/ECC. That works for encryption (traffic can be recorded now and
decrypted later). Signatures can't be forged until the quantum computer exists, so for
those we only compare y and z.
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import re
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path

from .models import Finding

# Test code and fixtures: still worth listing, but fix production code first.
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|testdata|spec|fixtures)/|_test\.(go|py)$|(^|/)test_[^/]*\.py$"
                       r"|\.(test|tests|spec)\.[jt]sx?$|Tests?\.(java|kt)$")


@dataclass
class Profile:
    shelf_life_years: float = 10      # x
    migration_years: float = 5        # y
    crqc_year: int = 2035             # NIST IR 8547 (draft): quantum-vulnerable algorithms disallowed after 2035
    label: str = "default"


@dataclass
class Config:
    default: Profile = field(default_factory=Profile)
    paths: list[tuple[str, Profile]] = field(default_factory=list)       # glob -> profile
    endpoints: list[tuple[str, Profile]] = field(default_factory=list)   # host[:port] glob -> profile
    year: int = field(default_factory=lambda: dt.date.today().year)

    def profile_for(self, f: Finding) -> Profile:
        rules = self.endpoints if f.is_network else self.paths
        for pattern, prof in rules:
            if fnmatch.fnmatch(f.location, pattern):
                return prof
        return self.default


def _profile(d: dict, base: Profile) -> Profile:
    keys = {"shelf_life_years", "migration_years", "crqc_year", "label"}
    return replace(base, **{k: v for k, v in d.items() if k in keys})


def load_config(path: Path | None, overrides: dict | None = None) -> Config:
    cfg = Config()
    data = tomllib.loads(path.read_text()) if path and path.exists() else {}
    cfg.default = _profile(data.get("defaults", {}), cfg.default)
    cfg.default = _profile({k: v for k, v in (overrides or {}).items() if v is not None}, cfg.default)
    for entry in data.get("paths", []):
        cfg.paths.append((entry["glob"], _profile(entry, cfg.default)))
    for entry in data.get("endpoints", []):
        cfg.endpoints.append((entry["match"], _profile(entry, cfg.default)))
    return cfg


SEVERITIES = [(8.0, "critical"), (6.0, "high"), (4.0, "medium"), (0.1, "low"), (0.0, "info")]


def severity(score: float) -> str:
    return next(name for floor, name in SEVERITIES if score >= floor)


def _clamp(v: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, v))


def score(f: Finding, cfg: Config) -> Finding:
    a, prof = f.algorithm, cfg.profile_for(f)
    x, y = prof.shelf_life_years, prof.migration_years
    z = prof.crqc_year - cfg.year
    reasons: list[str] = []

    if a.classical == "broken":
        s = 9.0
        reasons.append(f"{a.name} is already breakable with classical computers; fix now, regardless of quantum timelines.")
    elif a.quantum == "safe":
        s = 0.0
        reasons.append(f"{a.name} is considered quantum-safe at this parameter set; recorded for the inventory only.")
    elif a.quantum == "weakened":
        s = 2.5
        reasons.append(f"Grover's algorithm roughly halves {a.name}'s effective key strength; an upgrade to a 256-bit key is cheap.")
    elif a.use in ("key-establishment", "encryption"):
        margin = x + y - z
        s = _clamp(5.5 + 0.5 * margin, 3.0, 9.5)
        verdict = "already at risk" if margin > 0 else "not yet at risk"
        reasons.append(
            f"Mosca: shelf life x={x:g}y + migration y={y:g}y = {x + y:g}y vs. z={z}y to a CRQC ({prof.crqc_year}) "
            f"-> {verdict} (margin {margin:+g}y).")
        reasons.append("Protects confidentiality: traffic or ciphertext recorded today can be decrypted later (harvest now, decrypt later).")
    else:  # signatures
        margin = y - z
        s = _clamp(4.5 + 0.5 * margin, 2.5, 8.5)
        reasons.append(
            f"Signature: forgeable only once a CRQC exists, so shelf life does not apply. Migration y={y:g}y vs. "
            f"z={z}y -> margin {margin:+g}y.")
        if x >= 15:
            s += 1.0
            reasons.append(f"Long-lived trust (x={x:g}y): signed artefacts such as firmware or root certificates must verify past {prof.crqc_year}.")

    if s > 0 and f.is_network:
        s += 1.0
        reasons.append("Internet-facing endpoint: any on-path observer can record the traffic.")
    if s > 0 and f.scanner == "source" and TEST_PATH.search(f.location):
        s -= 2.0
        reasons.append("Test code or fixture: fix production code first.")
    if s > 0 and f.scanner == "dependency":
        s -= 1.5
        reasons.append("Library dependency only: use of the vulnerable algorithm is likely but not confirmed in code.")
    if prof.label != "default" and s > 0:
        reasons.append(f"Data profile '{prof.label}' applied.")

    f.priority = round(_clamp(s, 0.0, 10.0), 1)
    f.severity = severity(f.priority)
    f.reasons = reasons
    return f


def score_all(findings: list[Finding], cfg: Config) -> list[Finding]:
    for f in findings:
        score(f, cfg)
    return sorted(findings, key=lambda f: (-f.priority, f.location, f.line))


def readiness(findings: list[Finding]) -> dict:
    """Share of distinct (location, algorithm) usages that are quantum-safe."""
    total = len(findings)
    safe = sum(1 for f in findings if f.algorithm.quantum == "safe" and f.algorithm.classical == "ok")
    counts = {name: 0 for _, name in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    return {"total": total, "quantum_safe": safe,
            "percent_safe": round(100 * safe / total) if total else 100, "by_severity": counts}
