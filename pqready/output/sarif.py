"""SARIF output for GitHub code scanning.

Only file findings are included, since code scanning needs a file path."""
from __future__ import annotations

from .. import __version__
from ..models import Finding


def _rule_id(f: Finding) -> str:
    return "PQR-" + f.algorithm.name.upper().replace(" ", "-")


def _level(priority: float) -> str:
    return "error" if priority >= 6 else "warning" if priority >= 3 else "note"


def build(findings: list[Finding], prefix: str = "") -> dict:
    """prefix: path from the repo root to the scanned folder, so GitHub can find the files."""
    relevant = [f for f in findings if not f.is_network and f.priority > 0]
    rules: dict[str, dict] = {}
    results = []
    for f in relevant:
        rid, a = _rule_id(f), f.algorithm
        rule = rules.setdefault(rid, {
            "id": rid,
            "name": f"QuantumVulnerable{a.name.replace('-', '')}",
            "shortDescription": {"text": f"{a.name} use ({a.quantum} against quantum attacks)"},
            "fullDescription": {"text": f"{a.name} ({a.primitive}). Quantum status: {a.quantum}. "
                                        f"Classical status: {a.classical}."},
            "help": {"text": f"Recommended replacement: {a.replacement or 'none needed'}",
                     "markdown": f"**Replace with:** {a.replacement or 'none needed'}"},
            "properties": {"tags": ["security", "cryptography", "post-quantum"], "security-severity": "0.0"},
        })
        rule["properties"]["security-severity"] = f"{max(float(rule['properties']['security-severity']), f.priority):.1f}"
        results.append({
            "ruleId": rid,
            "level": _level(f.priority),
            "message": {"text": f"{a.name} ({f.context}), priority {f.priority:.1f}/10. " + " ".join(f.reasons)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f"{prefix}/{f.location}" if prefix else f.location, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": max(f.line, 1)},
            }}],
            "partialFingerprints": {"pqready/v1": f.id},
            "properties": {"priority": f.priority, "severity": f.severity, "scanner": f.scanner},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "pqready", "version": __version__,
                                "informationUri": "https://github.com/siwrid/pqready",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }
