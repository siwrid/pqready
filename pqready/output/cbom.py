"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM)."""
from __future__ import annotations

import datetime as dt
import uuid
from collections import defaultdict

from .. import __version__
from ..models import Finding

FUNCTIONS = {
    "pke": ["keygen", "encrypt", "decrypt"],
    "signature": ["keygen", "sign", "verify"],
    "key-agree": ["keygen", "keyderive"],
    "kem": ["keygen", "encapsulate", "decapsulate"],
    "block-cipher": ["encrypt", "decrypt"],
    "stream-cipher": ["encrypt", "decrypt"],
    "hash": ["digest"],
    "mac": ["tag"],
}


def _alg_ref(name: str) -> str:
    return f"crypto/algorithm/{name}"


def build(findings: list[Finding], target: str) -> dict:
    by_alg: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_alg[f.algorithm.name].append(f)

    components: list[dict] = []
    for name, group in sorted(by_alg.items()):
        a = group[0].algorithm
        worst = max(group, key=lambda f: f.priority)
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": _alg_ref(name),
            "name": name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": a.primitive,
                    "executionEnvironment": "unknown",
                    "implementationPlatform": "unknown",
                    "certificationLevel": ["unknown"],
                    "cryptoFunctions": FUNCTIONS.get(a.primitive, ["unknown"]),
                    "classicalSecurityLevel": a.classical_bits,
                    "nistQuantumSecurityLevel": a.nist_level,
                },
            },
            "evidence": {"occurrences": [
                {"location": f.location, **({"line": f.line} if f.line else {}),
                 "additionalContext": f"[{f.scanner}] {f.context}: {f.evidence}"[:500]}
                for f in group
            ]},
            "properties": [
                {"name": "pqready:quantumStatus", "value": a.quantum},
                {"name": "pqready:classicalStatus", "value": a.classical},
                {"name": "pqready:maxPriority", "value": f"{worst.priority:.1f}"},
                {"name": "pqready:maxSeverity", "value": worst.severity},
                *([{"name": "pqready:replacement", "value": a.replacement}] if a.replacement else []),
            ],
        })

    # Libraries from manifests, linked to the algorithm they provide
    libs: dict[str, Finding] = {}
    for f in findings:
        if f.scanner == "dependency" and f.purl:
            libs.setdefault(f.purl, f)
    dependencies = []
    for purl, f in sorted(libs.items()):
        name = f.evidence.partition(" ")[0]
        version = purl.partition("@")[2]      # only set when the manifest pins an exact version
        components.append({"type": "library", "bom-ref": purl, "name": name,
                           **({"version": version} if version else {}),
                           "purl": purl, "description": f.context})
        dependencies.append({"ref": purl, "provides": [_alg_ref(f.algorithm.name)]})

    # Network endpoints as protocol assets
    endpoints: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.is_network:
            endpoints[f.location].append(f)
    for loc, group in sorted(endpoints.items()):
        proto = group[0].scanner
        ref = f"crypto/protocol/{proto}/{loc}"
        components.append({
            "type": "cryptographic-asset", "bom-ref": ref, "name": f"{proto.upper()} {loc}",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {"type": proto, "cryptoRefArray": sorted({_alg_ref(f.algorithm.name) for f in group})},
            },
        })
        dependencies.append({"ref": ref, "dependsOn": sorted({_alg_ref(f.algorithm.name) for f in group})})

    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
            "tools": {"components": [{"type": "application", "name": "pqready", "version": __version__}]},
            "component": {"type": "application", "bom-ref": "target", "name": target},
        },
        "components": components,
    }
    if dependencies:
        bom["dependencies"] = dependencies
    return bom
