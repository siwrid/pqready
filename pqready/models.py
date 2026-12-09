from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .algorithms import Algorithm


@dataclass
class Finding:
    algorithm: Algorithm
    scanner: str            # "source" | "dependency" | "tls" | "ssh"
    location: str           # file path, or host:port for network scanners
    line: int = 0
    evidence: str = ""      # the matched snippet or handshake detail
    context: str = ""       # e.g. "certificate public key", "key exchange"
    purl: str = ""          # package URL, for dependency findings
    # filled in by risk.score()
    priority: float = 0.0
    severity: str = "info"
    reasons: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        key = f"{self.algorithm.name}|{self.scanner}|{self.location}|{self.line}|{self.context}"
        return hashlib.sha256(key.encode()).hexdigest()[:12]

    @property
    def is_network(self) -> bool:
        return self.scanner in ("tls", "ssh")
