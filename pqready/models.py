from __future__ import annotations

from dataclasses import dataclass, field

from .algorithms import Algorithm


@dataclass
class Finding:
    algorithm: Algorithm
    scanner: str            # "source", "tls" or "ssh"
    location: str           # file path, or host:port for servers
    line: int = 0
    evidence: str = ""      # the matching line, or what the server said
    context: str = ""       # e.g. "RSA encryption", "key exchange"
    # filled in by risk.score()
    priority: float = 0.0
    severity: str = "info"
    reasons: list[str] = field(default_factory=list)
