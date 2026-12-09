"""Session tokens and service identity (deliberately vulnerable demo code)."""
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SERVICE_KEY = Ed25519PrivateKey.generate()


def issue(user_id: str, private_pem: bytes) -> str:
    return jwt.encode({"sub": user_id}, private_pem, algorithm="RS256")
