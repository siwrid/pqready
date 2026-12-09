"""Card tokenization service (deliberately vulnerable demo code)."""
import hashlib

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA

VAULT_KEY = RSA.generate(2048)


def encrypt_pan(pan: str) -> bytes:
    # Card numbers must stay confidential for the full retention period.
    cipher = PKCS1_OAEP.new(VAULT_KEY.publickey())
    return cipher.encrypt(pan.encode())


def fingerprint(pan: str) -> str:
    return hashlib.sha1(pan.encode()).hexdigest()


def encrypt_receipt(key: bytes, data: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).encrypt(data)
