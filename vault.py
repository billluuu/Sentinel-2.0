"""Passphrase-based authenticated encryption (AES-256-GCM + scrypt)."""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"SNTL1"
SALT_LEN, NONCE_LEN = 16, 12
N, R, P = 2 ** 15, 8, 1


class DecryptionError(Exception):
    pass


def _derive(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=N, r=R, p=P).derive(passphrase.encode())


def encrypt(data: bytes, passphrase: str) -> bytes:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    ct = AESGCM(_derive(passphrase, salt)).encrypt(nonce, data, MAGIC)
    return MAGIC + salt + nonce + ct


def decrypt(blob: bytes, passphrase: str) -> bytes:
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + SALT_LEN + NONCE_LEN + 16:
        raise DecryptionError("Not a Sentinel encrypted file.")
    body = blob[len(MAGIC):]
    salt, nonce, ct = body[:SALT_LEN], body[SALT_LEN:SALT_LEN + NONCE_LEN], body[SALT_LEN + NONCE_LEN:]
    try:
        return AESGCM(_derive(passphrase, salt)).decrypt(nonce, ct, MAGIC)
    except InvalidTag:
        raise DecryptionError("Wrong passphrase, or the file was modified.") from None
