"""Time-based one-time passwords (RFC 6238), standard library only."""
import base64
import hashlib
import hmac
import secrets
import struct
import time


def new_secret(length: int = 20) -> str:
    return base64.b32encode(secrets.token_bytes(length)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    secret = secret.replace(" ", "").upper()
    return base64.b32decode(secret + "=" * (-len(secret) % 8))


def code(secret: str, at: float = None, digits: int = 6, period: int = 30) -> str:
    counter = int((time.time() if at is None else at) // period)
    mac = hmac.new(_key(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** digits).zfill(digits)


def verify(secret: str, candidate: str, window: int = 1, period: int = 30) -> bool:
    now = time.time()
    return any(hmac.compare_digest(code(secret, now + step * period, period=period),
                                   candidate.strip())
               for step in range(-window, window + 1))


def uri(secret: str, account: str, issuer: str = "Sentinel") -> str:
    return f"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}"
