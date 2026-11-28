"""Password hashing for the owner's local OAuth approval page."""
import base64
import hashlib
import hmac
import os

N = 1 << 15
R = 8
P = 1
MAXMEM = 128 * 1024 * 1024

def make_password_hash(password: str) -> str:
    if not (14 <= len(password) <= 128):
        raise ValueError("Owner password must be between 14 and 128 characters")
    salt = os.urandom(24)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=N, r=R, p=P, dklen=32, maxmem=MAXMEM)
    return "scrypt$32768$8$1$" + base64.urlsafe_b64encode(salt).decode("ascii") + "$" + base64.urlsafe_b64encode(digest).decode("ascii")

def verify_password(password: str, stored_hash: str) -> bool:
    if not password or len(password) > 128:
        return False
    try:
        algorithm, n, r, p, salt_b64, expected_b64 = stored_hash.strip().split("$")
        if (algorithm, n, r, p) != ("scrypt", "32768", "8", "1"):
            return False
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(expected_b64.encode("ascii"))
        if len(salt) != 24 or len(expected) != 32:
            return False
        calculated = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=N, r=R, p=P, dklen=32, maxmem=MAXMEM)
        return hmac.compare_digest(calculated, expected)
    except (ValueError, TypeError, UnicodeEncodeError):
        return False
