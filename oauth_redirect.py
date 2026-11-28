"""One-time owner consent retry helper. Stores a short-lived, encrypted-at-rest
redirect handle instead of replaying credentials on duplicate submissions."""
import base64
import hashlib
import hmac
import secrets
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken


def make_cipher(secret: bytes) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret + b":oauth-redirect-v1").digest()))


def valid_redirect_destination(destination: str) -> bool:
    # DCR already restricts redirect URIs. Ensure stored result is equally safe.
    parsed = urlsplit(destination)
    return (
        parsed.scheme == "https"
        and parsed.hostname == "chatgpt.com"
        and parsed.port in (None, 443)
        and not parsed.username and not parsed.password and not parsed.fragment
    ) or (
        parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1")
        and not parsed.username and not parsed.password and not parsed.fragment
    )
