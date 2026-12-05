"""Zufallswerte und Hashes. Tokens verlassen den Server nur im Link, in der DB steht der Hash."""

import hashlib
import hmac
import secrets


def new_token() -> str:
    """256 Bit Zufall, URL-tauglich (Anforderung: mindestens 128 Bit)."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_code() -> str:
    """Sechsstelliger Code in der Anmelde-Mail — einzugeben am Gerät, das die Anmeldung gestartet hat."""
    return f"{secrets.randbelow(10**6):06d}"


def keyed(secret: str, value: str) -> str:
    """HMAC mit dem SESSION_SECRET: pseudonyme Schlüssel (Rate-Limit) und Code-Hashes."""
    return hmac.new(secret.encode(), value.encode(), hashlib.sha256).hexdigest()


def equal(a: str | None, b: str | None) -> bool:
    return bool(a) and bool(b) and hmac.compare_digest(a, b)
