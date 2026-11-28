"""Passwörter im Modus local: argon2id, Regeln nach NIST SP 800-63B (Länge statt Zeichenklassen,
Abgleich mit häufigen Passwörtern, keine externe Abfrage)."""

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_LEN, MAX_LEN = 12, 128
_hasher = PasswordHasher()  # argon2id mit den Standardparametern der Bibliothek (RFC 9106)

# Häufige Passwörter und Muster ab 12 Zeichen (kürzere scheitern ohnehin an der Länge)
COMMON = {
    "password1234", "passwort1234", "123456789012", "1234567890123", "qwertzuiopü", "qwertyuiop12",
    "qwertzuiop12", "iloveyou1234", "abcdefghijkl", "abc123abc123", "000000000000", "111111111111",
    "123123123123", "passwordpassword", "passwortpasswort", "letmein12345", "welcome12345",
    "willkommen123", "willkommen1234", "sommer202020", "hallo1234567", "geheim123456", "changeme1234",
    "administrator", "administrator1", "adminadmin123", "trustno1trustno1", "football1234",
    "monkey123456", "dragon123456", "sunshine1234", "princess1234", "1q2w3e4r5t6y", "1qaz2wsx3edc",
    "zaq12wsxcde3", "qwerty123456", "asdfghjkl123", "password123!", "passwort123!", "p@ssw0rd1234",
}


class PolicyError(ValueError):
    pass


def check_policy(password: str, email: str = "") -> None:
    pw = password or ""
    if len(pw) < MIN_LEN:
        raise PolicyError(f"Das Passwort muss mindestens {MIN_LEN} Zeichen haben.")
    if len(pw) > MAX_LEN:
        raise PolicyError(f"Das Passwort darf höchstens {MAX_LEN} Zeichen haben.")
    low = pw.lower()
    if low in COMMON or len(set(low)) <= 2:
        raise PolicyError("Dieses Passwort ist zu häufig, bitte ein anderes wählen.")
    local = email.split("@")[0].lower() if email else ""
    if local and len(local) >= 4 and (local in low or low in local):
        raise PolicyError("Das Passwort darf die E-Mail-Adresse nicht enthalten.")
    for part in (p for p in local.replace("-", ".").replace("_", ".").split(".") if len(p) >= 4):
        if part in low:
            raise PolicyError("Das Passwort darf die E-Mail-Adresse nicht enthalten.")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored_hash: str | None, password: str) -> bool:
    if not stored_hash:
        # gleiche Rechenzeit wie bei vorhandenem Konto (kein Timing-Hinweis auf Konten)
        _hasher.hash(password or "-")
        return False
    try:
        return _hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
