"""Einmal-Links (Login per E-Mail, Passwort-Reset). In der DB nur der Hash, einmal einlösbar,
mit Ablaufzeit; Login-Links an die anfragende Sitzung gebunden (binding_hash), Einladungen des
Admins ungebunden (binding_hash leer)."""

from .security import equal, hash_token, keyed, new_code, new_token
from .store import Store, ts

MAX_CODE_ATTEMPTS = 5


def issue(store: Store, user_id: int, purpose: str, ttl_min: int, binding: str = "") -> str:
    """Neues Token; ältere offene Tokens gleichen Zwecks für diesen Nutzer werden widerrufen."""
    revoke_open(store, user_id, purpose)
    token = new_token()
    store.run("INSERT INTO auth_login_tokens (token_hash, user_id, purpose, binding_hash, created_at, expires_at) "
              "VALUES (?, ?, ?, ?, ?, ?)",
              (hash_token(token), user_id, purpose, hash_token(binding) if binding else "", ts(), ts(minutes=ttl_min)))
    return token


def revoke_open(store: Store, user_id: int, purpose: str | None = None) -> int:
    sql = "UPDATE auth_login_tokens SET revoked_at = ? WHERE user_id = ? AND used_at IS NULL AND revoked_at IS NULL"
    params: tuple = (ts(), user_id)
    if purpose:
        sql += " AND purpose = ?"
        params += (purpose,)
    return store.run(sql, params)


def count_open(store: Store, user_id: int) -> int:
    row = store.one("SELECT COUNT(*) AS n FROM auth_login_tokens WHERE user_id = ? AND used_at IS NULL "
                    "AND revoked_at IS NULL AND expires_at > ?", (user_id, ts()))
    return int(row["n"])


def find_valid(store: Store, token: str, purpose: str) -> dict | None:
    if not token or len(token) > 200:
        return None
    return store.one("SELECT * FROM auth_login_tokens WHERE token_hash = ? AND purpose = ? AND used_at IS NULL "
                     "AND revoked_at IS NULL AND expires_at > ?", (hash_token(token), purpose, ts()))


def bound_to(row: dict, binding: str | None) -> bool:
    """Ungebundene Tokens (Einladung) gelten überall, gebundene nur in der anfragenden Sitzung."""
    if not row["binding_hash"]:
        return True
    return bool(binding) and equal(row["binding_hash"], hash_token(binding))


def consume(store: Store, row: dict) -> bool:
    """Atomar einlösen: nur der erste Aufruf gewinnt (auch bei parallelen Anfragen)."""
    return store.run("UPDATE auth_login_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL "
                     "AND revoked_at IS NULL", (ts(), row["token_hash"])) == 1


def assign_code(store: Store, token: str, secret: str) -> str:
    """Sechsstelliger Code zum Link (steht in der Mail): einzulösen nur am anfragenden Gerät (binding)."""
    code = new_code()
    store.run("UPDATE auth_login_tokens SET code_hash = ?, code_attempts = 0 WHERE token_hash = ?",
              (keyed(secret, code + hash_token(token)), hash_token(token)))
    return code


def redeem_code(store: Store, binding: str, code: str, secret: str) -> dict | None:
    """Code aus der Mail am anfragenden Gerät: passendes offenes Token dieser Sitzung einlösen. Nach
    MAX_CODE_ATTEMPTS Fehlversuchen wird das Token widerrufen."""
    if not binding:
        return None
    rows = store.query("SELECT * FROM auth_login_tokens WHERE binding_hash = ? AND purpose = 'magic' "
                       "AND code_hash IS NOT NULL AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?",
                       (hash_token(binding), ts()))
    for row in rows:
        if equal(row["code_hash"], keyed(secret, (code or "").strip() + row["token_hash"])):
            return row if consume(store, row) else None
    for row in rows:
        attempts = int(row["code_attempts"]) + 1
        revoked = ts() if attempts >= MAX_CODE_ATTEMPTS else None
        store.run("UPDATE auth_login_tokens SET code_attempts = ?, revoked_at = COALESCE(?, revoked_at) "
                  "WHERE token_hash = ?", (attempts, revoked, row["token_hash"]))
    return None
