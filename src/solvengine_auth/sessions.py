"""Server-seitige Sitzungen in der Kunden-DB (widerrufbar). Im Cookie steht nur eine zufällige ID,
in der DB ihr Hash. Rolle und Status liest jede Anfrage frisch aus der DB (Rollenwechsel und
Sperren wirken sofort)."""

from .config import ADMIN_IDLE_SECONDS, SESSION_IDLE_SECONDS, SESSION_MAX_SECONDS
from .security import hash_token, new_token
from .store import Store, now, parse_ts, ts
from .users import User, get

TOUCH_EVERY_SECONDS = 60


def create(store: Store, user_id: int) -> tuple[str, str]:
    """Neue Sitzung (immer frische ID beim Login, gegen Session-Fixation). Liefert (id, csrf)."""
    sid, csrf = new_token(), new_token()
    stamp = ts()
    store.run("INSERT INTO auth_sessions (id_hash, user_id, csrf, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
              (hash_token(sid), user_id, csrf, stamp, stamp))
    store.run("UPDATE auth_users SET last_login_at = ? WHERE id = ?", (stamp, user_id))
    return sid, csrf


def load(store: Store, sid: str | None) -> tuple[User, str] | None:
    """(Nutzer, CSRF-Token) einer gültigen Sitzung, sonst None. Abgelaufene Sitzungen werden gelöscht."""
    if not sid:
        return None
    key = hash_token(sid)
    row = store.one("SELECT * FROM auth_sessions WHERE id_hash = ?", (key,))
    if row is None:
        return None
    user = get(store, int(row["user_id"]))
    current = now()
    idle = (current - parse_ts(row["last_seen_at"])).total_seconds()
    age = (current - parse_ts(row["created_at"])).total_seconds()
    limit = ADMIN_IDLE_SECONDS if user is not None and user.is_admin else SESSION_IDLE_SECONDS
    if user is None or not user.active or idle > limit or age > SESSION_MAX_SECONDS:
        store.run("DELETE FROM auth_sessions WHERE id_hash = ?", (key,))
        return None
    if idle > TOUCH_EVERY_SECONDS:
        store.run("UPDATE auth_sessions SET last_seen_at = ? WHERE id_hash = ?", (ts(current), key))
    return user, row["csrf"]


def destroy(store: Store, sid: str | None) -> None:
    if sid:
        store.run("DELETE FROM auth_sessions WHERE id_hash = ?", (hash_token(sid),))


def purge(store: Store) -> None:
    """Aufräumen beim Start: Sitzungen über der Höchstdauer, alte Login-Tokens."""
    store.run("DELETE FROM auth_sessions WHERE created_at < ?", (ts(seconds=-SESSION_MAX_SECONDS),))
    store.run("DELETE FROM auth_login_tokens WHERE expires_at < ?", (ts(days=-7),))
