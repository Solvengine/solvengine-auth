"""Rate-Limit je Adresse und je IP, in der Kunden-DB (überlebt Neustarts, gilt für alle Worker).
Gespeichert wird nur ein HMAC der Adresse bzw. IP, nie der Klartext."""

from .security import keyed
from .store import Store, ts


class RateLimiter:
    def __init__(self, store: Store, secret: str):
        self.store, self.secret = store, secret

    def hit(self, kind: str, value: str, limit: int, window_s: int) -> bool:
        """Zählt einen Versuch. False, wenn im Fenster schon `limit` Versuche waren (dann nicht gezählt)."""
        key = f"{kind}:{keyed(self.secret, (value or '').lower())[:32]}"
        self.store.run("DELETE FROM auth_attempts WHERE at < ?", (ts(days=-1),))
        n = self.store.one("SELECT COUNT(*) AS n FROM auth_attempts WHERE key = ? AND at > ?",
                           (key, ts(seconds=-window_s)))["n"]
        if int(n) >= limit:
            return False
        self.store.run("INSERT INTO auth_attempts (key, at) VALUES (?, ?)", (key, ts()))
        return True
