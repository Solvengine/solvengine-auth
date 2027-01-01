"""Nutzerverwaltung und Audit-Log in der Kunden-DB. Keine Selbstregistrierung: Nutzer legt der
Admin an (einzeln oder per Liste), OIDC legt sie nur innerhalb erlaubter Domains an."""

import re
from dataclasses import dataclass, field

from .store import Store, ts

ROLES = ("user", "admin")
_EMAIL = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")


class UserError(ValueError):
    pass


@dataclass(frozen=True)
class User:
    id: int
    email: str | None
    role: str
    active: bool
    has_password: bool = False
    oidc_bound: bool = False
    created_at: str = ""
    last_login_at: str | None = None
    pending: bool = False
    oidc_email: str | None = None
    oidc_issuer: str | None = None

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def display_email(self) -> str:
        """Für die Anzeige: bestätigte Adresse, sonst die (unbestätigte) Adresse vom Anbieter."""
        return self.email or (f"{self.oidc_email} (unbestätigt)" if self.oidc_email else "(ohne Adresse)")


@dataclass
class BulkResult:
    created: list[User] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)


def normalize_email(email: str) -> str:
    e = (email or "").strip().lower()
    if len(e) > 254 or not _EMAIL.match(e):
        raise UserError("keine gültige E-Mail-Adresse")
    return e


def _user(row: dict | None) -> User | None:
    if row is None:
        return None
    return User(id=int(row["id"]), email=row["email"], role=row["role"], active=bool(row["active"]),
                has_password=bool(row["password_hash"]), oidc_bound=bool(row["oidc_subject"]),
                created_at=row["created_at"], last_login_at=row["last_login_at"], pending=bool(row["pending"]),
                oidc_email=row["oidc_email"], oidc_issuer=row["oidc_issuer"])


def audit(store: Store, action: str, actor_id: int | None = None, target_id: int | None = None,
          detail: str = "") -> None:
    """Fachliches Protokoll (wer hat wann was getan) in der Kunden-DB. Nie Tokens oder Links."""
    store.run("INSERT INTO auth_audit_log (at, actor_id, action, target_id, detail) VALUES (?, ?, ?, ?, ?)",
              (ts(), actor_id, action, target_id, detail or None))


def audit_entries(store: Store, limit: int = 200) -> list[dict]:
    return store.query(
        "SELECT a.id, a.at, a.action, a.detail, a.actor_id, a.target_id, au.email AS actor_email, "
        "tu.email AS target_email FROM auth_audit_log a "
        "LEFT JOIN auth_users au ON au.id = a.actor_id LEFT JOIN auth_users tu ON tu.id = a.target_id "
        "ORDER BY a.id DESC LIMIT ?", (limit,))


def purge_audit(store: Store, retention_days: int) -> int:
    if retention_days <= 0:
        return 0
    return store.run("DELETE FROM auth_audit_log WHERE at < ?", (ts(days=-retention_days),))


def get(store: Store, user_id: int) -> User | None:
    return _user(store.one("SELECT * FROM auth_users WHERE id = ?", (user_id,)))


def get_by_email(store: Store, email: str) -> User | None:
    try:
        e = normalize_email(email)
    except UserError:
        return None
    return _user(store.one("SELECT * FROM auth_users WHERE email = ?", (e,)))


def list_all(store: Store) -> list[User]:
    return [_user(r) for r in store.query("SELECT * FROM auth_users ORDER BY email")]


def create(store: Store, email: str, role: str = "user", actor_id: int | None = None) -> User:
    e = normalize_email(email)
    if role not in ROLES:
        raise UserError(f"unbekannte Rolle {role!r}")
    if store.one("SELECT id FROM auth_users WHERE email = ?", (e,)):
        raise UserError("existiert bereits")
    try:
        uid = store.insert("INSERT INTO auth_users (email, role, active, created_at) VALUES (?, ?, 1, ?)", (e, role, ts()))
    except Exception as exc:  # paralleler erster Request: UNIQUE-Verletzung statt 500
        if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
            raise UserError("existiert bereits") from exc
        raise
    audit(store, "user_created", actor_id, uid, f"Rolle {role}")
    return get(store, uid)


def bulk_create(store: Store, text: str, actor_id: int | None = None) -> BulkResult:
    """Eine Adresse je Zeile oder durch ';' getrennt; optional ', admin' für die Rolle."""
    result = BulkResult()
    for entry in (p.strip() for line in text.splitlines() for p in line.split(";")):
        if not entry:
            continue
        email, _, role = (x.strip() for x in entry.partition(","))
        try:
            result.created.append(create(store, email, role.lower() or "user", actor_id))
        except UserError as exc:
            result.skipped.append((email, str(exc)))
    return result


def _other_active_admins(store: Store, user_id: int) -> int:
    row = store.one("SELECT COUNT(*) AS n FROM auth_users WHERE role = 'admin' AND active = 1 AND id <> ?", (user_id,))
    return int(row["n"])


def _require(store: Store, user_id: int) -> User:
    u = get(store, user_id)
    if u is None:
        raise UserError("Nutzer nicht gefunden")
    return u


def set_role(store: Store, user_id: int, role: str, actor_id: int | None = None) -> None:
    if role not in ROLES:
        raise UserError(f"unbekannte Rolle {role!r}")
    u = _require(store, user_id)
    if u.role == role:
        return
    if u.is_admin and u.active and _other_active_admins(store, user_id) == 0:
        raise UserError("der letzte aktive Admin kann nicht herabgestuft werden")
    store.run("UPDATE auth_users SET role = ? WHERE id = ?", (role, user_id))
    audit(store, "role_changed", actor_id, user_id, f"{u.role} → {role}")


def set_active(store: Store, user_id: int, active: bool, actor_id: int | None = None) -> None:
    u = _require(store, user_id)
    if u.active == active and not u.pending:
        return
    if not active and u.is_admin and _other_active_admins(store, user_id) == 0:
        raise UserError("der letzte aktive Admin kann nicht gesperrt werden")
    store.run("UPDATE auth_users SET active = ?, pending = 0 WHERE id = ?", (1 if active else 0, user_id))
    if not active:
        end_access(store, user_id)
    audit(store, "user_activated" if active else "user_deactivated", actor_id, user_id)


def end_access(store: Store, user_id: int) -> None:
    """Sperren wirkt sofort: alle Sitzungen weg, offene Links widerrufen."""
    store.run("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
    store.run("UPDATE auth_login_tokens SET revoked_at = ? WHERE user_id = ? AND used_at IS NULL "
              "AND revoked_at IS NULL", (ts(), user_id))


def delete(store: Store, user_id: int, actor_id: int | None = None) -> None:
    """Löschanfrage (DSGVO): Konto, Sitzungen und Links weg; das Audit-Log behält nur die ID."""
    u = _require(store, user_id)
    if u.is_admin and u.active and _other_active_admins(store, user_id) == 0:
        raise UserError("der letzte aktive Admin kann nicht gelöscht werden")
    store.run("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
    store.run("DELETE FROM auth_login_tokens WHERE user_id = ?", (user_id,))
    from .kontingent import loesche_nutzer

    loesche_nutzer(store, user_id)
    store.run("DELETE FROM auth_users WHERE id = ?", (user_id,))
    audit(store, "user_deleted", actor_id, user_id)


def ensure_bootstrap_admin(store: Store, email: str) -> None:
    """Erster Admin aus AUTH_BOOTSTRAP_ADMIN — nur solange es keinen aktiven Admin gibt."""
    if not email or store.one("SELECT id FROM auth_users WHERE role = 'admin' AND active = 1"):
        return
    u = get_by_email(store, email)
    if u is None:
        create(store, email, role="admin")
        return
    store.run("UPDATE auth_users SET role = 'admin', active = 1 WHERE id = ?", (u.id,))
    audit(store, "role_changed", None, u.id, "Bootstrap-Admin")


# --- OIDC: Verknüpfung über (Issuer, sub); E-Mail nur, wenn verifiziert ------------------------
PENDING_DAYS = 30


def find_by_oidc(store: Store, issuer: str, subject: str) -> User | None:
    return _user(store.one("SELECT * FROM auth_users WHERE oidc_issuer = ? AND oidc_subject = ?", (issuer, subject)))


def bind_oidc(store: Store, user_id: int, issuer: str, subject: str, claim_email: str | None) -> None:
    store.run("UPDATE auth_users SET oidc_issuer = ?, oidc_subject = ?, oidc_email = ? WHERE id = ?",
              (issuer, subject, claim_email, user_id))
    audit(store, "oidc_linked", user_id, user_id, issuer)


def create_oidc(store: Store, email: str | None, claim_email: str | None, issuer: str, subject: str,
                active: bool) -> User:
    """Just-in-Time-Anlage: aktiv nur bei erlaubter Domain, sonst wartend bis zur Freischaltung.
    Rolle immer user — Admin wird man nur über /admin."""
    uid = store.insert("INSERT INTO auth_users (email, role, active, pending, oidc_issuer, oidc_subject, oidc_email, "
                       "created_at) VALUES (?, 'user', ?, ?, ?, ?, ?, ?)",
                       (email, 1 if active else 0, 0 if active else 1, issuer, subject, claim_email, ts()))
    audit(store, "user_created_oidc", uid, uid, f"{issuer} {'aktiv' if active else 'wartet'}")
    return get(store, uid)


def follow_email(store: Store, user: User, verified_email: str | None, claim_email: str | None) -> User:
    """Adresse beim Anbieter geändert: übernehmen, wenn verifiziert und von niemand anderem belegt."""
    if claim_email != user.oidc_email:
        store.run("UPDATE auth_users SET oidc_email = ? WHERE id = ?", (claim_email, user.id))
    if verified_email and verified_email != user.email:
        if store.one("SELECT id FROM auth_users WHERE email = ? AND id <> ?", (verified_email, user.id)):
            audit(store, "email_change_skipped", user.id, user.id, "Adresse schon vergeben")
        else:
            store.run("UPDATE auth_users SET email = ? WHERE id = ?", (verified_email, user.id))
            audit(store, "email_changed", user.id, user.id)
    return get(store, user.id)


def purge_pending(store: Store, days: int = PENDING_DAYS) -> int:
    """Nie freigeschaltete JIT-Konten verfallen (Datensparsamkeit)."""
    n = store.run("DELETE FROM auth_users WHERE pending = 1 AND active = 0 AND created_at < ?", (ts(days=-days),))
    from .kontingent import loesche_verwaiste

    loesche_verwaiste(store)
    return n
