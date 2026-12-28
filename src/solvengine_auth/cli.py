"""Kommandozeile des Auth-Moduls (im App-Container: python -m solvengine_auth …).

login-link <email> [--create] [--ttl MIN]
    Gibt einen Einmal-Anmeldelink aus, ungebunden (gilt auf jedem Gerät, wie eine Einladung),
    höchstens 15 Minuten. Für automatische Tests nach dem Deploy (E2E): die Plattform ruft ihn
    nur auf Staging und nur für den Testnutzer aus E2E_USER_EMAIL auf. Nie für Admins.
    --create legt den Nutzer mit Rolle user an, falls er fehlt.

set-role <email> <user|admin> [--create]
    Setzt die Rolle eines bestehenden Kontos; --create legt das Konto mit dieser Rolle an, falls es
    fehlt (weiterer Admin). Der Weg für den Betreiber, wenn /admin nicht reicht (kein Admin erreichbar,
    Einrichtung vor der Übergabe). Regeln und Audit-Eintrag kommen aus users.create / users.set_role
    (der letzte aktive Admin bleibt Admin); dazu je Vorgang der Audit-Eintrag role_set_cli und eine Zeile im
    Betriebslog, nur mit der Nutzer-ID. Ein gesperrtes oder wartendes Konto bekommt die Rolle, bleibt aber
    gesperrt (active=0, Hinweis auf stderr): Entsperren kann die Kommandozeile nicht.
"""

import argparse
import sys
from collections.abc import Mapping

from . import tokens, users
from .config import AuthSettings, ConfigError
from .core import event
from .store import Store, connect

MAX_TTL_MIN = 15


def _login_link(store: Store, settings: AuthSettings, email: str, create: bool, ttl: int) -> int:
    if not 1 <= ttl <= MAX_TTL_MIN:
        print(f"--ttl muss zwischen 1 und {MAX_TTL_MIN} Minuten liegen", file=sys.stderr)
        return 2
    user = users.get_by_email(store, email)
    if user is None and create:
        user = users.create(store, email)
    if user is None:
        print("Nutzer unbekannt (mit --create anlegen)", file=sys.stderr)
        return 1
    if user.role != "user":
        print("Kein Link für Admin-Konten — nur für einen eigenen Testnutzer", file=sys.stderr)
        return 1
    if not user.active:
        print("Nutzer ist gesperrt", file=sys.stderr)
        return 1
    token = tokens.issue(store, user.id, "magic", ttl)
    users.audit(store, "login_link_cli", None, user.id, f"{ttl} min")
    print(f"{settings.base_url}/auth/magic#t={token}")
    return 0


def _set_role(store: Store, email: str, role: str, create: bool) -> int:
    try:
        users.normalize_email(email)
        user = users.get_by_email(store, email)
        if user is None:
            if not create:
                print("Nutzer unbekannt (mit --create anlegen)", file=sys.stderr)
                return 1
            user, result = users.create(store, email, role), "created"
        elif user.role == role:
            result = "unchanged"
        else:
            users.set_role(store, user.id, role)
            result = "changed"
    except users.UserError as exc:
        print(f"Nicht geändert: {exc}", file=sys.stderr)
        return 1
    # Die Rolle wird auch bei einem nicht aktiven Konto gesetzt; Entsperren bleibt Sache von /admin.
    active = 1 if user.active else 0
    users.audit(store, "role_set_cli", None, user.id, f"{role} {result}")
    event("cli_role_set", user_id=user.id, role=role, result=result, active=active)
    print(f"user_id={user.id} role={role} result={result} active={active}")
    if not active:
        state = "wartet auf Freischaltung" if user.pending else "ist gesperrt"
        print(f"Hinweis: Das Konto {state} und kann sich so nicht anmelden (freischalten unter /admin).",
              file=sys.stderr)
    return 0


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None, store: Store | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m solvengine_auth")
    sub = p.add_subparsers(dest="cmd", required=True)
    ll = sub.add_parser("login-link", help="Einmal-Anmeldelink für einen Testnutzer ausgeben")
    ll.add_argument("email")
    ll.add_argument("--create", action="store_true", help="Nutzer mit Rolle user anlegen, falls er fehlt")
    ll.add_argument("--ttl", type=int, default=5, help=f"Gültigkeit in Minuten (1–{MAX_TTL_MIN}, Standard 5)")
    sr = sub.add_parser("set-role", help="Rolle eines Kontos setzen, mit --create weiteren Admin anlegen")
    sr.add_argument("email")
    sr.add_argument("role", choices=users.ROLES)
    sr.add_argument("--create", action="store_true", help="Konto mit dieser Rolle anlegen, falls es fehlt")
    args = p.parse_args(argv)
    try:
        settings = AuthSettings.from_env(env)
    except ConfigError as exc:
        print(f"Konfiguration: {exc}", file=sys.stderr)
        return 2
    own = store is None
    store = store or connect(settings.database_url, settings.sqlite_path)
    try:
        if args.cmd == "set-role":
            return _set_role(store, args.email, args.role, args.create)
        return _login_link(store, settings, args.email, args.create, args.ttl)
    finally:
        if own:
            store.close()
