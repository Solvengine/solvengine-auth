"""python -m solvengine_auth login-link — Einmal-Link für automatische Tests (E2E nach dem Deploy).

Läuft nur dort, wo man ohnehin Zugriff auf die Kunden-DB hat (im App-Container); die Plattform
ruft ihn nur auf Staging und nur für den Testnutzer aus E2E_USER_EMAIL auf."""

from solvengine_auth import users
from solvengine_auth.cli import main

from helpers import SECRET, make, redeem, token_of

ENV = {"AUTH_MODE": "magic", "SESSION_SECRET": SECRET, "APP_BASE_URL": "https://testserver",
       "SMTP_URL": "smtp://u:p@mail.example.org:587", "MAIL_FROM": "Test <noreply@mail.example.org>"}


def run(store, capsys, *argv):
    code = main(list(argv), env=ENV, store=store)
    out = capsys.readouterr()
    return code, out.out.strip(), out.err


def test_link_logs_in_from_any_device(store, capsys):
    users.create(store, "e2e@example.org")
    code, link, _ = run(store, capsys, "login-link", "e2e@example.org")
    assert code == 0 and link.startswith("https://testserver/auth/magic#t=")
    _, client, _ = make(store)  # frisches Gerät ohne Vor-Sitzung: ungebundener Link gilt trotzdem
    assert redeem(client, token_of(link)).status_code == 303
    assert client.get("/").json()["email"] == "e2e@example.org"


def test_link_is_single_use(store, capsys):
    users.create(store, "e2e@example.org")
    _, link, _ = run(store, capsys, "login-link", "e2e@example.org")
    _, first, _ = make(store)
    assert redeem(first, token_of(link)).status_code == 303
    _, second, _ = make(store)
    assert redeem(second, token_of(link)).status_code == 400


def test_unknown_user_fails_without_create(store, capsys):
    code, out, err = run(store, capsys, "login-link", "fremd@example.org")
    assert code != 0 and out == "" and "unbekannt" in err
    assert users.get_by_email(store, "fremd@example.org") is None


def test_create_adds_plain_user_once(store, capsys):
    assert run(store, capsys, "login-link", "e2e@example.org", "--create")[0] == 0
    assert run(store, capsys, "login-link", "e2e@example.org", "--create")[0] == 0
    u = users.get_by_email(store, "e2e@example.org")
    assert u.role == "user" and u.active


def test_refuses_admins_and_inactive_users(store, capsys):
    users.create(store, "chefin@example.org", role="admin")
    code, _, err = run(store, capsys, "login-link", "chefin@example.org")
    assert code != 0 and "Admin" in err
    u = users.create(store, "weg@example.org")
    users.set_active(store, u.id, False)
    assert run(store, capsys, "login-link", "weg@example.org")[0] != 0


def test_short_ttl_and_audit_entry(store, capsys):
    users.create(store, "e2e@example.org")
    run(store, capsys, "login-link", "e2e@example.org")
    row = store.one("SELECT created_at, expires_at FROM auth_login_tokens")
    from solvengine_auth.store import parse_ts
    assert (parse_ts(row["expires_at"]) - parse_ts(row["created_at"])).total_seconds() < 5 * 60 + 1
    assert "login_link_cli" in [e["action"] for e in users.audit_entries(store)]
    assert run(store, capsys, "login-link", "e2e@example.org", "--ttl", "16")[0] != 0

