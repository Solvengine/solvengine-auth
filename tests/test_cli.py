"""python -m solvengine_auth login-link — Einmal-Link für automatische Tests (E2E nach dem Deploy).

Läuft nur dort, wo man ohnehin Zugriff auf die Kunden-DB hat (im App-Container); die Plattform
ruft ihn nur auf Staging und nur für den Testnutzer aus E2E_USER_EMAIL auf."""

import os
import subprocess
import sys

import pytest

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



# --- set-role: weiteren Admin anlegen, Rolle eines Kontos ändern (Issue #4) -----------------------

def test_set_role_create_adds_further_admin(store, capsys):
    users.create(store, "chefin@example.org", role="admin")
    code, out, _ = run(store, capsys, "set-role", "zweite@example.org", "admin", "--create")
    u = users.get_by_email(store, "zweite@example.org")
    assert code == 0 and u.role == "admin" and u.active
    assert "zweite@example.org" not in out and f"user_id={u.id}" in out


def test_set_role_unknown_user_fails_without_create(store, capsys):
    code, out, err = run(store, capsys, "set-role", "fremd@example.org", "admin")
    assert code != 0 and out == "" and "unbekannt" in err
    assert users.get_by_email(store, "fremd@example.org") is None


def test_set_role_changes_existing_account_both_ways(store, capsys):
    users.create(store, "chefin@example.org", role="admin")
    u = users.create(store, "anna@example.org")
    assert run(store, capsys, "set-role", "anna@example.org", "admin")[0] == 0
    assert users.get(store, u.id).role == "admin"
    assert run(store, capsys, "set-role", "anna@example.org", "user", "--create")[0] == 0
    assert users.get(store, u.id).role == "user"
    assert [e["detail"] for e in users.audit_entries(store) if e["action"] == "role_changed"] == [
        "admin → user", "user → admin"]


def test_set_role_keeps_last_active_admin(store, capsys):
    u = users.create(store, "chefin@example.org", role="admin")
    code, out, err = run(store, capsys, "set-role", "chefin@example.org", "user")
    assert code != 0 and out == "" and "letzte aktive Admin" in err
    assert users.get(store, u.id).role == "admin"


def test_set_role_rejects_unknown_role_and_bad_address(store, capsys):
    with pytest.raises(SystemExit):
        main(["set-role", "anna@example.org", "chef"], env=ENV, store=store)
    capsys.readouterr()
    code, _, err = run(store, capsys, "set-role", "kaputt", "admin", "--create")
    assert code != 0 and "E-Mail" in err


def test_set_role_logs_one_line_with_id_only(store, capsys, caplog):
    users.create(store, "chefin@example.org", role="admin")
    u = users.create(store, "anna@example.org")
    with caplog.at_level("INFO", logger="solvengine_auth"):
        run(store, capsys, "set-role", "anna@example.org", "admin")
        run(store, capsys, "set-role", "neu@example.org", "admin", "--create")
        run(store, capsys, "set-role", "anna@example.org", "admin")  # keine Änderung, trotzdem Nachweis
    neu = users.get_by_email(store, "neu@example.org")
    assert [r.getMessage() for r in caplog.records] == [
        f"auth cli_role_set user_id={u.id} role=admin result=changed active=1",
        f"auth cli_role_set user_id={neu.id} role=admin result=created active=1",
        f"auth cli_role_set user_id={u.id} role=admin result=unchanged active=1",
    ]
    assert "@" not in caplog.text


def test_set_role_failure_logs_nothing(store, capsys, caplog):
    users.create(store, "chefin@example.org", role="admin")
    with caplog.at_level("INFO", logger="solvengine_auth"):
        run(store, capsys, "set-role", "chefin@example.org", "user")
        run(store, capsys, "set-role", "fremd@example.org", "admin")
    assert caplog.records == []


def test_command_line_process_shows_the_log_line(tmp_path):
    """Echter Aufruf wie im Container: die Nachweis-Zeile muss ohne Logging-Konfiguration der App erscheinen."""
    fremd = ("AUTH_", "SESSION_", "DATABASE_URL", "APP_BASE_URL", "SMTP_", "MAIL_", "MAGIC_", "MIXED_", "OIDC_", "CF_")
    env = {k: v for k, v in os.environ.items() if not k.startswith(fremd)}
    env.update(ENV, AUTH_SQLITE_PATH=str(tmp_path / "auth.sqlite"))
    r = subprocess.run([sys.executable, "-m", "solvengine_auth", "set-role", "zweite@example.org", "admin",
                        "--create"], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "auth cli_role_set user_id=1 role=admin result=created active=1" in r.stderr
    assert "zweite@example.org" not in r.stdout + r.stderr


def test_set_role_on_blocked_account_sets_role_and_says_so(store, capsys, caplog):
    users.create(store, "chefin@example.org", role="admin")
    u = users.create(store, "weg@example.org")
    users.set_active(store, u.id, False)
    with caplog.at_level("INFO", logger="solvengine_auth"):
        code, out, err = run(store, capsys, "set-role", "weg@example.org", "admin")
    after = users.get(store, u.id)
    assert code == 0 and after.role == "admin" and not after.active  # Rolle gesetzt, nicht entsperrt
    assert out == f"user_id={u.id} role=admin result=changed active=0"
    assert "gesperrt" in err and "nicht anmelden" in err and "weg@example.org" not in err
    assert [r.getMessage() for r in caplog.records] == [
        f"auth cli_role_set user_id={u.id} role=admin result=changed active=0"]
    code, out, err = run(store, capsys, "set-role", "weg@example.org", "admin")
    assert code == 0 and out.endswith("result=unchanged active=0") and "gesperrt" in err


def test_set_role_on_pending_account_says_it_waits(store, capsys):
    users.create(store, "chefin@example.org", role="admin")
    u = users.create_oidc(store, "wartet@example.org", "wartet@example.org", "https://idp.example.org", "sub-1",
                          active=False)
    code, out, err = run(store, capsys, "set-role", "wartet@example.org", "admin")
    after = users.get(store, u.id)
    assert code == 0 and after.role == "admin" and after.pending and not after.active
    assert out.endswith("result=changed active=0")
    assert "wartet auf Freischaltung" in err and "nicht anmelden" in err


def test_set_role_active_account_has_no_hint(store, capsys):
    users.create(store, "chefin@example.org", role="admin")
    code, out, err = run(store, capsys, "set-role", "anna@example.org", "admin", "--create")
    assert code == 0 and out.endswith("result=created active=1") and err == ""


def test_set_role_writes_own_audit_entry(store, capsys):
    """Der Weg ist im Audit-Log erkennbar: ein per Kommandozeile angelegter Admin ist kein Bootstrap-Admin."""
    users.create(store, "chefin@example.org", role="admin")
    run(store, capsys, "set-role", "zweite@example.org", "admin", "--create")
    run(store, capsys, "set-role", "zweite@example.org", "user")
    run(store, capsys, "set-role", "zweite@example.org", "user")
    run(store, capsys, "set-role", "fremd@example.org", "admin")  # gescheitert: kein Eintrag
    u = users.get_by_email(store, "zweite@example.org")
    rows = [e for e in users.audit_entries(store) if e["action"] == "role_set_cli"]
    assert [(e["target_id"], e["actor_id"], e["detail"]) for e in reversed(rows)] == [
        (u.id, None, "admin created"), (u.id, None, "user changed"), (u.id, None, "user unchanged")]


def test_set_role_finds_account_regardless_of_case_and_spaces(store, capsys):
    users.create(store, "chefin@example.org", role="admin")
    u = users.create(store, "anna@example.org")
    code, out, _ = run(store, capsys, "set-role", "  Anna@Example.ORG ", "admin", "--create")
    assert code == 0 and out == f"user_id={u.id} role=admin result=changed active=1"
    assert len(users.list_all(store)) == 2


def test_set_role_keeps_last_active_admin_when_other_admin_is_blocked(store, capsys):
    a = users.create(store, "chefin@example.org", role="admin")
    b = users.create(store, "zweite@example.org", role="admin")
    users.set_active(store, b.id, False)
    code, out, err = run(store, capsys, "set-role", "chefin@example.org", "user")
    assert code != 0 and out == "" and "letzte aktive Admin" in err
    assert users.get(store, a.id).role == "admin"
    assert [e for e in users.audit_entries(store) if e["action"] == "role_set_cli"] == []


def test_set_role_bad_address_without_create_names_the_format(store, capsys):
    code, out, err = run(store, capsys, "set-role", "kaputt", "admin")
    assert code != 0 and out == "" and "E-Mail" in err and "unbekannt" not in err
