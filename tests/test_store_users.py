import pytest

from solvengine_auth import users
from solvengine_auth.store import connect


def test_schema_is_idempotent(store):
    store.migrate()
    store.migrate()
    assert store.one("SELECT COUNT(*) AS n FROM auth_users")["n"] == 0


def test_tables_carry_the_auth_prefix(store):
    for t in ("auth_users", "auth_sessions", "auth_login_tokens", "auth_audit_log"):
        assert store.one(f"SELECT COUNT(*) AS n FROM {t}")["n"] == 0


def test_create_user_normalises_email_and_audits(store):
    u = users.create(store, "  Anna@Example.ORG ", actor_id=None)
    assert u.email == "anna@example.org" and u.role == "user" and u.active
    log = users.audit_entries(store)
    assert log[0]["action"] == "user_created" and log[0]["target_id"] == u.id


def test_duplicate_email_is_rejected(store):
    users.create(store, "anna@example.org")
    with pytest.raises(users.UserError, match="existiert"):
        users.create(store, "ANNA@example.org")


@pytest.mark.parametrize("bad", ["", "kein-at", "a@b", "a b@example.org", "x" * 250 + "@example.org"])
def test_invalid_email_is_rejected(store, bad):
    with pytest.raises(users.UserError):
        users.create(store, bad)


def test_role_must_be_known(store):
    with pytest.raises(users.UserError, match="Rolle"):
        users.create(store, "a@example.org", role="root")


def test_set_role_and_deactivate(store):
    admin = users.create(store, "chefin@example.org", role="admin")
    u = users.create(store, "anna@example.org")
    users.set_role(store, u.id, "admin", actor_id=admin.id)
    assert users.get(store, u.id).role == "admin"
    users.set_active(store, u.id, False, actor_id=admin.id)
    assert users.get(store, u.id).active is False
    actions = [e["action"] for e in users.audit_entries(store)]
    assert "role_changed" in actions and "user_deactivated" in actions


def test_last_active_admin_cannot_be_demoted_or_deactivated(store):
    admin = users.create(store, "chefin@example.org", role="admin")
    with pytest.raises(users.UserError, match="letzte"):
        users.set_role(store, admin.id, "user", actor_id=admin.id)
    with pytest.raises(users.UserError, match="letzte"):
        users.set_active(store, admin.id, False, actor_id=admin.id)


def test_delete_user_keeps_audit_without_email(store):
    u = users.create(store, "anna@example.org")
    users.delete(store, u.id, actor_id=None)
    assert users.get(store, u.id) is None
    entries = users.audit_entries(store)
    assert entries[0]["action"] == "user_deleted"
    assert all("anna@example.org" not in (e["detail"] or "") for e in entries if e["action"] == "user_deleted")


def test_bulk_create_reports_created_and_skipped(store):
    users.create(store, "anna@example.org")
    result = users.bulk_create(store, "anna@example.org\nben@example.org; berta@example.org, admin\nkaputt\n\n")
    assert [u.email for u in result.created] == ["ben@example.org", "berta@example.org"]
    assert users.get_by_email(store, "berta@example.org").role == "admin"
    assert result.skipped == [("anna@example.org", "existiert bereits"), ("kaputt", "keine gültige E-Mail-Adresse")]


def test_bootstrap_admin_only_when_no_admin_exists(store):
    users.ensure_bootstrap_admin(store, "chefin@example.org")
    assert users.get_by_email(store, "chefin@example.org").role == "admin"
    users.ensure_bootstrap_admin(store, "zweite@example.org")
    assert users.get_by_email(store, "zweite@example.org") is None


def test_audit_retention_purges_old_entries(store):
    users.create(store, "anna@example.org")
    store.run("UPDATE auth_audit_log SET at = ?", ("2000-01-01T00:00:00Z",))
    users.purge_audit(store, retention_days=365)
    assert users.audit_entries(store) == []


def test_connect_requires_a_target():
    with pytest.raises(ValueError):
        connect()
