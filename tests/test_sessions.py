from solvengine_auth import users

from helpers import admin_client, csrf, magic_login, make, redeem


def test_session_cookie_is_host_prefixed_httponly_secure_lax(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    from helpers import last_link, token_of
    r = redeem(client, token_of(last_link(mailer)))
    cookie = [h for h in r.headers.get_list("set-cookie") if h.startswith("__Host-auth=")][0].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=lax" in cookie and "path=/" in cookie


def test_logout_ends_the_session(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    magic_login(client, mailer, "anna@example.org")
    r = client.post("/logout", data={"csrf": csrf(client, "/login")})
    assert r.status_code == 303
    assert client.get("/", headers={"Accept": "application/json"}).status_code == 401
    assert store.one("SELECT COUNT(*) AS n FROM auth_sessions")["n"] == 0


def test_idle_session_expires_after_14_days(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    magic_login(client, mailer, "anna@example.org")
    store.run("UPDATE auth_sessions SET last_seen_at = ?", ("2000-01-01T00:00:00.000000Z",))
    assert client.get("/", headers={"Accept": "application/json"}).status_code == 401


def test_session_ends_after_30_days_even_when_active(store):
    from solvengine_auth.store import ts
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    magic_login(client, mailer, "anna@example.org")
    store.run("UPDATE auth_sessions SET created_at = ?", (ts(days=-31),))
    assert client.get("/", headers={"Accept": "application/json"}).status_code == 401


def test_admin_session_idles_out_after_12_hours(store):
    from solvengine_auth.store import ts
    _, client, _ = admin_client(store)
    store.run("UPDATE auth_sessions SET last_seen_at = ?", (ts(hours=-13),))
    assert client.get("/", headers={"Accept": "application/json"}).status_code == 401


def test_role_change_applies_to_running_session(store):
    _, client, _ = admin_client(store)
    assert client.get("/api/only-admin").status_code == 200
    second = users.create(store, "zwei@example.org", role="admin")
    users.set_role(store, users.get_by_email(store, "chefin@example.org").id, "user", actor_id=second.id)
    assert client.get("/api/only-admin").status_code == 403


def test_deactivation_ends_running_session(store):
    admin = users.create(store, "chefin@example.org", role="admin")
    u = users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    magic_login(client, mailer, "anna@example.org")
    users.set_active(store, u.id, False, actor_id=admin.id)
    assert client.get("/", headers={"Accept": "application/json"}).status_code == 401


def test_next_parameter_only_allows_local_paths(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.get("/login?next=//evil.example.org/x")
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client, "/login?next=//evil.example.org")})
    from helpers import last_link, token_of
    r = redeem(client, token_of(last_link(mailer)))
    assert r.headers["location"] == "/"


def test_logout_without_session_redirects_to_login_instead_of_403(store):
    """Veraltetes Abmelden-Formular (Zurück-Taste, zweiter Tab) nach dem Abmelden: nichts mehr zu schützen."""
    _, client, _ = make(store)
    r = client.post("/logout", data={"csrf": "veraltet"})
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_logout_with_stale_token_keeps_session_and_redirects_to_login(store):
    """Falsches Token bei laufender Sitzung: kein erzwungenes Abmelden, aber auch keine rohe 403-Seite —
    /login zeigt „Angemeldet als …“ mit einem frischen Abmelden-Formular."""
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    magic_login(client, mailer, "anna@example.org")
    r = client.post("/logout", data={"csrf": "veraltet"})
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert store.one("SELECT COUNT(*) AS n FROM auth_sessions")["n"] == 1
    assert client.get("/", headers={"Accept": "application/json"}).status_code == 200
    assert "Abmelden" in client.get("/login").text


def test_logout_uses_the_shared_csrf_check(store, monkeypatch):
    """Eine spätere Änderung der CSRF-Prüfung darf das Abmelden nicht übersehen (Review 0.2.3)."""
    from solvengine_auth import core
    users.create(store, "anna@example.org")
    auth, client, mailer = make(store)
    magic_login(client, mailer, "anna@example.org")
    seen = []
    orig = core.Auth.csrf_ok
    monkeypatch.setattr(core.Auth, "csrf_ok", lambda self, request, value: seen.append(value) or orig(self, request, value))
    client.post("/logout", data={"csrf": "veraltet"})
    assert seen == ["veraltet"]
