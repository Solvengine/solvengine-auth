from fastapi.testclient import TestClient

from solvengine_auth import passwords, users

from helpers import csrf, last_link, make, reset_post, token_of


def local_admin(store):
    auth, client, mailer = make(store, "local")
    admin = users.create(store, "chefin@example.org", role="admin")
    store.run("UPDATE auth_users SET password_hash = ? WHERE id = ?",
              (passwords.hash_password("Stall Weide Fohlen 42"), admin.id))
    r = client.post("/login", data={"email": "chefin@example.org", "password": "Stall Weide Fohlen 42",
                                    "csrf": csrf(client)})
    assert r.status_code == 303
    return auth, client, mailer


def test_login_page_shows_password_field(store):
    _, client, _ = make(store, "local")
    assert 'name="password"' in client.get("/login").text


def test_wrong_password_and_unknown_user_look_the_same(store):
    _, client, _ = make(store, "local")
    users.create(store, "anna@example.org")
    a = client.post("/login", data={"email": "anna@example.org", "password": "falsch falsch 1", "csrf": csrf(client)})
    b = client.post("/login", data={"email": "nie@example.org", "password": "falsch falsch 1", "csrf": csrf(client)})
    assert a.status_code == b.status_code == 400
    assert "stimmt nicht" in a.text and "stimmt nicht" in b.text


def test_password_login_rate_limited(store):
    _, client, _ = make(store, "local")
    for _ in range(10):
        client.post("/login", data={"email": "anna@example.org", "password": "x" * 12, "csrf": csrf(client)})
    r = client.post("/login", data={"email": "anna@example.org", "password": "x" * 12, "csrf": csrf(client)})
    assert r.status_code == 429


def test_reset_link_from_admin_sets_password_and_logs_in(store):
    _, admin, mailer = local_admin(store)
    users.create(store, "anna@example.org")
    anna_id = users.get_by_email(store, "anna@example.org").id
    admin.post(f"/admin/users/{anna_id}/send-link", data={"csrf": csrf(admin, "/admin")})
    link = last_link(mailer)
    assert link.startswith("/auth/reset#t=")
    anna = TestClient(admin.app, base_url="https://testserver", follow_redirects=False)
    assert anna.get("/auth/reset").status_code == 200
    weak = reset_post(anna, token_of(link), "kurz", "kurz")
    assert weak.status_code == 400 and "12 Zeichen" in weak.text
    ok = reset_post(anna, token_of(link), "Sattel Trense 2026!", "Sattel Trense 2026!")
    assert ok.status_code == 303 and anna.get("/").json()["email"] == "anna@example.org"
    again = reset_post(anna, token_of(link), "x" * 14, "x" * 14)
    assert again.status_code == 400
    fresh = TestClient(admin.app, base_url="https://testserver", follow_redirects=False)
    r = fresh.post("/login", data={"email": "anna@example.org", "password": "Sattel Trense 2026!", "csrf": csrf(fresh)})
    assert r.status_code == 303


def test_reset_with_mismatching_repeat_is_rejected(store):
    _, admin, mailer = local_admin(store)
    users.create(store, "anna@example.org")
    admin.post(f"/admin/users/{users.get_by_email(store, 'anna@example.org').id}/send-link",
               data={"csrf": csrf(admin, "/admin")})
    r = reset_post(admin, token_of(last_link(mailer)), "Sattel Trense 2026!", "anders anders 1")
    assert r.status_code == 400 and "stimmen nicht" in r.text
