from fastapi.testclient import TestClient

from solvengine_auth import users

from helpers import admin_client, csrf, last_link, magic_login, make, redeem, token_of


def uid(store, email):
    return users.get_by_email(store, email).id


def test_anonymous_browser_is_sent_to_login(store):
    _, client, _ = make(store)
    r = client.get("/admin", headers={"Accept": "text/html"})
    assert r.status_code == 303 and r.headers["location"].startswith("/login?next=%2Fadmin")


def test_plain_user_gets_403(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    magic_login(client, mailer, "anna@example.org")
    assert client.get("/admin").status_code == 403


def test_admin_page_lists_users_with_status(store):
    _, client, _ = admin_client(store)
    users.create(store, "anna@example.org")
    r = client.get("/admin")
    assert r.status_code == 200 and "anna@example.org" in r.text and "aktiv" in r.text


def test_create_single_user(store):
    _, client, _ = admin_client(store)
    r = client.post("/admin/users", data={"email": "neu@example.org", "role": "user", "csrf": csrf(client, "/admin")})
    assert r.status_code == 200 and "angelegt" in r.text
    assert users.get_by_email(store, "neu@example.org") is not None


def test_create_invalid_user_shows_error(store):
    _, client, _ = admin_client(store)
    r = client.post("/admin/users", data={"email": "kaputt", "role": "user", "csrf": csrf(client, "/admin")})
    assert r.status_code == 400 and "keine gültige" in r.text


def test_bulk_create_escapes_rejected_input(store):
    _, client, _ = admin_client(store)
    r = client.post("/admin/users/bulk", data={"text": "a@example.org\n<script>x</script>",
                                                "csrf": csrf(client, "/admin")})
    assert r.status_code == 200 and "1 angelegt" in r.text
    assert "<script>x</script>" not in r.text and "&lt;script&gt;" in r.text


def test_admin_post_requires_csrf(store):
    _, client, _ = admin_client(store)
    r = client.post("/admin/users", data={"email": "neu@example.org", "role": "user", "csrf": "falsch"})
    assert r.status_code == 403 and users.get_by_email(store, "neu@example.org") is None


def test_set_role(store):
    _, client, _ = admin_client(store)
    users.create(store, "anna@example.org")
    client.post(f"/admin/users/{uid(store, 'anna@example.org')}/role",
                data={"role": "admin", "csrf": csrf(client, "/admin")})
    assert users.get_by_email(store, "anna@example.org").role == "admin"


def test_deactivate_and_reactivate_ends_running_session(store):
    _, admin, mailer = admin_client(store)
    users.create(store, "anna@example.org")
    anna = TestClient(admin.app, base_url="https://testserver", follow_redirects=False)
    magic_login(anna, mailer, "anna@example.org")
    admin.post(f"/admin/users/{uid(store, 'anna@example.org')}/active", data={"active": "0", "csrf": csrf(admin, "/admin")})
    assert anna.get("/", headers={"Accept": "application/json"}).status_code == 401
    admin.post(f"/admin/users/{uid(store, 'anna@example.org')}/active", data={"active": "1", "csrf": csrf(admin, "/admin")})
    assert users.get_by_email(store, "anna@example.org").active


def test_last_admin_cannot_lock_themselves_out(store):
    _, client, _ = admin_client(store)
    r = client.post(f"/admin/users/{uid(store, 'chefin@example.org')}/active",
                    data={"active": "0", "csrf": csrf(client, "/admin")})
    assert r.status_code == 400 and "letzte" in r.text


def test_delete_user(store):
    _, client, _ = admin_client(store)
    users.create(store, "anna@example.org")
    client.post(f"/admin/users/{uid(store, 'anna@example.org')}/delete", data={"csrf": csrf(client, "/admin")})
    assert users.get_by_email(store, "anna@example.org") is None


def test_send_login_link_works_on_any_device(store):
    _, admin, mailer = admin_client(store)
    users.create(store, "anna@example.org")
    admin.post(f"/admin/users/{uid(store, 'anna@example.org')}/send-link", data={"csrf": csrf(admin, "/admin")})
    assert mailer.sent[-1][0] == "anna@example.org"
    anna = TestClient(admin.app, base_url="https://testserver", follow_redirects=False)
    r = redeem(anna, token_of(last_link(mailer)))
    assert r.status_code == 303
    assert anna.get("/").json()["email"] == "anna@example.org"


def test_revoke_open_links(store):
    _, admin, mailer = admin_client(store)
    users.create(store, "anna@example.org")
    admin.post(f"/admin/users/{uid(store, 'anna@example.org')}/send-link", data={"csrf": csrf(admin, "/admin")})
    token = token_of(last_link(mailer))
    r = admin.post(f"/admin/users/{uid(store, 'anna@example.org')}/revoke-links", data={"csrf": csrf(admin, "/admin")})
    assert "1 offene" in r.text
    anna = TestClient(admin.app, base_url="https://testserver", follow_redirects=False)
    assert redeem(anna, token).status_code == 400


def test_audit_page_shows_actions(store):
    _, client, _ = admin_client(store)
    client.post("/admin/users", data={"email": "neu@example.org", "role": "user", "csrf": csrf(client, "/admin")})
    r = client.get("/admin/audit")
    assert r.status_code == 200 and "user_created" in r.text and "neu@example.org" in r.text


def test_admin_link_failure_is_shown(store):
    from solvengine_auth.mail import MailError

    auth, admin, _ = admin_client(store)
    users.create(store, "anna@example.org")

    class Down:
        def send(self, *a):
            raise MailError("SMTP-Versand fehlgeschlagen: TimeoutError")
    auth.mailer = Down()
    r = admin.post(f"/admin/users/{uid(store, 'anna@example.org')}/send-link", data={"csrf": csrf(admin, "/admin")})
    assert r.status_code == 502 and "nicht versendet" in r.text


def test_unknown_user_id_gives_404(store):
    _, client, _ = admin_client(store)
    assert client.post("/admin/users/9999/delete", data={"csrf": csrf(client, "/admin")}).status_code == 404


def test_admin_pages_have_navigation_back_to_app_and_logout(store):
    _, client, _ = admin_client(store)
    for path in ("/admin", "/admin/audit"):
        html = client.get(path).text
        assert '<nav' in html, path
        assert 'href="/"' in html and "Zur App" in html, path
        assert 'action="/logout"' in html and "Abmelden" in html, path
