import re

from fastapi.testclient import TestClient

from solvengine_auth import users

from helpers import csrf, last_link, magic_login, make, redeem, token_of


def test_protected_page_redirects_browser_to_login(store):
    _, client, _ = make(store)
    r = client.get("/", headers={"Accept": "text/html"})
    assert r.status_code == 303 and r.headers["location"] == "/login?next=%2F"


def test_protected_api_answers_401_without_redirect(store):
    _, client, _ = make(store)
    assert client.get("/", headers={"Accept": "application/json"}).status_code == 401


def test_login_page_has_email_form_and_strict_headers(store):
    _, client, _ = make(store)
    r = client.get("/login")
    assert r.status_code == 200 and 'name="email"' in r.text and 'name="password"' not in r.text
    # no-transform: Cloudflare darf nichts umschreiben (Email Obfuscation zeigte im Admin „[email protected]“,
    # weil die CSP das Dekodier-Skript von Cloudflare zu Recht blockt)
    assert r.headers["cache-control"] == "no-store, no-transform"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_magic_link_full_flow_on_same_device(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    magic_login(client, mailer, "anna@example.org")
    assert client.get("/").json() == {"email": "anna@example.org", "role": "user"}
    actions = [e["action"] for e in users.audit_entries(store)]
    assert "magic_link_requested" in actions and "login_magic" in actions


def test_link_is_in_fragment_and_db_holds_only_hash(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    link = last_link(mailer)
    assert link.startswith("/auth/magic#t=")
    token = token_of(link)
    assert len(token) >= 22  # >= 128 Bit
    dump = str(store.query("SELECT * FROM auth_login_tokens"))
    assert token not in dump


def test_unknown_address_gets_same_neutral_answer_and_no_mail(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    known = client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    unknown = client.post("/login", data={"email": "fremd@example.org", "csrf": csrf(client)})
    assert known.status_code == unknown.status_code == 200
    strip = lambda t: re.sub(r'value="[^"]*"', "", t)  # noqa: E731
    assert strip(known.text) == strip(unknown.text)
    assert len(mailer.sent) == 1


def test_deactivated_user_gets_no_link(store):
    admin = users.create(store, "chefin@example.org", role="admin")
    u = users.create(store, "anna@example.org")
    users.set_active(store, u.id, False, actor_id=admin.id)
    _, client, mailer = make(store)
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    assert mailer.sent == []


def test_link_works_only_once(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    token = token_of(last_link(mailer))
    assert redeem(client, token).status_code == 303
    client.post("/logout", data={"csrf": csrf(client, "/login")})
    r = redeem(client, token)
    assert r.status_code == 400 and "ungültig" in r.text


def test_expired_link_is_rejected(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    store.run("UPDATE auth_login_tokens SET expires_at = ?", ("2000-01-01T00:00:00.000000Z",))
    assert redeem(client, token_of(last_link(mailer))).status_code == 400


def test_opening_the_link_page_does_not_consume_the_token(store):
    """Mail-Scanner rufen Links per GET ab: das darf den Link nicht verbrauchen."""
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    link = last_link(mailer)
    for _ in range(3):
        assert client.get(link.split("#")[0]).status_code == 200
    assert redeem(client, token_of(link)).status_code == 303


def test_other_device_gets_code_which_logs_in_the_requesting_device(store):
    users.create(store, "anna@example.org")
    auth, pc, mailer = make(store)
    phone = TestClient(pc.app, base_url="https://testserver", follow_redirects=False)
    pc.post("/login", data={"email": "anna@example.org", "csrf": csrf(pc)})
    token = token_of(last_link(mailer))
    r = redeem(phone, token)
    assert r.status_code == 200
    code = re.search(r'class="code">(\d{6})<', r.text).group(1)
    assert phone.get("/", headers={"Accept": "application/json"}).status_code == 401  # Handy bleibt draußen
    ok = pc.post("/auth/magic/code", data={"code": code, "csrf": csrf(pc)})
    assert ok.status_code == 303
    assert pc.get("/").json()["email"] == "anna@example.org"


def test_wrong_codes_burn_the_link_after_five_attempts(store):
    users.create(store, "anna@example.org")
    _, pc, mailer = make(store)
    phone = TestClient(pc.app, base_url="https://testserver", follow_redirects=False)
    pc.post("/login", data={"email": "anna@example.org", "csrf": csrf(pc)})
    token = token_of(last_link(mailer))
    code = re.search(r'class="code">(\d{6})<', redeem(phone, token).text).group(1)
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(5):
        assert pc.post("/auth/magic/code", data={"code": wrong, "csrf": csrf(pc)}).status_code == 400
    assert pc.post("/auth/magic/code", data={"code": code, "csrf": csrf(pc)}).status_code == 400


def test_rate_limit_per_address(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    for _ in range(8):
        client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    assert len(mailer.sent) == 5


def test_post_without_csrf_is_rejected(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.get("/login")
    assert client.post("/login", data={"email": "anna@example.org", "csrf": "falsch"}).status_code == 403
    assert mailer.sent == []


def test_new_request_revokes_older_open_links(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    first = token_of(last_link(mailer))
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    assert redeem(client, first).status_code == 400


def test_smtp_failure_keeps_neutral_answer_and_audits(store):
    from solvengine_auth.mail import MailError

    users.create(store, "anna@example.org")
    auth, client, _ = make(store)

    class Down:
        def send(self, *a):
            raise MailError("SMTP-Versand fehlgeschlagen: TimeoutError")
    auth.mailer = Down()
    r = client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    assert r.status_code == 200 and "Postfach" in r.text
    assert "mail_failed" in [e["action"] for e in users.audit_entries(store)]


def test_logs_contain_neither_address_nor_token(store, caplog):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    with caplog.at_level("DEBUG"):
        magic_login(client, mailer, "anna@example.org")
    token = token_of(mailer.sent[-1][2].split("https://testserver", 1)[1])
    assert "anna@example.org" not in caplog.text and token not in caplog.text
    assert "login_magic" in caplog.text


def test_code_field_is_folded_away_behind_other_device_hint(store):
    users.create(store, "anna@example.org")
    _, client, _ = make(store)
    html = client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)}).text
    assert "<details" in html and "anderen Gerät" in html
    details = html[html.index("<details"):html.index("</details>")]
    assert 'name="code"' in details  # Code-Feld nur aufgeklappt sichtbar, nie als Hauptweg
    assert 'name="code"' not in html[:html.index("<details")]


def test_unknown_address_gets_a_hint_when_the_app_opts_in(store):
    """MAGIC_UNKNOWN_HINT=1 (geschlossene Nutzerkreise): sofort sagen, dass die Adresse nicht freigeschaltet
    ist, statt auf eine Mail warten zu lassen. Standard bleibt die neutrale Seite."""
    admin = users.create(store, "chefin@example.org", role="admin")
    u = users.create(store, "ruht@example.org")
    users.set_active(store, u.id, False, actor_id=admin.id)
    users.create(store, "anna@example.org")
    _, client, mailer = make(store, MAGIC_UNKNOWN_HINT="1")
    for email in ("fremd@example.org", "ruht@example.org"):
        r = client.post("/login", data={"email": email, "csrf": csrf(client)})
        assert r.status_code == 200 and "nicht freigeschaltet" in r.text and "Postfach" not in r.text, email
        assert 'name="email"' in r.text  # Formular bleibt zum Korrigieren stehen
    assert mailer.sent == []
    r = client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    assert "Postfach" in r.text and len(mailer.sent) == 1
