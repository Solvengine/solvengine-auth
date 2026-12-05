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


def test_link_on_other_device_stays_out_and_mail_code_logs_in_the_requesting_device(store):
    users.create(store, "anna@example.org")
    auth, pc, mailer = make(store)
    phone = TestClient(pc.app, base_url="https://testserver", follow_redirects=False)
    pc.post("/login", data={"email": "anna@example.org", "csrf": csrf(pc)})
    token = token_of(last_link(mailer))
    r = redeem(phone, token)
    assert r.status_code == 200 and "Anderes Gerät" in r.text
    code = code_of(mailer)   # der Code steht in der Mail (seit 0.2.4), nicht auf dem anderen Gerät
    assert phone.get("/", headers={"Accept": "application/json"}).status_code == 401  # Handy bleibt draußen
    ok = pc.post("/auth/magic/code", data={"code": code, "csrf": csrf(pc)})
    assert ok.status_code == 303
    assert pc.get("/").json()["email"] == "anna@example.org"


def test_wrong_codes_burn_the_link_after_five_attempts(store):
    users.create(store, "anna@example.org")
    _, pc, mailer = make(store)
    pc.post("/login", data={"email": "anna@example.org", "csrf": csrf(pc)})
    code = code_of(mailer)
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


def code_of(mailer) -> str:
    return re.search(r"Code[^\n]*?(\d{6})", mailer.sent[-1][2]).group(1)


def enter_code(client, code: str, next_path: str = "/"):
    page = client.get("/login").text   # Postfach-Seite und Login-Seite tragen dasselbe Vor-Sitzungs-Token
    form_csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    return client.post("/auth/magic/code", data={"code": code, "csrf": form_csrf, "next": next_path})


def test_mail_carries_link_and_a_six_digit_code(store):
    """Erwartung aus Slack & Co. (Befund 0.2.2: Nutzer suchten den Code in der Mail): Link fürs gleiche Gerät,
    Code zum Abtippen, wenn die Mail auf einem anderen Gerät aufgeht."""
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    body = mailer.sent[-1][2]
    assert "/auth/magic#t=" in body
    assert "niemals weiter" in body   # Social Engineering: Angreifer fordert Link an, fragt das Opfer nach dem Code
    code = code_of(mailer)
    assert code.isdigit() and len(code) == 6
    r = enter_code(client, code)
    assert r.status_code == 303 and r.headers["location"] == "/", r.text
    assert client.get("/", headers={"Accept": "application/json"}).status_code == 200


def test_code_from_mail_works_only_on_the_requesting_device(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    code = code_of(mailer)
    other = TestClient(client.app, base_url="https://testserver", follow_redirects=False)
    r = enter_code(other, code)
    assert r.status_code == 400 and "stimmt nicht" in r.text
    assert other.get("/", headers={"Accept": "application/json"}).status_code == 401
    assert enter_code(client, code).status_code == 303   # am anfragenden Gerät weiterhin gültig


def test_link_on_another_device_points_to_the_code_in_the_mail(store):
    """Der Code steht in der Mail; das andere Gerät zeigt keinen zweiten Code mehr (der würde den aus der Mail
    ungültig machen), sondern sagt, wo der Code einzugeben ist."""
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    token, code = token_of(last_link(mailer)), code_of(mailer)
    other = TestClient(client.app, base_url="https://testserver", follow_redirects=False)
    r = redeem(other, token)
    assert r.status_code == 200 and "Anderes Gerät" in r.text and "Code aus der Mail" in r.text
    assert 'class="code"' not in r.text
    assert enter_code(client, code).status_code == 303   # Code aus der Mail gilt weiter


def test_check_mail_page_shows_the_code_field_directly(store):
    users.create(store, "anna@example.org")
    _, client, _ = make(store)
    html = client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)}).text
    assert "<details" not in html
    assert 'name="code"' in html and "Code aus der Mail" in html


def test_invitation_mail_of_the_admin_has_no_code(store):
    """Einladungen sind ungebunden (kein anfragendes Gerät) — ein Code hätte kein Gerät, an dem er gilt."""
    from helpers import admin_client
    auth, client, mailer = admin_client(store)
    u = users.create(store, "neu@example.org")
    assert auth.send_magic(u, binding="", actor_id=1, ttl_min=60)
    body = mailer.sent[-1][2]
    assert not re.search(r"\b\d{6}\b", body)
    assert "Code" not in body   # auch kein Satz, der einen Code verspricht (Review 0.2.4)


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
