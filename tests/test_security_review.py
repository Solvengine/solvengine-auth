"""Reproduktionstests zum Sicherheitsreview vom 2026-11-27 (Befunde 1, 2, 3, 6, 7, 9, 10)."""
import re

from fastapi.testclient import TestClient

from solvengine_auth import AuthSettings, users

from fake_idp import TENANT, FakeIdp
from helpers import SECRET, csrf, last_link, make, token_of


def test_rate_limit_ignores_whitespace_and_case_padding(store):  # Befund 1
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    for variant in ("anna@example.org", " anna@example.org", "Anna@example.org ", "ANNA@EXAMPLE.ORG", "\tanna@example.org"):
        for _ in range(2):
            client.post("/login", data={"email": variant, "csrf": csrf(client)})
    assert len(mailer.sent) == 5


def test_client_ip_from_configured_header_only(store):  # Befund 2
    users.create(store, "anna@example.org")
    _, client, mailer = make(store, AUTH_CLIENT_IP_HEADER="Cf-Connecting-Ip")
    # 20 verschiedene Absender dürfen nicht gemeinsam im IP-Limit landen
    for i in range(25):
        client.post("/login", data={"email": f"n{i}@example.org", "csrf": csrf(client)},
                    headers={"Cf-Connecting-Ip": f"203.0.113.{i}"})
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)},
                headers={"Cf-Connecting-Ip": "198.51.100.7"})
    assert len(mailer.sent) == 1


def test_without_header_setting_a_spoofed_header_is_ignored(store):
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    for i in range(25):
        client.post("/login", data={"email": f"n{i}@example.org", "csrf": csrf(client)},
                    headers={"X-Forwarded-For": f"203.0.113.{i}"})
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    assert mailer.sent == []  # Peer-IP (Testclient) hat das Limit erreicht: Header zählt nicht


def test_entra_tenant_email_claim_never_links_without_xms_edov(store):  # Befund 3
    idp = FakeIdp()
    tenant = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
    users.create(store, "chefin@kunde.example.org", role="admin")
    _, client, _ = make(store, "mixed", http=idp.client(), OIDC_ISSUER=tenant, OIDC_CLIENT_ID="t-id",
                        OIDC_CLIENT_SECRET="s", OIDC_ALLOWED_DOMAIN="kunde.example.org")
    start = client.get("/auth/login/tenant")
    cb = idp.authorize(start.headers["location"], tenant, "t-id", sub="angreifer", email="chefin@kunde.example.org",
                       tid="11111111-2222-3333-4444-555555555555")
    r = client.get(cb)
    assert r.status_code == 403
    assert not users.get_by_email(store, "chefin@kunde.example.org").oidc_bound


def test_admin_accounts_are_never_auto_linked_by_email(store):  # Befund 3b
    idp = FakeIdp()
    users.create(store, "chefin@kunde.example.org", role="admin")
    _, client, _ = make(store, "mixed", http=idp.client(), OIDC_ISSUER=TENANT, OIDC_CLIENT_ID="t-id",
                        OIDC_CLIENT_SECRET="s", OIDC_ALLOWED_DOMAIN="kunde.example.org")
    start = client.get("/auth/login/tenant")
    cb = idp.authorize(start.headers["location"], TENANT, "t-id", sub="x", email="chefin@kunde.example.org",
                       email_verified=True)
    assert client.get(cb).status_code == 403
    assert not users.get_by_email(store, "chefin@kunde.example.org").oidc_bound


def test_magic_and_reset_posts_require_csrf(store):  # Befund 6
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    token = token_of(last_link(mailer))
    victim = TestClient(client.app, base_url="https://testserver", follow_redirects=False)
    assert victim.post("/auth/magic", data={"token": token}).status_code == 403
    assert victim.get("/", headers={"Accept": "application/json"}).status_code == 401
    page = victim.get("/auth/magic")
    form_csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    assert victim.post("/auth/reset", data={"token": "x", "password": "a" * 14, "password2": "a" * 14}).status_code == 403
    r = victim.post("/auth/magic", data={"token": token, "csrf": form_csrf})
    assert r.status_code == 200 and "Anderes Gerät" in r.text  # fremdes Gerät → Code statt Login


def test_cookie_deletion_carries_secure_flag(store):  # Befund 7
    users.create(store, "anna@example.org")
    _, client, mailer = make(store)
    from helpers import magic_login
    magic_login(client, mailer, "anna@example.org")
    r = client.post("/logout", data={"csrf": csrf(client, "/login")})
    gone = [h for h in r.headers.get_list("set-cookie") if h.startswith("__Host-auth=")][0].lower()
    assert "secure" in gone and "max-age=0" in gone


def test_oidc_callback_is_rate_limited_per_ip(store):  # Befund 9
    idp = FakeIdp()
    _, client, _ = make(store, "mixed", http=idp.client(), OIDC_PROVIDERS="google", OIDC_GOOGLE_CLIENT_ID="g",
                        OIDC_GOOGLE_CLIENT_SECRET="s")
    from urllib.parse import parse_qs, urlsplit
    start = client.get("/auth/login/google")
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    codes = [client.get(f"/auth/callback/google?code=junk{i}&state={state}").status_code for i in range(25)]
    assert 429 in codes
    assert len([r for r in idp.token_requests]) <= 20


def test_settings_repr_hides_secrets():  # Befund 10
    s = AuthSettings.from_env({"AUTH_MODE": "mixed", "SESSION_SECRET": SECRET, "APP_BASE_URL": "https://a.example.org",
                               "SMTP_URL": "smtp://u:topsecret@m:587", "MAIL_FROM": "x@m", "OIDC_PROVIDERS": "google",
                               "OIDC_GOOGLE_CLIENT_ID": "g", "OIDC_GOOGLE_CLIENT_SECRET": "gsecret"})
    text = repr(s)
    assert SECRET not in text and "topsecret" not in text and "gsecret" not in text


def test_admin_shows_issuer_for_unverified_pending_user(store):  # Befund 5
    from helpers import admin_client
    _, admin, _ = admin_client(store)
    users.create_oidc(store, None, "chefin@example.org", "https://login.microsoftonline.com/abc/v2.0", "s1", active=False)
    html = admin.get("/admin").text
    assert "unbestätigt" in html and "login.microsoftonline.com/abc" in html and "Nicht freischalten" in html
