import re
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from solvengine_auth import users

from helpers import make

TEAM = "https://solvengine.cloudflareaccess.com"
AUD = "aud-123"


class FakeAccess:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.calls = 0

    def handler(self, request):
        self.calls += 1
        assert str(request.url) == f"{TEAM}/cdn-cgi/access/certs"
        pub = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        pub.update(kid="cf1", alg="RS256")
        return httpx.Response(200, json={"keys": [pub]})

    def token(self, email="anna@example.org", key=None, **over):
        now = int(time.time())
        claims = {"iss": TEAM, "aud": [AUD], "email": email, "sub": "cf-" + email, "iat": now, "exp": now + 600}
        claims.update(over)
        return jwt.encode(claims, key or self.key, algorithm="RS256", headers={"kid": "cf1"})


@pytest.fixture
def cf():
    return FakeAccess()


def app(store, cf, **kw):
    return make(store, "cloudflare", http=httpx.Client(transport=httpx.MockTransport(cf.handler)),
                CF_ACCESS_TEAM_DOMAIN="solvengine.cloudflareaccess.com", CF_ACCESS_AUD=AUD,
                SMTP_URL="", MAIL_FROM="", **kw)


def test_valid_access_token_logs_in_and_creates_user(store, cf):
    _, client, _ = app(store, cf)
    r = client.get("/", headers={"Cf-Access-Jwt-Assertion": cf.token()})
    assert r.status_code == 200 and r.json() == {"email": "anna@example.org", "role": "user"}
    assert users.get_by_email(store, "anna@example.org").active


def test_access_cookie_is_accepted_too(store, cf):
    _, client, _ = app(store, cf)
    client.cookies.set("CF_Authorization", cf.token())
    assert client.get("/").status_code == 200


def test_plain_email_header_is_not_trusted(store, cf):
    _, client, _ = app(store, cf)
    r = client.get("/", headers={"Cf-Access-Authenticated-User-Email": "chefin@example.org",
                                 "Accept": "application/json"})
    assert r.status_code == 401


@pytest.mark.parametrize("bad", [{"aud": ["fremd"]}, {"iss": "https://evil.cloudflareaccess.com"}, {"exp": 1000}])
def test_invalid_access_tokens_are_rejected(store, cf, bad):
    _, client, _ = app(store, cf)
    r = client.get("/", headers={"Cf-Access-Jwt-Assertion": cf.token(**bad), "Accept": "application/json"})
    assert r.status_code == 401


def test_forged_signature_is_rejected(store, cf):
    _, client, _ = app(store, cf)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    r = client.get("/", headers={"Cf-Access-Jwt-Assertion": cf.token(key=other), "Accept": "application/json"})
    assert r.status_code == 401


def test_deactivated_user_is_locked_out_despite_access(store, cf):
    admin = users.create(store, "chefin@example.org", role="admin")
    u = users.create(store, "anna@example.org")
    users.set_active(store, u.id, False, actor_id=admin.id)
    _, client, _ = app(store, cf)
    r = client.get("/", headers={"Cf-Access-Jwt-Assertion": cf.token(), "Accept": "application/json"})
    assert r.status_code == 401


def test_admin_area_works_with_access(store, cf):
    _, client, _ = app(store, cf, AUTH_BOOTSTRAP_ADMIN="chefin@example.org")
    h = {"Cf-Access-Jwt-Assertion": cf.token("chefin@example.org")}
    page = client.get("/admin", headers=h)
    assert page.status_code == 200
    token = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    r = client.post("/admin/users", data={"email": "neu@example.org", "role": "user", "csrf": token}, headers=h)
    assert r.status_code == 200 and users.get_by_email(store, "neu@example.org")


def test_login_page_redirects_and_logout_goes_to_access(store, cf):
    _, client, _ = app(store, cf, AUTH_BOOTSTRAP_ADMIN="chefin@example.org")
    assert client.get("/login?next=/x").headers["location"] == "/x"
    h = {"Cf-Access-Jwt-Assertion": cf.token("chefin@example.org")}
    token = re.search(r'name="csrf" value="([^"]+)"', client.get("/admin", headers=h).text).group(1)
    r = client.post("/logout", data={"csrf": token}, headers=h)
    assert r.headers["location"] == "/cdn-cgi/access/logout"


def test_plain_user_has_no_admin_area(store, cf):
    _, client, _ = app(store, cf)
    assert client.get("/admin", headers={"Cf-Access-Jwt-Assertion": cf.token()}).status_code == 403


def test_certs_are_cached(store, cf):
    _, client, _ = app(store, cf)
    for _ in range(3):
        client.get("/", headers={"Cf-Access-Jwt-Assertion": cf.token()})
    assert cf.calls == 1
