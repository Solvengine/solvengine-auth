from urllib.parse import parse_qs, urlsplit

import pytest

from solvengine_auth import AuthSettings, ConfigError, users

from fake_idp import GOOGLE, MS_CONSUMER_TID, TENANT, FakeIdp
from helpers import SECRET, admin_client, make

PLATFORM = dict(OIDC_PROVIDERS="google,microsoft", OIDC_GOOGLE_CLIENT_ID="g-id", OIDC_GOOGLE_CLIENT_SECRET="g-secret",
                OIDC_MICROSOFT_CLIENT_ID="m-id", OIDC_MICROSOFT_CLIENT_SECRET="m-secret")
CUSTOMER = dict(OIDC_ISSUER=TENANT, OIDC_CLIENT_ID="t-id", OIDC_CLIENT_SECRET="t-secret",
                OIDC_ALLOWED_DOMAIN="kunde.example.org")


@pytest.fixture
def idp():
    return FakeIdp()


def ms_issuer(tid):
    return f"https://login.microsoftonline.com/{tid}/v2.0"


def login(client, idp, provider, issuer, client_id, **claims):
    start = client.get(f"/auth/login/{provider}?next=/ziel")
    assert start.status_code == 303, start.text
    return client.get(idp.authorize(start.headers["location"], issuer, client_id, **claims))


def setup(store, idp, mode="mixed", **env):
    return make(store, mode, http=idp.client(), **{**PLATFORM, **env})


# --- Konfiguration --------------------------------------------------------------------
def test_platform_providers_need_their_secrets():
    env = {"AUTH_MODE": "mixed", "SESSION_SECRET": SECRET, "APP_BASE_URL": "https://a.example.org",
           "SMTP_URL": "smtp://u:p@m:587", "MAIL_FROM": "x@m.example.org", "OIDC_PROVIDERS": "google"}
    with pytest.raises(ConfigError, match="OIDC_GOOGLE_CLIENT_ID"):
        AuthSettings.from_env(env)
    with pytest.raises(ConfigError, match="OIDC_PROVIDERS"):
        AuthSettings.from_env({**env, "OIDC_PROVIDERS": "facebook"})


def test_oidc_with_platform_registration_keeps_magic_as_second_way(store, idp):
    _, client, _ = setup(store, idp, mode="oidc")
    html = client.get("/login").text
    assert "Mit Google anmelden" in html and "Mit Microsoft anmelden" in html
    assert 'name="email"' in html and "Link per E-Mail" in html


def test_customer_tenant_only_oidc_has_no_mail_form(store, idp):
    _, client, _ = make(store, "oidc", http=idp.client(), **CUSTOMER, SMTP_URL="", MAIL_FROM="")
    html = client.get("/login").text
    assert "/auth/login/tenant" in html and 'name="email"' not in html


# --- Code-Flow ------------------------------------------------------------------------
def test_authorize_request_uses_state_nonce_pkce_and_fixed_redirect(store, idp):
    _, client, _ = setup(store, idp)
    r = client.get("/auth/login/google?next=/x", headers={"Host": "evil.example.org"})
    assert r.status_code == 303
    loc = urlsplit(r.headers["location"])
    q = {k: v[0] for k, v in parse_qs(loc.query).items()}
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == f"{GOOGLE}/authorize"
    assert q["redirect_uri"] == "https://testserver/auth/callback/google"
    assert q["response_type"] == "code" and q["scope"] == "openid email profile"
    assert q["code_challenge_method"] == "S256" and len(q["code_challenge"]) >= 43
    assert len(q["state"]) >= 22 and len(q["nonce"]) >= 22 and q["client_id"] == "g-id"


def test_google_verified_email_links_to_existing_user_and_logs_in(store, idp):
    users.create(store, "anna@example.org")
    _, client, _ = setup(store, idp)
    r = login(client, idp, "google", GOOGLE, "g-id", email="Anna@Example.org", email_verified=True)
    assert r.status_code == 303 and r.headers["location"] == "/ziel"
    assert client.get("/").json()["email"] == "anna@example.org"
    assert idp.token_requests[-1]["code_verifier"]  # PKCE mitgeschickt
    u = users.get_by_email(store, "anna@example.org")
    assert u.oidc_bound
    # zweiter Login über dieselbe Identität, jetzt über (iss, sub)
    client.cookies.clear()
    assert login(client, idp, "google", GOOGLE, "g-id", email="anna@example.org", email_verified=True).status_code == 303


def test_unknown_google_user_waits_for_approval(store, idp):
    _, client, _ = setup(store, idp)
    r = login(client, idp, "google", GOOGLE, "g-id", sub="neu", email="neu@gmail.com", email_verified=True)
    assert r.status_code == 403 and "noch nicht freigeschaltet" in r.text
    u = users.get_by_email(store, "neu@gmail.com")
    assert u.pending and not u.active
    assert client.get("/", headers={"Accept": "application/json"}).status_code == 401


def test_admin_approves_pending_user_then_login_works(store, idp):
    _, client, _ = setup(store, idp)
    login(client, idp, "google", GOOGLE, "g-id", sub="neu", email="neu@gmail.com", email_verified=True)
    admin = users.create(store, "chefin@example.org", role="admin")
    users.set_active(store, users.get_by_email(store, "neu@gmail.com").id, True, actor_id=admin.id)
    client.cookies.clear()
    r = login(client, idp, "google", GOOGLE, "g-id", sub="neu", email="neu@gmail.com", email_verified=True)
    assert r.status_code == 303


def test_unverified_email_never_links_to_existing_user(store, idp):
    users.create(store, "anna@example.org")
    _, client, _ = setup(store, idp)
    r = login(client, idp, "google", GOOGLE, "g-id", sub="x", email="anna@example.org", email_verified=False)
    assert r.status_code == 403
    assert not users.get_by_email(store, "anna@example.org").oidc_bound
    pending = [u for u in users.list_all(store) if u.pending]
    assert len(pending) == 1 and pending[0].email is None and pending[0].oidc_email == "anna@example.org"


def test_microsoft_personal_account_counts_as_verified(store, idp):
    users.create(store, "anna@outlook.com")
    _, client, _ = setup(store, idp)
    r = login(client, idp, "microsoft", ms_issuer(MS_CONSUMER_TID), "m-id", tid=MS_CONSUMER_TID,
              email="anna@outlook.com")
    assert r.status_code == 303


def test_microsoft_work_account_needs_xms_edov(store, idp):
    users.create(store, "anna@praxis.example.org")
    _, client, _ = setup(store, idp)
    tid = "11111111-2222-3333-4444-555555555555"
    r = login(client, idp, "microsoft", ms_issuer(tid), "m-id", tid=tid, sub="w1", email="anna@praxis.example.org")
    assert r.status_code == 403
    client.cookies.clear()
    r = login(client, idp, "microsoft", ms_issuer(tid), "m-id", tid=tid, sub="w2", email="anna@praxis.example.org",
              xms_edov=True)
    assert r.status_code == 303


def test_microsoft_issuer_must_match_tenant_of_token(store, idp):
    _, client, _ = setup(store, idp)
    r = login(client, idp, "microsoft", ms_issuer("aaaaaaaa-0000-0000-0000-000000000000"), "m-id",
              tid=MS_CONSUMER_TID, email="anna@outlook.com")
    assert r.status_code == 400


def test_customer_tenant_allowed_domain_is_active_immediately(store, idp):
    _, client, _ = make(store, "mixed", http=idp.client(), **CUSTOMER)
    r = login(client, idp, "tenant", TENANT, "t-id", sub="t1", preferred_username="Max@Kunde.example.org")
    assert r.status_code == 303 and client.get("/").json()["email"] == "max@kunde.example.org"
    client.cookies.clear()
    r = login(client, idp, "tenant", TENANT, "t-id", sub="t2", email="gast@anders.example.org")
    assert r.status_code == 403


def test_admin_role_is_never_taken_from_claims(store, idp):
    _, client, _ = make(store, "mixed", http=idp.client(), **CUSTOMER)
    login(client, idp, "tenant", TENANT, "t-id", sub="t1", email="max@kunde.example.org", email_verified=True,
          roles=["admin"], groups=["admin"])
    assert client.get("/").json()["role"] == "user"


def test_verified_email_change_follows_when_free(store, idp):
    _, client, _ = make(store, "mixed", http=idp.client(), **CUSTOMER)
    login(client, idp, "tenant", TENANT, "t-id", sub="t1", email="alt@kunde.example.org", email_verified=True)
    users.create(store, "belegt@kunde.example.org")
    client.cookies.clear()
    login(client, idp, "tenant", TENANT, "t-id", sub="t1", email="belegt@kunde.example.org", email_verified=True)
    assert client.get("/").json()["email"] == "alt@kunde.example.org"
    client.cookies.clear()
    login(client, idp, "tenant", TENANT, "t-id", sub="t1", email="neu@kunde.example.org", email_verified=True)
    assert client.get("/").json()["email"] == "neu@kunde.example.org"
    assert "email_changed" in [e["action"] for e in users.audit_entries(store)]


# --- Angriffe und Fehler ----------------------------------------------------------------
def test_state_mismatch_is_rejected(store, idp):
    users.create(store, "anna@example.org")
    _, client, _ = setup(store, idp)
    start = client.get("/auth/login/google")
    cb = idp.authorize(start.headers["location"], GOOGLE, "g-id", email="anna@example.org", email_verified=True)
    assert client.get(cb.replace("state=", "state=x")).status_code == 400


def test_callback_without_flow_cookie_is_rejected(store, idp):
    _, client, _ = setup(store, idp)
    start = client.get("/auth/login/google")
    cb = idp.authorize(start.headers["location"], GOOGLE, "g-id", email="a@example.org", email_verified=True)
    client.cookies.clear()
    assert client.get(cb).status_code == 400


def test_callback_for_other_provider_is_rejected(store, idp):
    _, client, _ = setup(store, idp)
    start = client.get("/auth/login/google")
    cb = idp.authorize(start.headers["location"], GOOGLE, "g-id", email="a@example.org", email_verified=True)
    assert client.get(cb.replace("/callback/google", "/callback/microsoft")).status_code == 400


@pytest.mark.parametrize("tamper", [{"nonce": "falsch"}, {"aud": "fremd"}, {"iss": "https://evil.example.org"},
                                    {"exp": 1000}])
def test_invalid_id_tokens_are_rejected(store, idp, tamper):
    users.create(store, "anna@example.org")
    _, client, _ = setup(store, idp)
    idp.tamper = tamper
    r = login(client, idp, "google", GOOGLE, "g-id", email="anna@example.org", email_verified=True)
    assert r.status_code == 400
    assert client.get("/", headers={"Accept": "application/json"}).status_code == 401


def test_token_signed_by_unknown_key_is_rejected(store, idp):
    users.create(store, "anna@example.org")
    _, client, _ = setup(store, idp)
    from cryptography.hazmat.primitives.asymmetric import rsa
    idp.sign_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    r = login(client, idp, "google", GOOGLE, "g-id", email="anna@example.org", email_verified=True)
    assert r.status_code == 400


def test_idp_error_parameter_is_handled(store, idp):
    _, client, _ = setup(store, idp)
    start = client.get("/auth/login/google")
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    r = client.get(f"/auth/callback/google?error=access_denied&state={state}")
    assert r.status_code == 400 and "abgebrochen" in r.text


def test_provider_outage_shows_error_and_mail_form(store, idp):
    _, client, _ = setup(store, idp)
    idp.down = True
    r = client.get("/auth/login/google")
    assert r.status_code == 503 and "gerade nicht möglich" in r.text and 'name="email"' in r.text


def test_unknown_provider_is_404(store, idp):
    _, client, _ = setup(store, idp)
    assert client.get("/auth/login/facebook").status_code == 404


def test_pending_users_expire_after_30_days(store, idp):
    from solvengine_auth.store import ts
    _, client, _ = setup(store, idp)
    login(client, idp, "google", GOOGLE, "g-id", sub="neu", email="neu@gmail.com", email_verified=True)
    store.run("UPDATE auth_users SET created_at = ? WHERE pending = 1", (ts(days=-31),))
    users.purge_pending(store)
    assert users.get_by_email(store, "neu@gmail.com") is None


def test_admin_page_shows_pending_users(store, idp):
    _, admin, _ = admin_client(store, "mixed", http=idp.client(), **PLATFORM)
    other = admin.__class__(admin.app, base_url="https://testserver", follow_redirects=False)
    login(other, idp, "google", GOOGLE, "g-id", sub="neu", email="neu@gmail.com", email_verified=True)
    assert "wartet auf Freischaltung" in admin.get("/admin").text
