import pytest

from solvengine_auth.config import AuthSettings, ConfigError

SECRET = "x" * 40


def env(**kw):
    base = {"AUTH_MODE": "magic", "SESSION_SECRET": SECRET, "SMTP_URL": "smtp://localhost:25",
            "MAIL_FROM": "App <noreply@example.org>", "APP_BASE_URL": "https://app.example.org"}
    base.update({k: v for k, v in kw.items() if v is not None})
    return {k: v for k, v in base.items() if v != "__unset__"}


def test_defaults_for_magic_mode():
    s = AuthSettings.from_env(env())
    assert s.mode == "magic"
    assert s.magic_link_ttl_min == 15
    assert s.cookie_secure is True
    assert s.base_url == "https://app.example.org"


def test_mode_defaults_to_local():
    s = AuthSettings.from_env(env(AUTH_MODE="__unset__"))
    assert s.mode == "local"


def test_unknown_mode_is_rejected():
    with pytest.raises(ConfigError, match="AUTH_MODE"):
        AuthSettings.from_env(env(AUTH_MODE="ldap"))


def test_short_session_secret_is_rejected():
    with pytest.raises(ConfigError, match="SESSION_SECRET"):
        AuthSettings.from_env(env(SESSION_SECRET="kurz"))


def test_magic_needs_smtp_and_sender():
    with pytest.raises(ConfigError, match="SMTP_URL"):
        AuthSettings.from_env(env(SMTP_URL="__unset__"))


def test_oidc_needs_issuer_and_client():
    with pytest.raises(ConfigError, match="OIDC_ISSUER"):
        AuthSettings.from_env(env(AUTH_MODE="oidc"))


def test_mixed_local_mode_must_be_local_or_magic():
    base = dict(AUTH_MODE="mixed", OIDC_ISSUER="https://login.example.org", OIDC_CLIENT_ID="c",
                OIDC_CLIENT_SECRET="s")
    assert AuthSettings.from_env(env(**base)).mixed_local_mode == "magic"
    with pytest.raises(ConfigError, match="MIXED_LOCAL_MODE"):
        AuthSettings.from_env(env(**base, MIXED_LOCAL_MODE="oidc"))


def test_cloudflare_needs_team_domain_and_audience():
    with pytest.raises(ConfigError, match="CF_ACCESS_TEAM_DOMAIN"):
        AuthSettings.from_env(env(AUTH_MODE="cloudflare"))
    s = AuthSettings.from_env(env(AUTH_MODE="cloudflare", CF_ACCESS_TEAM_DOMAIN="team.cloudflareaccess.com",
                                  CF_ACCESS_AUD="abc"))
    assert s.cf_team_domain == "https://team.cloudflareaccess.com"


def test_base_url_must_be_https_unless_cookies_insecure():
    with pytest.raises(ConfigError, match="APP_BASE_URL"):
        AuthSettings.from_env(env(APP_BASE_URL="http://app.example.org"))
    s = AuthSettings.from_env(env(APP_BASE_URL="http://localhost:8000", AUTH_COOKIE_SECURE="0"))
    assert s.cookie_secure is False


def test_allowed_domains_and_bootstrap_admin_are_normalised():
    s = AuthSettings.from_env(env(AUTH_MODE="oidc", OIDC_ISSUER="https://login.example.org/", OIDC_CLIENT_ID="c",
                                  OIDC_CLIENT_SECRET="s", OIDC_ALLOWED_DOMAIN="Example.org, firma.de",
                                  AUTH_BOOTSTRAP_ADMIN=" Chefin@Example.org "))
    assert s.oidc_allowed_domains == ("example.org", "firma.de")
    assert s.oidc_issuer == "https://login.example.org"
    assert s.bootstrap_admin == "chefin@example.org"
