"""Plattform-Regel: Ein abgefangener Fehler, bei dem der Nutzer nicht bekommt, was er wollte, steht auf ERROR
im Log (ohne Personendaten), damit Sentrys Logging-Integration und Log-Wächter ihn sehen."""

import logging
import smtplib
import socket

import httpx
import pytest

from solvengine_auth import mail, users

from fake_idp import GOOGLE, FakeIdp
from helpers import csrf, make
from test_cloudflare import FakeAccess, app as cf_app
from test_oidc import PLATFORM, login


def errors(caplog):
    return [r for r in caplog.records if r.levelno >= logging.ERROR]


# --- SMTP: zweiter Versuch nur vor DATA ---------------------------------------------------
class Conn:
    """Fake-Verbindung; Fehler je Phase einstellbar, zählt Instanzen und Sendeversuche."""
    instances: list["Conn"] = []
    fail_connect: list = []   # je Verbindungsaufbau eine Ausnahme (oder None)
    fail_login = None
    fail_send = None

    def __init__(self, host, port, timeout=None, context=None):
        Conn.instances.append(self)
        self.sent = 0
        if Conn.fail_connect:
            exc = Conn.fail_connect.pop(0)
            if exc is not None:
                raise exc

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context=None):
        pass

    def login(self, user, pw):
        if Conn.fail_login:
            raise Conn.fail_login

    def send_message(self, msg):
        if Conn.fail_send:
            raise Conn.fail_send
        self.sent += 1


@pytest.fixture
def smtp(monkeypatch):
    Conn.instances, Conn.fail_connect, Conn.fail_login, Conn.fail_send = [], [], None, None
    pauses = []
    monkeypatch.setattr(smtplib, "SMTP", Conn)
    monkeypatch.setattr(mail.time, "sleep", pauses.append)
    return pauses


def mailer():
    return mail.SmtpMailer("smtp://u:p@mail.example.org:587", "n@mail.example.org")


def test_dns_failure_is_retried_once_after_a_pause(smtp):
    Conn.fail_connect = [socket.gaierror(-2, "Name or service not known"), None]
    mailer().send("a@example.org", "S", "T")
    assert len(Conn.instances) == 2 and Conn.instances[1].sent == 1
    assert len(smtp) == 1 and smtp[0] > 0


@pytest.mark.parametrize("exc", [TimeoutError("t"), ConnectionResetError("r"),
                                 smtplib.SMTPServerDisconnected("weg"), smtplib.SMTPConnectError(421, b"busy")])
def test_connection_errors_before_data_are_retried(smtp, exc):
    Conn.fail_connect = [exc, None]
    mailer().send("a@example.org", "S", "T")
    assert Conn.instances[1].sent == 1 and len(smtp) == 1


def test_connection_drop_during_login_is_retried(smtp):
    class Once:
        n = 0
    orig = Conn.login

    def login(self, user, pw):
        Once.n += 1
        if Once.n == 1:
            raise smtplib.SMTPServerDisconnected("weg")
        return orig(self, user, pw)
    Conn.login = login
    try:
        mailer().send("a@example.org", "S", "T")
    finally:
        Conn.login = orig
    assert len(Conn.instances) == 2 and Conn.instances[1].sent == 1


def test_permanent_rejection_is_not_retried(smtp):
    Conn.fail_login = smtplib.SMTPAuthenticationError(535, b"bad credentials")
    with pytest.raises(mail.MailError) as e:
        mailer().send("a@example.org", "S", "T")
    assert len(Conn.instances) == 1 and smtp == []
    assert e.value.smtp_code == 535 and e.value.error_type == "SMTPAuthenticationError"


@pytest.mark.parametrize("exc", [smtplib.SMTPServerDisconnected("weg"), TimeoutError("t"),
                                 smtplib.SMTPDataError(451, b"later")])
def test_failure_in_the_send_phase_is_never_retried(smtp, exc):
    """Ab MAIL/RCPT/DATA kann der Server die Mail schon angenommen haben: ein zweiter Versuch könnte sie doppelt senden."""
    Conn.fail_send = exc
    with pytest.raises(mail.MailError):
        mailer().send("a@example.org", "S", "T")
    assert len(Conn.instances) == 1 and smtp == []


def test_both_attempts_failing_raises_mail_error_with_type_and_host(smtp):
    Conn.fail_connect = [socket.gaierror(-2, "x"), socket.gaierror(-2, "x")]
    with pytest.raises(mail.MailError) as e:
        mailer().send("a@example.org", "S", "T")
    assert len(Conn.instances) == 2 and len(smtp) == 1
    assert e.value.error_type == "gaierror" and e.value.smtp_code is None and e.value.host == "mail.example.org"
    assert "a@example.org" not in str(e.value)


# --- Auth.send: mail_failed steht auf ERROR -----------------------------------------------------
def test_mail_failure_is_logged_as_error_without_address(store, caplog):
    users.create(store, "anna@example.org")
    auth, client, _ = make(store)

    class Down:
        def send(self, *a):
            raise mail.MailError("SMTP-Versand fehlgeschlagen: SMTPDataError", error_type="SMTPDataError",
                                 smtp_code=554, host="mail.example.org")
    auth.mailer = Down()
    with caplog.at_level("INFO"):
        r = client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    assert r.status_code == 200 and "Postfach" in r.text  # neutrale Antwort bleibt
    errs = errors(caplog)
    assert len(errs) == 1
    text = errs[0].getMessage()
    assert "mail_failed" in text and "SMTPDataError" in text and "554" in text and "mail.example.org" in text
    assert "anna@example.org" not in caplog.text
    assert "mail_failed" in [e["action"] for e in users.audit_entries(store)]


def test_missing_mailer_is_logged_as_error(store, caplog):
    users.create(store, "anna@example.org")
    auth, client, _ = make(store)
    auth.mailer = None
    with caplog.at_level("INFO"):
        client.post("/login", data={"email": "anna@example.org", "csrf": csrf(client)})
    assert len(errors(caplog)) == 1 and "anna@example.org" not in caplog.text


def test_unknown_address_is_no_error(store, caplog):
    _, client, _ = make(store)
    with caplog.at_level("DEBUG"):
        client.post("/login", data={"email": "niemand@example.org", "csrf": csrf(client)})
    assert errors(caplog) == []


# --- OIDC -------------------------------------------------------------------------------------
@pytest.fixture
def idp():
    return FakeIdp()


def oidc_app(store, idp):
    return make(store, "mixed", http=idp.client(), **PLATFORM)


def test_provider_outage_at_start_is_logged_as_error(store, idp, caplog):
    _, client, _ = oidc_app(store, idp)
    idp.down = True
    with caplog.at_level("INFO"):
        r = client.get("/auth/login/google")
    assert r.status_code == 503
    errs = errors(caplog)
    assert len(errs) == 1 and "oidc_provider_down" in errs[0].getMessage() and "google" in errs[0].getMessage()


def intercept(idp, suffix, response):
    """Antwortet auf URLs mit dem Suffix mit `response`, sonst wie der Fake-IdP (vor oidc_app aufrufen)."""
    orig = idp.handler
    idp.handler = lambda req: response if str(req.url).endswith(suffix) else orig(req)


def test_discovery_client_error_is_logged_as_error(store, idp, caplog):
    intercept(idp, "/.well-known/openid-configuration", httpx.Response(404))
    _, client, _ = oidc_app(store, idp)
    with caplog.at_level("INFO"):
        r = client.get("/auth/login/google")
    assert r.status_code == 503 and len(errors(caplog)) == 1


def test_token_endpoint_misconfiguration_is_logged_as_error(store, idp, caplog):
    users.create(store, "anna@example.org")
    intercept(idp, "/token", httpx.Response(401, json={"error": "invalid_client"}))
    _, client, _ = oidc_app(store, idp)
    with caplog.at_level("INFO"):
        r = login(client, idp, "google", GOOGLE, "g-id", email="anna@example.org", email_verified=True)
    assert r.status_code == 400
    errs = errors(caplog)
    assert len(errs) == 1
    assert "invalid_client" in errs[0].getMessage() and "401" in errs[0].getMessage()
    assert "anna@example.org" not in caplog.text


def test_jwks_outage_in_callback_is_logged_as_error(store, idp, caplog):
    intercept(idp, "/keys", httpx.Response(503))
    _, client, _ = oidc_app(store, idp)
    with caplog.at_level("INFO"):
        r = login(client, idp, "google", GOOGLE, "g-id", email="anna@example.org", email_verified=True)
    assert r.status_code == 503
    assert len(errors(caplog)) == 1 and "oidc_provider_down" in errors(caplog)[0].getMessage()


def test_user_side_oidc_failures_are_no_errors(store, idp, caplog):
    _, client, _ = oidc_app(store, idp)
    start = client.get("/auth/login/google")
    with caplog.at_level("DEBUG"):
        client.get("/auth/callback/google?code=x&state=falsch")                       # state passt nicht
        client.get("/auth/callback/google?error=access_denied&state=x")               # abgebrochen
        client.get(idp.authorize(start.headers["location"], GOOGLE, "g-id", email="a@gmail.com"))  # ok
        again = client.get("/auth/login/google")
        url = idp.authorize(again.headers["location"], GOOGLE, "g-id", email="a@gmail.com")
        idp.codes.clear()                                                             # Code schon verbraucht
        client.get(url)
    assert errors(caplog) == []


# --- Cloudflare Access ------------------------------------------------------------------------------
def test_unreachable_access_certs_are_logged_as_error(store, caplog):
    cf = FakeAccess()
    auth_http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    _, client, _ = make(store, "cloudflare", http=auth_http, CF_ACCESS_TEAM_DOMAIN="solvengine.cloudflareaccess.com",
                        CF_ACCESS_AUD="aud-123", SMTP_URL="", MAIL_FROM="")
    with caplog.at_level("INFO"):
        r = client.get("/", headers={"Cf-Access-Jwt-Assertion": cf.token()})
    assert r.status_code != 200
    assert len(errors(caplog)) == 1 and "cloudflare" in errors(caplog)[0].getMessage()
    assert "anna@example.org" not in caplog.text


def test_invalid_access_token_is_no_error(store, caplog):
    cf = FakeAccess()
    _, client, _ = cf_app(store, cf)
    with caplog.at_level("DEBUG"):
        client.get("/", headers={"Cf-Access-Jwt-Assertion": "kein.jwt.token"})
    assert errors(caplog) == []
