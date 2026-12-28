import smtplib

import pytest

from solvengine_auth import mail, passwords, security
from solvengine_auth.ratelimit import RateLimiter


def test_tokens_have_at_least_128_bits_and_are_unique():
    a, b = security.new_token(), security.new_token()
    assert a != b and len(a) >= 32  # token_urlsafe(32) = 256 Bit
    assert security.hash_token(a) != a and len(security.hash_token(a)) == 64


def test_codes_are_six_digits():
    assert all(len(c) == 6 and c.isdigit() for c in (security.new_code() for _ in range(50)))


def test_keyed_hash_depends_on_secret():
    assert security.keyed("s1" * 20, "x") != security.keyed("s2" * 20, "x")


@pytest.mark.parametrize("pw, reason", [
    ("kurz", "mindestens 12"),
    ("x" * 129, "höchstens 128"),
    ("password1234", "häufig"),
    ("anna.schmidt-2026", "E-Mail"),
])
def test_password_policy_rejects(pw, reason):
    with pytest.raises(passwords.PolicyError, match=reason):
        passwords.check_policy(pw, "anna.schmidt@example.org")


def test_password_policy_accepts_long_passphrase_and_hash_roundtrip():
    pw = "Stute Fohlen Weide 7"
    passwords.check_policy(pw, "anna@example.org")
    h = passwords.hash_password(pw)
    assert h.startswith("$argon2id$")
    assert passwords.verify_password(h, pw) and not passwords.verify_password(h, pw + "x")
    assert not passwords.verify_password(None, pw)


def test_rate_limit_per_key_and_window(store):
    rl = RateLimiter(store, "s" * 40)
    assert all(rl.hit("magic_email", "a@example.org", limit=3, window_s=900) for _ in range(3))
    assert not rl.hit("magic_email", "a@example.org", limit=3, window_s=900)
    assert rl.hit("magic_email", "b@example.org", limit=3, window_s=900)
    assert "a@example.org" not in str(store.query("SELECT key FROM auth_attempts"))


def test_fake_mailer_records_messages():
    m = mail.FakeMailer()
    m.send("a@example.org", "Betreff", "Text")
    assert m.sent == [("a@example.org", "Betreff", "Text")]


class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port, self.calls = host, port, []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context=None):
        self.calls.append("starttls")

    def login(self, user, pw):
        self.calls.append(("login", user, pw))

    def send_message(self, msg):
        self.calls.append(("send", msg["To"], msg["From"], msg["Subject"]))


def test_smtp_mailer_uses_starttls_and_login(monkeypatch):
    FakeSMTP.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    m = mail.SmtpMailer("smtp://user%40x:p%2Fw@mail.example.org:587", "App <noreply@mail.example.org>")
    m.send("a@example.org", "Hallo", "Text")
    s = FakeSMTP.instances[0]
    assert (s.host, s.port) == ("mail.example.org", 587)
    assert s.calls[0] == "starttls" and s.calls[1] == ("login", "user@x", "p/w")
    assert s.calls[2] == ("send", "a@example.org", "App <noreply@mail.example.org>", "Hallo")


def test_smtps_uses_implicit_tls(monkeypatch):
    FakeSMTP.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTP)
    mail.SmtpMailer("smtps://u:p@mail.example.org", "noreply@mail.example.org").send("a@example.org", "S", "T")
    assert FakeSMTP.instances[0].port == 465 and "starttls" not in FakeSMTP.instances[0].calls


def test_smtp_errors_become_mail_error(monkeypatch):
    class Broken(FakeSMTP):
        def send_message(self, msg):
            raise smtplib.SMTPException("kaputt")
    monkeypatch.setattr(smtplib, "SMTP", Broken)
    with pytest.raises(mail.MailError):
        mail.SmtpMailer("smtp://u:p@mail.example.org:587", "n@mail.example.org").send("a@example.org", "S", "T")


def test_unsupported_smtp_scheme_is_rejected():
    with pytest.raises(ValueError, match="smtp"):
        mail.SmtpMailer("http://x", "n@example.org")


# ── send_message: fertige Nachricht (Anhänge, Reply-To) über denselben Versandweg ──

def _nachricht():
    from email.message import EmailMessage

    msg = EmailMessage()
    msg["To"], msg["Subject"], msg["Reply-To"] = "praxis@example.org", "Neuer Fall", "anna@example.org"
    msg.set_content("Vorbericht")
    msg.add_attachment(b"\xff\xd8\xffbild", maintype="image", subtype="jpeg", filename="bild.jpg")
    return msg


class RecordingSMTP(FakeSMTP):
    def send_message(self, msg):
        self.calls.append(("msg", msg))


def test_send_message_sends_the_given_message_with_attachments(monkeypatch):
    FakeSMTP.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP", RecordingSMTP)
    m = mail.SmtpMailer("smtp://u:p@mail.example.org:587", "App <noreply@mail.example.org>")
    m.send_message(_nachricht())
    gesendet = FakeSMTP.instances[0].calls[-1][1]
    assert gesendet["To"] == "praxis@example.org" and gesendet["Reply-To"] == "anna@example.org"
    (anhang,) = list(gesendet.iter_attachments())
    assert anhang.get_filename() == "bild.jpg" and anhang.get_payload(decode=True) == b"\xff\xd8\xffbild"


def test_send_message_always_uses_the_platform_sender(monkeypatch):
    """Eine Versanddomain je Plattform: die App kann keinen anderen Absender setzen."""
    FakeSMTP.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP", RecordingSMTP)
    msg = _nachricht()
    msg["From"] = "chef@kunde.example"
    mail.SmtpMailer("smtp://u:p@mail.example.org:587", "App <noreply@mail.example.org>").send_message(msg)
    gesendet = FakeSMTP.instances[0].calls[-1][1]
    assert gesendet.get_all("From") == ["App <noreply@mail.example.org>"]


def test_send_message_retries_once_on_connection_error_and_maps_errors(monkeypatch):
    versuche = []

    class Wackelig(RecordingSMTP):
        def __init__(self, *a, **kw):
            versuche.append(1)
            if len(versuche) == 1:
                raise OSError("timeout")
            super().__init__(*a, **kw)

    FakeSMTP.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP", Wackelig)
    m = mail.SmtpMailer("smtp://u:p@mail.example.org:587", "n@mail.example.org", retry_pause=0)
    m.send_message(_nachricht())
    assert len(versuche) == 2 and FakeSMTP.instances[0].calls[-1][0] == "msg"

    class Kaputt(FakeSMTP):
        def send_message(self, msg):
            raise smtplib.SMTPDataError(552, b"message too large for praxis@example.org")

    monkeypatch.setattr(smtplib, "SMTP", Kaputt)
    with pytest.raises(mail.MailError) as e:
        m.send_message(_nachricht())
    assert e.value.smtp_code == 552 and "example.org" not in str(e.value).replace("mail.example.org", "")


def test_send_is_the_same_path_as_send_message(monkeypatch):
    """Ein Versandweg: `send` baut nur die Nachricht."""
    m = mail.SmtpMailer("smtp://u:p@mail.example.org:587", "n@mail.example.org")
    gesehen = []
    monkeypatch.setattr(m, "send_message", gesehen.append)
    m.send("a@example.org", "Betreff", "Text")
    (msg,) = gesehen
    assert (msg["To"], msg["Subject"], msg.get_content().strip()) == ("a@example.org", "Betreff", "Text")


def test_fake_mailer_records_full_messages_separately():
    m = mail.FakeMailer()
    msg = _nachricht()
    m.send_message(msg)
    assert m.messages == [msg] and m.sent == []
