"""Mailversand nur über SMTP_URL/MAIL_FROM (Plattform-Dienst Transaktionsmail). Kein Mail-SDK."""

import smtplib
import ssl
from email.message import EmailMessage
from typing import Protocol
from urllib.parse import unquote, urlsplit


class MailError(RuntimeError):
    pass


class Mailer(Protocol):
    def send(self, to: str, subject: str, body: str) -> None: ...


class FakeMailer:
    """Für Tests und lokale Entwicklung: merkt sich die Mails statt sie zu senden."""

    def __init__(self):
        self.sent: list[tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))


class SmtpMailer:
    """smtps://user:pw@host[:465] (TLS ab Verbindungsbeginn) oder smtp://user:pw@host[:587] (STARTTLS
    ist Pflicht). Sonderzeichen in Nutzer/Passwort URL-kodiert."""

    def __init__(self, url: str, sender: str, timeout: int = 15):
        u = urlsplit(url)
        if u.scheme not in ("smtp", "smtps") or not u.hostname:
            raise ValueError("SMTP_URL muss smtp://… oder smtps://… sein")
        self.implicit_tls = u.scheme == "smtps"
        self.host, self.port = u.hostname, u.port or (465 if self.implicit_tls else 587)
        self.user, self.password = unquote(u.username or ""), unquote(u.password or "")
        self.sender, self.timeout = sender, timeout

    def send(self, to: str, subject: str, body: str) -> None:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.sender, to, subject
        msg.set_content(body)
        ctx = ssl.create_default_context()
        try:
            if self.implicit_tls:
                conn = smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=ctx)
            else:
                conn = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
            with conn as s:
                if not self.implicit_tls:
                    s.starttls(context=ctx)
                if self.user:
                    s.login(self.user, self.password)
                s.send_message(msg)
        except (smtplib.SMTPException, OSError) as exc:
            # Fehlertext ohne Empfänger (Log-Regel: keine Adressen)
            raise MailError(f"SMTP-Versand fehlgeschlagen: {type(exc).__name__}") from exc
