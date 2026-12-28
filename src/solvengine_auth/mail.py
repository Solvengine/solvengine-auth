"""Mailversand nur über SMTP_URL/MAIL_FROM (Plattform-Dienst Transaktionsmail). Kein Mail-SDK."""

import smtplib
import ssl
import time
from email.message import EmailMessage
from typing import Protocol
from urllib.parse import unquote, urlsplit


class MailError(RuntimeError):
    """Versand gescheitert. Trägt nur Betriebsdaten für das Log: Fehlertyp, SMTP-Code, Hostname (nie Adressen)."""

    def __init__(self, message: str, error_type: str | None = None, smtp_code: int | None = None,
                 host: str | None = None):
        super().__init__(message)
        self.error_type = error_type or type(self).__name__
        self.smtp_code, self.host = smtp_code, host


class Mailer(Protocol):
    def send(self, to: str, subject: str, body: str) -> None: ...


class FakeMailer:
    """Für Tests und lokale Entwicklung: merkt sich die Mails statt sie zu senden."""

    def __init__(self):
        self.sent: list[tuple[str, str, str]] = []
        self.messages: list[EmailMessage] = []  # über send_message gesendet (Anhänge, Reply-To)

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))

    def send_message(self, msg: EmailMessage) -> None:
        self.messages.append(msg)


class SmtpMailer:
    """smtps://user:pw@host[:465] (TLS ab Verbindungsbeginn) oder smtp://user:pw@host[:587] (STARTTLS
    ist Pflicht). Sonderzeichen in Nutzer/Passwort URL-kodiert."""

    def __init__(self, url: str, sender: str, timeout: int = 15, retry_pause: float = 2.0):
        u = urlsplit(url)
        if u.scheme not in ("smtp", "smtps") or not u.hostname:
            raise ValueError("SMTP_URL muss smtp://… oder smtps://… sein")
        self.implicit_tls = u.scheme == "smtps"
        self.host, self.port = u.hostname, u.port or (465 if self.implicit_tls else 587)
        self.user, self.password = unquote(u.username or ""), unquote(u.password or "")
        self.sender, self.timeout, self.retry_pause = sender, timeout, retry_pause

    def send(self, to: str, subject: str, body: str) -> None:
        msg = EmailMessage()
        msg["To"], msg["Subject"] = to, subject
        msg.set_content(body)
        self.send_message(msg)

    def send_message(self, msg: EmailMessage) -> None:
        """Sendet eine fertige Nachricht (Anhänge, Reply-To, …) über denselben Weg wie `send`: gleiche
        Wiederholung, gleiche Fehlerabbildung. Der Absender ist immer `MAIL_FROM` der Plattform (eine
        Versanddomain); ein `From` der App wird ersetzt."""
        del msg["From"]
        msg["From"] = self.sender
        try:
            try:
                self._deliver(msg)
            except _Retryable:
                # Verbindungsfehler vor dem eigentlichen Versand (DNS, Timeout, Abbruch): einmal nach kurzer Pause neu
                time.sleep(self.retry_pause)
                self._deliver(msg)
        except _Retryable as exc:
            raise self._error(exc.__cause__) from exc.__cause__
        except (smtplib.SMTPException, OSError) as exc:
            raise self._error(exc) from exc

    def _error(self, exc: BaseException) -> MailError:
        # Fehlertext ohne Empfänger (Log-Regel: keine Adressen)
        code = exc.smtp_code if isinstance(exc, smtplib.SMTPResponseException) else None
        return MailError(f"SMTP-Versand fehlgeschlagen: {type(exc).__name__}", type(exc).__name__, code, self.host)

    def _deliver(self, msg: EmailMessage) -> None:
        """Ein Versuch. Nur Fehler vor `send_message` (Verbindung, STARTTLS, Login) gelten als wiederholbar: ab
        MAIL/RCPT/DATA kann der Server die Mail schon angenommen haben, ein zweiter Versuch könnte sie doppelt senden."""
        ctx = ssl.create_default_context()
        sending = False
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
                sending = True
                s.send_message(msg)
        except (smtplib.SMTPException, OSError) as exc:
            if not sending and _transient(exc):
                raise _Retryable() from exc
            raise


class _Retryable(Exception):
    """Interner Marker: der Versuch scheiterte vor dem Versand an einem vorübergehenden Verbindungsfehler."""


def _transient(exc: BaseException) -> bool:
    if isinstance(exc, smtplib.SMTPResponseException):
        return 400 <= exc.smtp_code < 500  # 5xx ist endgültig
    return isinstance(exc, (OSError, smtplib.SMTPServerDisconnected))
