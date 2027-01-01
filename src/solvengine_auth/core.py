"""Router, Sitzungs-Cookies, CSRF und die Dependency current_user."""

import logging
import secrets
from urllib.parse import quote

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from . import passwords, sessions, tokens, users
from .config import AuthSettings
from .html import esc, hidden, message, page
from .mail import MailError, Mailer, SmtpMailer
from .ratelimit import RateLimiter
from .security import equal, keyed
from .store import Store, connect

log = logging.getLogger("solvengine_auth")

# Rate-Limits je 15 Minuten (Adresse / IP)
WINDOW = 15 * 60
LIMIT_LINK_EMAIL, LIMIT_LINK_IP = 5, 20
LIMIT_PASSWORD_EMAIL, LIMIT_PASSWORD_IP = 10, 30
LIMIT_CODE_IP = 20
RESET_TTL_MIN = 60
INVITE_TTL_MIN = 24 * 60

# Platzhalter für den Login-Link im Fragment (#t=…): das Fragment verlässt den Browser nie,
# also steht das Token weder im Zugriffslog noch im Referer.
FRAGMENT_JS = (
    "var p=new URLSearchParams(location.hash.slice(1));"
    "var t=document.getElementById('t');t.value=p.get('t')||'';"
    "var n=document.getElementById('n');if(n){n.value=p.get('n')||'/';}"
    "history.replaceState(null,'',location.pathname);"
    "if(!t.value){document.getElementById('missing').hidden=false;}"
)


class LoginRequired(Exception):
    pass


def event(name: str, **fields) -> None:
    """Betriebslog: nur Ereignis und Kennzahlen/IDs, nie Adressen, Tokens oder Links."""
    log.info("auth %s %s", name, " ".join(f"{k}={v}" for k, v in fields.items()))


def safe_next(value: str | None) -> str:
    v = (value or "").strip()
    if not v.startswith("/") or v.startswith("//") or "\\" in v or any(ord(c) < 32 for c in v):
        return "/"
    return v


class Auth:
    def __init__(self, settings: AuthSettings, store: Store | None = None, mailer: Mailer | None = None,
                 http=None):
        self.settings = settings
        self.store = store or connect(settings.database_url, settings.sqlite_path)
        if mailer is None and settings.smtp_url:
            mailer = SmtpMailer(settings.smtp_url, settings.mail_from)
        self.mailer = mailer
        self.http = http
        self.limiter = RateLimiter(self.store, settings.session_secret)
        secure = settings.cookie_secure
        self.session_cookie = "__Host-auth" if secure else "auth"
        self.pre_cookie = "__Host-auth_pre" if secure else "auth_pre"
        self.oidc = None
        self.cloudflare = None
        self.kontingente: dict = {}
        users.ensure_bootstrap_admin(self.store, settings.bootstrap_admin)
        users.purge_audit(self.store, settings.audit_retention_days)
        users.purge_pending(self.store)
        sessions.purge(self.store)
        self.router = self._build_router()

    # --- Nutzerkontingente ---------------------------------------------------------
    def kontingent(self, name: str, standard: int | None = None, label: str = ""):
        """Meldet ein Kontingent an (einmal beim Start der App) und liefert es; /admin zeigt es danach.

        name = Einheit (z. B. "fragen"), standard = Startwert der App (None/0 = unbegrenzt),
        label = Beschriftung in /admin (z. B. "Fragen"). Wiederholter Aufruf liefert dasselbe Objekt."""
        from .kontingent import Kontingent

        if name in self.kontingente:
            return self.kontingente[name]
        k = Kontingent(self.store, name, standard, label)
        self.kontingente[name] = k
        return k

    # --- Anfrage-Kontext -----------------------------------------------------------
    def user_and_csrf(self, request: Request) -> tuple[users.User | None, str]:
        if hasattr(request.state, "auth_user"):
            return request.state.auth_user, request.state.auth_csrf
        user, csrf = None, ""
        if self.settings.mode == "cloudflare" and self.cloudflare is not None:
            user = self.cloudflare.user(request)
            csrf = keyed(self.settings.session_secret, f"cf-csrf:{user.id}") if user else ""
        else:
            found = sessions.load(self.store, request.cookies.get(self.session_cookie))
            if found:
                user, csrf = found
        if not user:
            pre = self.pre_of(request)  # Cookie oder die in dieser Antwort neu gesetzte Vor-Sitzung
            csrf = keyed(self.settings.session_secret, f"pre-csrf:{pre}") if pre else ""
        request.state.auth_user, request.state.auth_csrf = user, csrf
        return user, csrf

    def csrf_ok(self, request: Request, value: str | None) -> bool:
        """Einzige Stelle der CSRF-Prüfung (Formulare des Moduls und der App, auch /logout)."""
        _, expected = self.user_and_csrf(request)
        if equal(expected, value):
            return True
        event("csrf_rejected", path=request.url.path)
        return False

    def check_csrf(self, request: Request, value: str | None) -> None:
        if not self.csrf_ok(request, value):
            raise HTTPException(status_code=403, detail="CSRF-Prüfung fehlgeschlagen")

    def client_ip(self, request: Request) -> str:
        """Nur der konfigurierte Proxy-Header zählt (Plattform: Cf-Connecting-Ip, von Caddy gesetzt);
        ohne Einstellung die Peer-IP — Forwarded-Header von Fremden werden nie gelesen."""
        h = self.settings.client_ip_header
        if h and request.headers.get(h):
            return request.headers[h].split(",")[0].strip()
        return request.client.host if request.client else "-"

    def limit_key_email(self, email: str) -> str:
        """Dieselbe Normalisierung wie die Nutzersuche, sonst umgeht Whitespace das Limit."""
        try:
            return users.normalize_email(email)
        except users.UserError:
            return (email or "").strip().lower()

    # --- Antworten -----------------------------------------------------------------
    def forget_cookie(self, resp: Response, name: str) -> None:
        """Browser löschen __Host-Cookies nur mit denselben Attributen wie beim Setzen."""
        resp.delete_cookie(name, path="/", secure=self.settings.cookie_secure, httponly=True, samesite="lax")

    def html(self, title: str, body: str, status: int = 200, script: str = "", wide: bool = False,
             request: Request | None = None) -> HTMLResponse:
        nonce = secrets.token_urlsafe(16)
        resp = HTMLResponse(page(title, body, self.settings.app_name, nonce, wide, script), status_code=status)
        # no-transform: kein Umschreiben durch Proxies (Cloudflare Email Obfuscation bräche sonst die Adressen)
        resp.headers["Cache-Control"] = "no-store, no-transform"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = (
            f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; img-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if request is not None:
            self.ensure_pre(request, resp)
        return resp

    def ensure_pre(self, request: Request, resp: Response) -> None:
        """Vor-Sitzung: bindet Login-Links an dieses Gerät und trägt das CSRF-Token der Login-Formulare."""
        if not request.cookies.get(self.pre_cookie):
            pre = getattr(request.state, "auth_new_pre", "") or secrets.token_urlsafe(32)
            resp.set_cookie(self.pre_cookie, pre, max_age=24 * 3600, path="/", secure=self.settings.cookie_secure,
                            httponly=True, samesite="lax")
            request.state.auth_new_pre = pre

    def pre_of(self, request: Request) -> str:
        return request.cookies.get(self.pre_cookie) or getattr(request.state, "auth_new_pre", "")

    def login_response(self, user: users.User, next_path: str, how: str) -> RedirectResponse:
        sid, _ = sessions.create(self.store, user.id)
        users.audit(self.store, f"login_{how}", user.id, user.id)
        event(f"login_{how}", user_id=user.id)
        resp = RedirectResponse(safe_next(next_path), status_code=303)
        resp.set_cookie(self.session_cookie, sid, max_age=30 * 24 * 3600, path="/",
                        secure=self.settings.cookie_secure, httponly=True, samesite="lax")
        self.forget_cookie(resp, self.pre_cookie)
        return resp

    def logout_form(self, csrf: str) -> str:
        return (f'<form method="post" action="/logout" class="inline">{hidden("csrf", csrf)}'
                '<button type="submit" class="link">Abmelden</button></form>')

    def error(self, text: str, status: int = 400, request: Request | None = None) -> HTMLResponse:
        body = f"<h1>Anmeldung</h1>{message(text)}<p><a class=\"btn\" href=\"/login\">Zur Anmeldung</a></p>"
        return self.html("Anmeldung", body, status, request=request)

    def send(self, to: str, subject: str, body: str, user_id: int, actor_id: int | None = None) -> bool:
        try:
            if self.mailer is None:
                raise MailError("kein Mailer konfiguriert")
            self.mailer.send(to, subject, body)
            return True
        except MailError as exc:
            users.audit(self.store, "mail_failed", actor_id, user_id, str(exc))
            # ERROR (nicht INFO): der Nutzer bekommt seine Mail nicht, die Antwort bleibt aber neutral — nur das Log
            # macht es für den Betreiber sichtbar (Sentry). Ohne Adresse und Text, nur Fehlertyp/Code/Host.
            log.error("auth mail_failed user_id=%s error=%s smtp_code=%s host=%s", user_id,
                      getattr(exc, "error_type", type(exc).__name__), getattr(exc, "smtp_code", None),
                      getattr(exc, "host", None))
            return False

    def link(self, path: str, token: str, next_path: str = "") -> str:
        frag = f"t={token}" + (f"&n={quote(safe_next(next_path), safe='/')}" if next_path not in ("", "/") else "")
        return f"{self.settings.base_url}{path}#{frag}"

    def send_magic(self, user: users.User, binding: str, next_path: str = "", actor_id: int | None = None,
                   ttl_min: int | None = None) -> bool:
        ttl = ttl_min or self.settings.magic_link_ttl_min
        token = tokens.issue(self.store, user.id, "magic", ttl, binding)
        dauer = f"{ttl if ttl < 120 else ttl // 60} {'Minuten' if ttl < 120 else 'Stunden'}"
        body = (f"Hallo,\n\nmit diesem Link meldest du dich bei {self.settings.app_name} an:\n\n"
                f"{self.link('/auth/magic', token, next_path)}\n\n")
        if binding:
            # Code nur für gebundene Links: er gilt allein auf dem Gerät, das den Link angefordert hat
            # (Einladungen des Admins sind ungebunden — dort hätte ein Code kein Gerät)
            code = tokens.assign_code(self.store, token, self.settings.session_secret)
            body += (f"Kommt diese Mail auf einem anderen Gerät an? Dann gib dort, wo du die Anmeldung gestartet "
                     f"hast, diesen Code ein: {code}\n\n"
                     "Gib den Code niemals weiter, auch nicht am Telefon oder per Nachricht: Wer ihn kennt und die "
                     "Anmeldung gestartet hat, ist damit angemeldet.\n\n"
                     f"Link und Code gelten {dauer} und nur einmal. Wenn du sie nicht angefordert hast, ignoriere diese Mail.\n")
        else:
            body += f"Der Link gilt {dauer} und nur einmal. Wenn du ihn nicht angefordert hast, ignoriere diese Mail.\n"
        users.audit(self.store, "magic_link_requested" if actor_id is None else "magic_link_sent", actor_id, user.id)
        return self.send(user.email, f"Dein Anmeldelink für {self.settings.app_name}", body, user.id, actor_id)

    def send_reset(self, user: users.User, actor_id: int | None) -> bool:
        token = tokens.issue(self.store, user.id, "reset", RESET_TTL_MIN)
        body = (f"Hallo,\n\nüber diesen Link setzt du dein Passwort für {self.settings.app_name}:\n\n"
                f"{self.link('/auth/reset', token)}\n\nDer Link gilt {RESET_TTL_MIN} Minuten und nur einmal.\n")
        users.audit(self.store, "reset_link_sent", actor_id, user.id)
        return self.send(user.email, f"Passwort setzen für {self.settings.app_name}", body, user.id, actor_id)

    # --- Seiten ----------------------------------------------------------------------
    def login_page(self, request: Request, next_path: str, error: str = "", status: int = 200) -> HTMLResponse:
        _, csrf = self.user_and_csrf(request)
        if not csrf:
            self.ensure_pre_now(request)
            _, csrf = self.user_and_csrf(request)
        parts = [f"<h1>Anmelden bei {esc(self.settings.app_name)}</h1>", message(error)]
        if self.oidc is not None:
            parts.append(self.oidc.buttons(next_path))
            if self.settings.local_kind:
                parts.append('<p class="or">oder</p>')
        kind = self.settings.local_kind
        if kind == "magic":
            parts.append(f'<form method="post" action="/login">{hidden("csrf", csrf)}{hidden("next", next_path)}'
                         '<label for="email">E-Mail-Adresse</label>'
                         '<input id="email" name="email" type="email" autocomplete="email" required>'
                         '<button type="submit">Link per E-Mail senden</button></form>')
        elif kind == "local":
            parts.append(f'<form method="post" action="/login">{hidden("csrf", csrf)}{hidden("next", next_path)}'
                         '<label for="email">E-Mail-Adresse</label>'
                         '<input id="email" name="email" type="email" autocomplete="username" required>'
                         '<label for="password">Passwort</label>'
                         '<input id="password" name="password" type="password" autocomplete="current-password" '
                         'required><button type="submit">Anmelden</button></form>'
                         '<p class="muted">Passwort vergessen? Der Admin deiner Organisation schickt dir einen '
                         'Link zum Neusetzen.</p>')
        return self.html("Anmelden", "".join(parts), status, request=request)

    def ensure_pre_now(self, request: Request) -> None:
        """Pre-Cookie schon für diese Antwort festlegen (CSRF-Token im Formular passt zum Cookie)."""
        if not request.cookies.get(self.pre_cookie) and not getattr(request.state, "auth_new_pre", ""):
            request.state.auth_new_pre = secrets.token_urlsafe(32)
        pre = self.pre_of(request)
        request.state.auth_csrf = keyed(self.settings.session_secret, f"pre-csrf:{pre}")

    def check_mail_page(self, request: Request, next_path: str, csrf: str) -> HTMLResponse:
        body = ("<h1>Prüfe dein Postfach</h1>"
                '<p class="ok">Wenn die Adresse für diesen Zugang freigeschaltet ist, kommt gleich eine Mail mit '
                f"einem Anmeldelink und einem Code. Beides gilt {self.settings.magic_link_ttl_min} Minuten.</p>"
                "<p>Klicke auf den Link in der Mail – auf diesem Gerät, dann bist du direkt angemeldet.</p>"
                # Zweiter Weg, gleichwertig sichtbar: Mail kommt auf dem Handy an, angemeldet wird am Laptop
                "<p>Kommt die Mail auf einem anderen Gerät an? Dann gib hier den <b>Code aus der Mail</b> ein:</p>"
                f'<form method="post" action="/auth/magic/code">{hidden("csrf", csrf)}{hidden("next", next_path)}'
                '<label for="code">Code aus der Mail</label><input id="code" name="code" inputmode="numeric" '
                'pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required>'
                '<button type="submit">Anmelden</button></form>')
        return self.html("Postfach prüfen", body, request=request)

    # --- Router --------------------------------------------------------------------
    def _build_router(self) -> APIRouter:
        r = APIRouter()
        s = self.settings

        @r.get("/login", include_in_schema=False)
        def login_get(request: Request, next: str = "/"):
            if s.mode == "cloudflare":
                return RedirectResponse(safe_next(next), status_code=303)
            user, csrf = self.user_and_csrf(request)
            if user:
                return self.html("Angemeldet", f"<h1>Angemeldet</h1><p>als {esc(user.email)}</p>"
                                 f'<p><a class="btn" href="{esc(safe_next(next))}">Weiter</a></p>'
                                 + self.logout_form(csrf))
            return self.login_page(request, safe_next(next))

        @r.post("/login", include_in_schema=False)
        async def login_post(request: Request):
            form = await request.form()
            self.check_csrf(request, form.get("csrf"))
            next_path = safe_next(form.get("next"))
            email = str(form.get("email") or "")
            ip = self.client_ip(request)
            if s.local_kind == "local":
                return self._password_login(request, email, str(form.get("password") or ""), ip, next_path)
            if s.local_kind != "magic":
                raise HTTPException(status_code=404)
            _, csrf = self.user_and_csrf(request)
            allowed = (self.limiter.hit("link_ip", ip, LIMIT_LINK_IP, WINDOW)
                       and self.limiter.hit("link_email", self.limit_key_email(email), LIMIT_LINK_EMAIL, WINDOW))
            if not allowed:
                event("rate_limited", kind="magic")
                return self.check_mail_page(request, next_path, csrf)
            user = users.get_by_email(self.store, email)
            if user is not None and user.active:
                self.send_magic(user, self.pre_of(request), next_path)
                event("magic_requested", known=1)
            else:
                event("magic_requested", known=0)
                if s.magic_unknown_hint:
                    return self.login_page(request, next_path, "Diese E-Mail-Adresse ist für diesen Zugang nicht "
                                           "freigeschaltet. Prüfe die Schreibweise oder wende dich an deine Ansprechperson.")
            return self.check_mail_page(request, next_path, csrf)

        @r.get("/auth/magic", include_in_schema=False)
        def magic_get(request: Request):
            self.ensure_pre_now(request)
            _, csrf = self.user_and_csrf(request)
            body = ('<h1>Anmeldung bestätigen</h1>'
                    f'<form method="post" action="/auth/magic">{hidden("csrf", csrf)}'
                    '<input type="hidden" id="t" name="token">'
                    '<input type="hidden" id="n" name="next" value="/">'
                    '<p id="missing" class="err" hidden>Der Link ist unvollständig. Bitte den Link aus der Mail '
                    "vollständig öffnen.</p>"
                    '<button type="submit">Jetzt anmelden</button></form>'
                    "<noscript><p class=\"err\">Bitte JavaScript erlauben, um den Anmeldelink zu nutzen.</p>"
                    "</noscript>")
            return self.html("Anmeldung bestätigen", body, script=FRAGMENT_JS, request=request)

        @r.post("/auth/magic", include_in_schema=False)
        async def magic_post(request: Request):
            form = await request.form()
            self.check_csrf(request, form.get("csrf"))
            row = tokens.find_valid(self.store, str(form.get("token") or ""), "magic")
            if row is None:
                event("magic_invalid")
                return self.error("Der Link ist ungültig, abgelaufen oder schon benutzt. Fordere einen neuen an.",
                                  request=request)
            user = users.get(self.store, int(row["user_id"]))
            if user is None or not user.active:
                return self.error("Der Link ist ungültig, abgelaufen oder schon benutzt. Fordere einen neuen an.",
                                  request=request)
            if tokens.bound_to(row, request.cookies.get(self.pre_cookie)):
                if not tokens.consume(self.store, row):
                    return self.error("Der Link wurde gerade schon benutzt.", request=request)
                return self.login_response(user, str(form.get("next") or "/"), "magic")
            event("magic_other_device", user_id=user.id)
            body = ("<h1>Anderes Gerät</h1><p>Die Anmeldung wurde auf einem anderen Gerät gestartet. "
                    "Gib dort auf der Seite „Prüfe dein Postfach“ den <b>Code aus der Mail</b> ein.</p>"
                    '<p class="muted">Nur eingeben, wenn du diese Anmeldung gerade selbst gestartet hast. '
                    "Den Code niemals weitergeben. Er gilt so lange wie der Link.</p>")
            return self.html("Anderes Gerät", body)

        @r.post("/auth/magic/code", include_in_schema=False)
        async def magic_code(request: Request):
            form = await request.form()
            self.check_csrf(request, form.get("csrf"))
            if not self.limiter.hit("code_ip", self.client_ip(request), LIMIT_CODE_IP, WINDOW):
                return self.error("Zu viele Versuche. Bitte später erneut.", 429, request=request)
            row = tokens.redeem_code(self.store, request.cookies.get(self.pre_cookie, ""),
                                     str(form.get("code") or ""), s.session_secret)
            user = users.get(self.store, int(row["user_id"])) if row else None
            if user is None or not user.active:
                event("magic_code_failed")
                return self.error("Der Code stimmt nicht oder ist abgelaufen.", request=request)
            return self.login_response(user, str(form.get("next") or "/"), "magic_code")

        @r.post("/logout", include_in_schema=False)
        async def logout(request: Request):
            form = await request.form()
            user, _ = self.user_and_csrf(request)
            target = "/cdn-cgi/access/logout" if s.mode == "cloudflare" else "/login"
            if user is None:
                # Keine Sitzung (veraltetes Formular nach Zurück-Taste oder aus einem zweiten Tab): nichts zu
                # schützen, einfach zur Anmeldeseite — statt einer rohen 403-Antwort
                resp = RedirectResponse("/login", status_code=303)
                self.forget_cookie(resp, self.session_cookie)
                return resp
            if not self.csrf_ok(request, form.get("csrf")):
                # Fremdes oder veraltetes Token bei laufender Sitzung: kein erzwungenes Abmelden; /login zeigt
                # „Angemeldet als …“ mit einem frischen Abmelden-Formular
                return RedirectResponse("/login", status_code=303)
            sessions.destroy(self.store, request.cookies.get(self.session_cookie))
            users.audit(self.store, "logout", user.id, user.id)
            event("logout", user_id=user.id)
            resp = RedirectResponse(target, status_code=303)
            self.forget_cookie(resp, self.session_cookie)
            return resp

        @r.get("/auth/reset", include_in_schema=False)
        def reset_get(request: Request):
            self.ensure_pre_now(request)
            _, csrf = self.user_and_csrf(request)
            body = (f'<h1>Passwort setzen</h1><form method="post" action="/auth/reset">{hidden("csrf", csrf)}'
                    '<input type="hidden" id="t" name="token">'
                    '<p id="missing" class="err" hidden>Der Link ist unvollständig.</p>'
                    '<label for="pw">Neues Passwort (mindestens 12 Zeichen)</label>'
                    '<input id="pw" name="password" type="password" autocomplete="new-password" required>'
                    '<label for="pw2">Wiederholen</label>'
                    '<input id="pw2" name="password2" type="password" autocomplete="new-password" required>'
                    '<button type="submit">Passwort speichern</button></form>')
            return self.html("Passwort setzen", body, script=FRAGMENT_JS, request=request)

        @r.post("/auth/reset", include_in_schema=False)
        async def reset_post(request: Request):
            form = await request.form()
            self.check_csrf(request, form.get("csrf"))
            row = tokens.find_valid(self.store, str(form.get("token") or ""), "reset")
            user = users.get(self.store, int(row["user_id"])) if row else None
            if user is None or not user.active:
                return self.error("Der Link ist ungültig, abgelaufen oder schon benutzt.", request=request)
            pw, pw2 = str(form.get("password") or ""), str(form.get("password2") or "")
            try:
                if pw != pw2:
                    raise passwords.PolicyError("Die beiden Eingaben stimmen nicht überein.")
                passwords.check_policy(pw, user.email)
            except passwords.PolicyError as exc:
                return self.error(f"{exc} Öffne den Link erneut.", request=request)
            if not tokens.consume(self.store, row):
                return self.error("Der Link wurde gerade schon benutzt.", request=request)
            self.store.run("UPDATE auth_users SET password_hash = ? WHERE id = ?",
                           (passwords.hash_password(pw), user.id))
            users.end_access(self.store, user.id)
            users.audit(self.store, "password_set", user.id, user.id)
            return self.login_response(user, "/", "password_reset")

        from . import admin

        admin.register(r, self)
        return r

    def _password_login(self, request: Request, email: str, password: str, ip: str, next_path: str):
        allowed = (self.limiter.hit("pw_ip", ip, LIMIT_PASSWORD_IP, WINDOW)
                   and self.limiter.hit("pw_email", self.limit_key_email(email), LIMIT_PASSWORD_EMAIL, WINDOW))
        if not allowed:
            event("rate_limited", kind="password")
            return self.login_page(request, next_path, "Zu viele Versuche. Bitte in 15 Minuten erneut.", 429)
        user = users.get_by_email(self.store, email)
        row = self.store.one("SELECT password_hash FROM auth_users WHERE id = ?", (user.id,)) if user else None
        ok = passwords.verify_password(row["password_hash"] if row else None, password)
        if not ok or user is None or not user.active:
            event("login_password_failed")
            return self.login_page(request, next_path, "E-Mail-Adresse oder Passwort stimmt nicht.", 400)
        return self.login_response(user, next_path, "password")


def setup_auth(app: FastAPI, settings: AuthSettings | None = None, store: Store | None = None,
               mailer: Mailer | None = None, http=None) -> Auth:
    """Bindet das Auth-Modul in eine FastAPI-App ein (Router, Fehlerbehandlung, current_user)."""
    auth = Auth(settings or AuthSettings.from_env(), store=store, mailer=mailer, http=http)
    if auth.settings.uses_oidc:
        from .oidc import Oidc

        auth.oidc = Oidc(auth)
    if auth.settings.mode == "cloudflare":
        from .cloudflare import Cloudflare

        auth.cloudflare = Cloudflare(auth)
    app.state.solvengine_auth = auth
    app.include_router(auth.router)

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired):
        if request.method == "GET" and "text/html" in request.headers.get("accept", ""):
            target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
            return RedirectResponse(f"/login?next={quote(target, safe='')}", status_code=303)
        return JSONResponse({"detail": "Anmeldung erforderlich"}, status_code=401)

    return auth


def current_user(role: str | None = None):
    """Dependency: angemeldeter, aktiver Nutzer; mit role='admin' nur Admins (sonst 403)."""

    def dependency(request: Request) -> users.User:
        auth: Auth = request.app.state.solvengine_auth
        user, _ = auth.user_and_csrf(request)
        if user is None:
            raise LoginRequired()
        if role == "admin" and not user.is_admin:
            raise HTTPException(status_code=403, detail="Nur für Admins")
        return user

    return dependency


def csrf_token(request: Request) -> str:
    """CSRF-Token der aktuellen Sitzung für eigene Formulare der App (Feldname 'csrf')."""
    auth: Auth = request.app.state.solvengine_auth
    return auth.user_and_csrf(request)[1]
