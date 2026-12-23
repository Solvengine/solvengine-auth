"""Modus cloudflare: Cloudflare Access entscheidet, wer hereinkommt; das Modul prüft das signierte
Token (Cf-Access-Jwt-Assertion bzw. Cookie CF_Authorization) gegen die Team-Domain und die AUD.
Dem Header Cf-Access-Authenticated-User-Email wird nie vertraut. Nutzer, Rollen, Sperren und
/admin liegen wie in den anderen Modi in der Kunden-DB — so wechselt eine App später ohne
Code-Änderung zu magic/mixed."""

import logging
import time

import httpx
import jwt
from fastapi import Request

from . import users

log = logging.getLogger("solvengine_auth")

CACHE_TTL = 3600
MIN_REFRESH = 60  # unbekannte kid lädt die Zertifikate höchstens einmal pro Minute neu


class Cloudflare:
    def __init__(self, auth):
        self.auth = auth
        self.team = auth.settings.cf_team_domain
        self.aud = auth.settings.cf_access_aud
        self.http = auth.http or httpx.Client(timeout=10)
        self._keys: tuple[float, dict] | None = None
        self._last_refresh = 0.0

    def _key(self, kid: str, refresh: bool = False):
        stale = self._keys is None or time.time() - self._keys[0] > CACHE_TTL
        if (refresh or stale) and time.time() - self._last_refresh >= MIN_REFRESH:
            self._last_refresh = time.time()
            r = self.http.get(f"{self.team}/cdn-cgi/access/certs")
            r.raise_for_status()
            self._keys = (time.time(), {k.get("kid"): k for k in r.json().get("keys", [])})
        if self._keys is None:
            raise jwt.InvalidTokenError("Zertifikate nicht geladen")
        k = self._keys[1].get(kid)
        if k is None and not refresh:
            return self._key(kid, refresh=True)
        if k is None:
            raise jwt.InvalidTokenError("unbekannter Schlüssel")
        return jwt.PyJWK(k).key

    def user(self, request: Request) -> users.User | None:
        from .core import event

        token = request.headers.get("cf-access-jwt-assertion") or request.cookies.get("CF_Authorization")
        if not token:
            return None
        try:
            header = jwt.get_unverified_header(token)
            claims = jwt.decode(token, self._key(header.get("kid", "")), algorithms=["RS256"], audience=self.aud,
                                issuer=self.team, leeway=30, options={"require": ["exp", "iss", "aud"]})
            email = users.normalize_email(claims.get("email", ""))
        except httpx.HTTPError as exc:
            # Zertifikate nicht abrufbar: niemand kommt mehr rein — ERROR (Sentry), nur Fehlertyp
            log.error("auth cloudflare_certs_unavailable reason=%s", type(exc).__name__)
            return None
        except (jwt.PyJWTError, users.UserError) as exc:
            event("cloudflare_rejected", reason=type(exc).__name__)
            return None
        u = users.get_by_email(self.auth.store, email)
        if u is None:
            # Access hat den Zugang schon erlaubt: Nutzer anlegen (Rolle user)
            u = users.create(self.auth.store, email)
        return u if u.active else None
