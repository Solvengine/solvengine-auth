"""OIDC-Code-Flow mit PKCE (S256), state und nonce. Anbieter: Kunden-Tenant (OIDC_ISSUER, Variante a)
und Plattform-Registrierung Google/Microsoft (OIDC_PROVIDERS, Variante b). Nutzer landen immer in
der Kunden-DB; verknüpft wird über (Issuer, sub), über die E-Mail nur, wenn sie verifiziert ist."""

import base64
import hashlib
import json
import logging
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse

from . import users
from .html import esc
from .security import equal, keyed

log = logging.getLogger("solvengine_auth")

FLOW_TTL = 600
CACHE_TTL = 3600
MS_CONSUMER_TID = "9188040d-6c67-4c5b-b112-36a304b66dad"


@dataclass(frozen=True)
class Provider:
    name: str
    label: str
    discovery: str
    client_id: str
    client_secret: str
    issuer: str = ""  # fester Issuer; leer bei Microsoft (Issuer hängt am Tenant des Tokens)
    tenant: bool = False


class OidcError(Exception):
    """Ungültige Antwort oder Manipulation → 400."""


class ProviderDown(Exception):
    """Anbieter nicht erreichbar → 503 mit Hinweis auf den Link per E-Mail."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Oidc:
    def __init__(self, auth):
        self.auth = auth
        s = auth.settings
        self.providers: dict[str, Provider] = {}
        if s.oidc_tenant:
            self.providers["tenant"] = Provider("tenant", s.oidc_button_label,
                                                f"{s.oidc_issuer}/.well-known/openid-configuration",
                                                s.oidc_client_id, s.oidc_client_secret, issuer=s.oidc_issuer,
                                                tenant=True)
        for name, cid, secret in s.oidc_platform:
            if name == "google":
                self.providers[name] = Provider(name, "Mit Google anmelden",
                                                "https://accounts.google.com/.well-known/openid-configuration",
                                                cid, secret, issuer="https://accounts.google.com")
            elif name == "microsoft":
                self.providers[name] = Provider(
                    name, "Mit Microsoft anmelden",
                    "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration", cid, secret)
        self.http = auth.http or httpx.Client(timeout=10)
        self._config: dict[str, tuple[float, dict]] = {}
        self._jwks: dict[str, tuple[float, dict]] = {}
        self.flow_cookie = "__Host-auth_oidc" if s.cookie_secure else "auth_oidc"
        self._routes()

    # --- Anbieter-Metadaten ---------------------------------------------------------
    def _get(self, url: str) -> dict:
        try:
            r = self.http.get(url)
        except httpx.HTTPError as exc:
            raise ProviderDown(type(exc).__name__) from exc
        if r.status_code >= 500 or r.status_code == 429:
            raise ProviderDown(f"HTTP {r.status_code}")
        if r.status_code != 200:
            raise ProviderDown(f"HTTP {r.status_code}")  # Metadaten/Schlüssel nicht abrufbar: Anbieter-/Konfig-Problem
        return r.json()

    def config(self, p: Provider) -> dict:
        hit = self._config.get(p.name)
        if hit and time.time() - hit[0] < CACHE_TTL:
            return hit[1]
        cfg = self._get(p.discovery)
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not str(cfg.get(key, "")).startswith("https://"):
                raise ProviderDown(f"Discovery ohne {key}")
        self._config[p.name] = (time.time(), cfg)
        return cfg

    def signing_key(self, p: Provider, kid: str):
        jwks_uri = self.config(p)["jwks_uri"]
        for attempt in (0, 1):
            hit = self._jwks.get(jwks_uri)
            if attempt or not hit or time.time() - hit[0] > CACHE_TTL:
                hit = (time.time(), self._get(jwks_uri))
                self._jwks[jwks_uri] = hit
            for k in hit[1].get("keys", []):
                if k.get("kid") == kid:
                    return jwt.PyJWK(k).key
        raise OidcError("unbekannter Signaturschlüssel")

    # --- Login-Seite ------------------------------------------------------------------
    def buttons(self, next_path: str) -> str:
        q = urlencode({"next": next_path}) if next_path and next_path != "/" else ""
        return "".join(f'<p><a class="btn" href="/auth/login/{esc(p.name)}{"?" + esc(q) if q else ""}">'
                       f"{esc(p.label)}</a></p>" for p in self.providers.values())

    # --- Flow-Cookie (signiert, kurzlebig) -------------------------------------------
    def _pack(self, data: dict) -> str:
        payload = _b64(json.dumps(data, separators=(",", ":")).encode())
        return f"{payload}.{keyed(self.auth.settings.session_secret, 'oidc-flow:' + payload)}"

    def _unpack(self, value: str | None) -> dict:
        payload, _, sig = (value or "").partition(".")
        if not payload or not equal(sig, keyed(self.auth.settings.session_secret, "oidc-flow:" + payload)):
            raise OidcError("Anmeldevorgang unbekannt")
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if data.get("exp", 0) < time.time():
            raise OidcError("Anmeldevorgang abgelaufen")
        return data

    def redirect_uri(self, p: Provider) -> str:
        # immer aus APP_BASE_URL, nie aus dem Host-Header (exakt so beim Anbieter registriert)
        return f"{self.auth.settings.base_url}/auth/callback/{p.name}"

    # --- Routen -------------------------------------------------------------------------
    def _routes(self) -> None:
        from .core import event, safe_next

        router = self.auth.router

        def provider_of(name: str) -> Provider:
            p = self.providers.get(name)
            if p is None:
                raise HTTPException(status_code=404)
            return p

        def down(request: Request, p: Provider, next_path: str, exc: Exception):
            # ERROR: der Nutzer kann sich mit diesem Anbieter nicht anmelden (Sentry), nur Anbieter und Grund
            log.error("auth oidc_provider_down provider=%s reason=%s", p.name, exc)
            return self.auth.login_page(request, next_path,
                                        f"Die Anmeldung mit {p.label.replace('Mit ', '').replace(' anmelden', '')} "
                                        "ist gerade nicht möglich. Bitte nutze den Link per E-Mail oder versuche es "
                                        "später erneut.", 503)

        @router.get("/auth/login/{name}", include_in_schema=False)
        def start(request: Request, name: str, next: str = "/"):
            p = provider_of(name)
            next_path = safe_next(next)
            try:
                cfg = self.config(p)
            except ProviderDown as exc:
                return down(request, p, next_path, exc)
            state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
            challenge = _b64(hashlib.sha256(verifier.encode()).digest())
            params = {"response_type": "code", "client_id": p.client_id, "redirect_uri": self.redirect_uri(p),
                      "scope": "openid email profile", "state": state, "nonce": nonce,
                      "code_challenge": challenge, "code_challenge_method": "S256", "prompt": "select_account"}
            resp = RedirectResponse(f"{cfg['authorization_endpoint']}?{urlencode(params)}", status_code=303)
            flow = self._pack({"p": p.name, "s": state, "n": nonce, "v": verifier, "next": next_path,
                               "exp": int(time.time()) + FLOW_TTL})
            resp.set_cookie(self.flow_cookie, flow, max_age=FLOW_TTL, path="/", secure=self.auth.settings.cookie_secure,
                            httponly=True, samesite="lax")
            return resp

        @router.get("/auth/callback/{name}", include_in_schema=False)
        def callback(request: Request, name: str, code: str = "", state: str = "", error: str = ""):
            p = provider_of(name)
            if not self.auth.limiter.hit("oidc_cb_ip", self.auth.client_ip(request), 20, 900):
                event("rate_limited", kind="oidc_callback")
                return self.auth.error("Zu viele Anmeldeversuche. Bitte später erneut.", 429, request=request)
            try:
                flow = self._unpack(request.cookies.get(self.flow_cookie))
                if flow["p"] != p.name or not equal(flow["s"], state):
                    raise OidcError("state passt nicht")
                if error:
                    event("oidc_cancelled", provider=p.name)
                    return self._fail("Die Anmeldung wurde abgebrochen.", request)
                claims = self._exchange(p, code, flow)
            except ProviderDown as exc:
                return down(request, p, "/", exc)
            except (OidcError, jwt.PyJWTError, KeyError, ValueError) as exc:
                event("oidc_rejected", provider=p.name, reason=type(exc).__name__)
                return self._fail("Die Anmeldung konnte nicht bestätigt werden. Bitte erneut versuchen.", request)
            resp = self._login(request, p, claims, flow["next"])
            self.auth.forget_cookie(resp, self.flow_cookie)
            return resp

    def _fail(self, text: str, request: Request):
        resp = self.auth.error(text, 400, request=request)
        self.auth.forget_cookie(resp, self.flow_cookie)
        return resp

    # --- Token holen und prüfen -----------------------------------------------------------
    def _exchange(self, p: Provider, code: str, flow: dict) -> dict:
        if not code:
            raise OidcError("kein Code")
        cfg = self.config(p)
        try:
            r = self.http.post(cfg["token_endpoint"], data={
                "grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri(p),
                "client_id": p.client_id, "client_secret": p.client_secret, "code_verifier": flow["v"]})
        except httpx.HTTPError as exc:
            raise ProviderDown(type(exc).__name__) from exc
        if r.status_code >= 500:
            raise ProviderDown(f"HTTP {r.status_code}")
        try:
            data = r.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            data = {}
        err = data.get("error") if r.status_code != 200 else None
        if r.status_code != 200 or "id_token" not in data:
            # invalid_grant = Code abgelaufen/schon benutzt (Nutzerfehler); alles andere (invalid_client, 401, leere
            # Antwort) ist Konfiguration oder Anbieter und gehört auf ERROR. Nie Code, Token oder Antwortinhalt loggen.
            if err != "invalid_grant":
                log.error("auth oidc_token_endpoint provider=%s status=%s error=%s", p.name, r.status_code,
                          err if isinstance(err, str) and len(err) < 40 else None)
            raise OidcError(f"Token-Endpunkt HTTP {r.status_code}")
        id_token = data["id_token"]
        header = jwt.get_unverified_header(id_token)
        if header.get("alg") != "RS256":
            raise OidcError("nur RS256")
        claims = jwt.decode(id_token, self.signing_key(p, header.get("kid", "")), algorithms=["RS256"],
                            audience=p.client_id, leeway=60,
                            options={"require": ["iss", "aud", "sub", "exp", "iat", "nonce"]})
        expected_iss = p.issuer or f"https://login.microsoftonline.com/{claims.get('tid', '')}/v2.0"
        if claims["iss"] != expected_iss or (not p.issuer and not claims.get("tid")):
            raise OidcError("Issuer passt nicht")
        if not equal(claims["nonce"], flow["n"]):
            raise OidcError("nonce passt nicht")
        return claims

    def verified_email(self, p: Provider, claims: dict) -> tuple[str | None, str | None]:
        """(verifizierte Adresse oder None, Adresse laut Anbieter)."""
        raw = claims.get("email") or (claims.get("preferred_username") if p.tenant or p.name == "microsoft" else None)
        try:
            claim_email = users.normalize_email(raw) if raw else None
        except users.UserError:
            return None, None
        if claim_email is None:
            return None, None
        domain = claim_email.split("@", 1)[1]
        allowed = self.auth.settings.oidc_allowed_domains
        if p.name == "google":
            ok = claims.get("email_verified") is True and bool(claims.get("email"))
        elif p.name == "microsoft" or "login.microsoftonline.com" in claims.get("iss", ""):
            # Entra: der email-Claim ist vom Tenant-Admin frei beschreibbar (nOAuth) — nur privates Konto
            # oder bestätigte Domain (xms_edov) zählen, auch beim Kunden-Tenant
            ok = bool(claims.get("email")) and (claims.get("tid") == MS_CONSUMER_TID or claims.get("xms_edov") is True)
        else:  # Kunden-Tenant (Google Workspace u. a.): verifiziert laut Claim oder Domain gehört dem Kunden
            ok = claims.get("email_verified") is True or domain in allowed
        return (claim_email if ok else None), claim_email

    def _login(self, request: Request, p: Provider, claims: dict, next_path: str):
        from .core import event

        store = self.auth.store
        iss, sub = claims["iss"], str(claims["sub"])
        email, claim_email = self.verified_email(p, claims)
        allowed = self.auth.settings.oidc_allowed_domains
        user = users.find_by_oidc(store, iss, sub)
        if user is not None:
            user = users.follow_email(store, user, email, claim_email)
        elif (email and (existing := users.get_by_email(store, email)) is not None
              and not existing.oidc_bound and not existing.is_admin):
            # Admin-Konten werden nie automatisch verknüpft (Rechteausweitung über den IdP)
            users.bind_oidc(store, existing.id, iss, sub, claim_email)
            user = users.get(store, existing.id)
        else:
            if not self.auth.limiter.hit("oidc_new_ip", self.auth.client_ip(request), 10, 3600):
                return self.auth.error("Zu viele neue Anmeldungen. Bitte später erneut.", 429, request=request)
            free = email if email and users.get_by_email(store, email) is None else None
            active = bool(free) and free.split("@", 1)[1] in allowed
            user = users.create_oidc(store, free, claim_email, iss, sub, active)
        if not user.active:
            event("oidc_not_approved", provider=p.name, user_id=user.id)
            body = ("<h1>Zugang noch nicht freigeschaltet</h1><p>Deine Anmeldung ist angekommen. Sobald der Admin "
                    "deiner Organisation den Zugang freischaltet, kannst du dich hier anmelden.</p>")
            return self.auth.html("Noch nicht freigeschaltet", body, 403)
        return self.auth.login_response(user, next_path, f"oidc_{p.name}")
