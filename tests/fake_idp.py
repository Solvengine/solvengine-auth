"""Kleiner OIDC-Fake ohne Netz: Discovery, JWKS, Token-Endpunkt (prüft PKCE), signiert echte
RS256-ID-Tokens. Läuft als httpx.MockTransport hinter dem http-Client des Moduls."""

import base64
import hashlib
import secrets
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

GOOGLE = "https://accounts.google.com"
MS_DISCOVERY = "https://login.microsoftonline.com/common/v2.0"
MS_CONSUMER_TID = "9188040d-6c67-4c5b-b112-36a304b66dad"
TENANT = "https://login.kunde.example.org"


class FakeIdp:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "k1"
        self.codes: dict[str, dict] = {}
        self.down = False
        self.token_requests: list[dict] = []
        self.tamper: dict = {}
        self.sign_key = None  # gesetzt: signiert mit fremdem Schlüssel, JWKS bleibt

    # --- Endpunkte ----------------------------------------------------------------
    def config(self, base: str) -> dict:
        return {"issuer": base, "authorization_endpoint": f"{base}/authorize", "token_endpoint": f"{base}/token",
                "jwks_uri": f"{base}/keys"}

    def jwks(self) -> dict:
        pub = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        pub.update(kid=self.kid, alg="RS256", use="sig")
        return {"keys": [pub]}

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(503)
        url = str(request.url)
        base = url.split("/.well-known")[0] if "/.well-known/" in url else url.rsplit("/", 1)[0]
        if url.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json=self.config(base))
        if url.endswith("/keys"):
            return httpx.Response(200, json=self.jwks())
        if url.endswith("/token"):
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            self.token_requests.append(form)
            entry = self.codes.pop(form.get("code", ""), None)
            if entry is None:
                return httpx.Response(400, json={"error": "invalid_grant"})
            challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=")
            if challenge.decode() != entry["challenge"] or form["redirect_uri"] != entry["redirect_uri"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json={"id_token": self.sign(entry["claims"]), "token_type": "Bearer"})
        return httpx.Response(404)

    def sign(self, claims: dict) -> str:
        return jwt.encode(claims, self.sign_key or self.key, algorithm="RS256", headers={"kid": self.kid})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))

    # --- Ablauf aus Sicht des Browsers -------------------------------------------
    def authorize(self, location: str, issuer: str, client_id: str, **claims) -> str:
        """Nimmt die Weiterleitung zum IdP entgegen und liefert die Callback-URL mit Code."""
        q = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
        code = secrets.token_urlsafe(16)
        now = int(time.time())
        base = {"iss": issuer, "aud": client_id, "sub": claims.pop("sub", "sub-1"), "iat": now, "exp": now + 300,
                "nonce": q["nonce"]}
        base.update(claims)
        base.update(self.tamper)
        self.codes[code] = {"claims": {k: v for k, v in base.items() if v is not None},
                            "challenge": q["code_challenge"], "redirect_uri": q["redirect_uri"]}
        path = urlsplit(q["redirect_uri"]).path
        return f"{path}?code={code}&state={q['state']}"
