"""Konfiguration ausschließlich über ENV (Plattform-Kontrakt). Fehler früh beim Start melden."""

import os
from dataclasses import dataclass, field
from typing import Mapping

MODES = ("local", "magic", "oidc", "mixed", "cloudflare")
PLATFORM_PROVIDERS = ("google", "microsoft")

# Sitzungsdauer (festgelegt 2026-11-27): Leerlauf 14 Tage, höchstens 30 Tage; Admins 12 h Leerlauf
SESSION_IDLE_SECONDS = 14 * 24 * 3600
SESSION_MAX_SECONDS = 30 * 24 * 3600
ADMIN_IDLE_SECONDS = 12 * 3600


class ConfigError(ValueError):
    pass


def _csv(value: str) -> tuple[str, ...]:
    return tuple(p.strip().lower() for p in value.split(",") if p.strip())


@dataclass(frozen=True)
class AuthSettings:
    mode: str
    session_secret: str = field(repr=False)
    base_url: str
    cookie_secure: bool = True
    app_name: str = "Anmeldung"
    magic_link_ttl_min: int = 15
    magic_unknown_hint: bool = False  # unbekannte Adresse sofort melden statt neutraler Seite (geschlossene Kreise)
    mixed_local_mode: str = "magic"
    smtp_url: str = field(default="", repr=False)
    mail_from: str = ""
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = field(default="", repr=False)
    oidc_allowed_domains: tuple[str, ...] = ()
    oidc_button_label: str = "Mit Firmenkonto anmelden"
    # Plattform-Registrierung (b): ((anbieter, client_id, client_secret), …)
    oidc_platform: tuple[tuple[str, str, str], ...] = field(default=(), repr=False)
    cf_team_domain: str = ""
    cf_access_aud: str = ""
    client_ip_header: str = ""  # z. B. Cf-Connecting-Ip hinter dem Plattform-Proxy; leer = Peer-IP
    database_url: str = ""
    sqlite_path: str = ""
    bootstrap_admin: str = ""
    audit_retention_days: int = 365

    @property
    def local_kind(self) -> str:
        """Welche lokale Anmeldung gilt: 'local'/'magic'; bei mixed laut MIXED_LOCAL_MODE. Bei oidc über die
        Plattform-Registrierung bleibt sie als zweiter Weg aktiv (geteilter Schadensradius)."""
        if self.mode in ("local", "magic"):
            return self.mode
        if self.mode == "mixed" or (self.mode == "oidc" and self.oidc_platform):
            return self.mixed_local_mode
        return ""

    @property
    def uses_oidc(self) -> bool:
        return self.mode in ("oidc", "mixed")

    @property
    def oidc_tenant(self) -> bool:
        return bool(self.oidc_issuer)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "AuthSettings":
        e = os.environ if env is None else env
        get = lambda k, d="": (e.get(k) or d).strip()  # noqa: E731

        mode = get("AUTH_MODE", "local").lower()
        if mode not in MODES:
            raise ConfigError(f"AUTH_MODE muss eins von {', '.join(MODES)} sein, nicht {mode!r}")
        secret = get("SESSION_SECRET")
        if len(secret) < 32:
            raise ConfigError("SESSION_SECRET fehlt oder ist kürzer als 32 Zeichen (openssl rand -hex 32)")
        secure = get("AUTH_COOKIE_SECURE", "1") not in ("0", "false", "no")
        base_url = get("APP_BASE_URL").rstrip("/")
        if not base_url:
            raise ConfigError("APP_BASE_URL fehlt (öffentliche Adresse der App, für Links in Mails)")
        if secure and not base_url.startswith("https://"):
            raise ConfigError("APP_BASE_URL muss mit https:// beginnen (nur lokal: AUTH_COOKIE_SECURE=0)")

        try:
            ttl = int(get("MAGIC_LINK_TTL_MIN", "15"))
            retention = int(get("AUTH_AUDIT_RETENTION_DAYS", "365"))
        except ValueError as exc:
            raise ConfigError("MAGIC_LINK_TTL_MIN und AUTH_AUDIT_RETENTION_DAYS müssen Zahlen sein") from exc
        if not 1 <= ttl <= 60:
            raise ConfigError("MAGIC_LINK_TTL_MIN muss zwischen 1 und 60 liegen")

        mixed_local = get("MIXED_LOCAL_MODE", "magic").lower()
        if mode == "mixed" and mixed_local not in ("local", "magic"):
            raise ConfigError("MIXED_LOCAL_MODE muss local oder magic sein")

        s = cls(
            mode=mode, session_secret=secret, base_url=base_url, cookie_secure=secure,
            app_name=get("AUTH_APP_NAME", "Anmeldung"), magic_link_ttl_min=ttl, mixed_local_mode=mixed_local,
            magic_unknown_hint=get("MAGIC_UNKNOWN_HINT", "0") in ("1", "true", "yes"),
            smtp_url=get("SMTP_URL"), mail_from=get("MAIL_FROM"),
            oidc_issuer=get("OIDC_ISSUER").rstrip("/"), oidc_client_id=get("OIDC_CLIENT_ID"),
            oidc_client_secret=get("OIDC_CLIENT_SECRET"), oidc_allowed_domains=_csv(get("OIDC_ALLOWED_DOMAIN")),
            oidc_button_label=get("OIDC_BUTTON_LABEL", "Mit Firmenkonto anmelden"),
            oidc_platform=_platform(get),
            cf_team_domain=_team_url(get("CF_ACCESS_TEAM_DOMAIN")), cf_access_aud=get("CF_ACCESS_AUD"),
            client_ip_header=get("AUTH_CLIENT_IP_HEADER").lower(),
            database_url=get("DATABASE_URL"), sqlite_path=get("AUTH_SQLITE_PATH"),
            bootstrap_admin=get("AUTH_BOOTSTRAP_ADMIN").lower(), audit_retention_days=retention,
        )
        s._check_mode()
        return s

    def _check_mode(self) -> None:
        if self.local_kind == "magic" or self.local_kind == "local":
            # local braucht Mail für Reset-Links; ohne SMTP wäre ein vergessenes Passwort eine Sackgasse
            if not self.smtp_url or not self.mail_from:
                raise ConfigError("SMTP_URL und MAIL_FROM fehlen (Versand der Login-/Reset-Links)")
        if self.uses_oidc:
            if not self.oidc_issuer and not self.oidc_platform:
                raise ConfigError("oidc/mixed braucht OIDC_ISSUER (Kunden-Tenant) oder OIDC_PROVIDERS (Plattform)")
            if self.oidc_issuer and not (self.oidc_client_id and self.oidc_client_secret):
                raise ConfigError("OIDC_ISSUER braucht OIDC_CLIENT_ID und OIDC_CLIENT_SECRET")
        if self.mode == "cloudflare" and not (self.cf_team_domain and self.cf_access_aud):
            raise ConfigError("CF_ACCESS_TEAM_DOMAIN und CF_ACCESS_AUD sind für den Modus cloudflare nötig")


def _platform(get) -> tuple[tuple[str, str, str], ...]:
    names = _csv(get("OIDC_PROVIDERS"))
    out = []
    for name in names:
        if name not in PLATFORM_PROVIDERS:
            raise ConfigError(f"OIDC_PROVIDERS kennt nur {', '.join(PLATFORM_PROVIDERS)}, nicht {name!r}")
        cid, secret = get(f"OIDC_{name.upper()}_CLIENT_ID"), get(f"OIDC_{name.upper()}_CLIENT_SECRET")
        if not (cid and secret):
            raise ConfigError(f"OIDC_{name.upper()}_CLIENT_ID und OIDC_{name.upper()}_CLIENT_SECRET fehlen")
        out.append((name, cid, secret))
    return tuple(out)


def _team_url(value: str) -> str:
    value = value.strip().rstrip("/")
    if value and not value.startswith("https://"):
        value = "https://" + value
    return value
