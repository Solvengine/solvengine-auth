# solvengine-auth — Auth-Modul für FastAPI-Apps der Plattform

Login und Nutzerverwaltung für jede App mit eigener Nutzerverwaltung — einmal gepflegt, in jeder
App identisch. Nutzerdaten liegen **immer in der Datenbank des Kunden** (`DATABASE_URL`), es gibt
keinen zentralen Login-Server (Begründung: `docs/architektur-review.md`). Spezifikation:
`templates/app-repo-template/README.md`, Abschnitt „Auth-Modul“.

## Einbau in zehn Zeilen

```python
from fastapi import Depends, FastAPI
from solvengine_auth import User, current_user, setup_auth

app = FastAPI()
setup_auth(app)                      # liest die ENV, bindet /login, /logout, /auth/*, /admin

@app.get("/")
def home(user: User = Depends(current_user())):           # Browser → /login, API → 401
    return {"email": user.email, "role": user.role}

@app.get("/api/admin-only")
def admin_only(user: User = Depends(current_user(role="admin"))):   # sonst 403
    return {"ok": True}
```

```bash
uv add "solvengine-auth @ git+https://github.com/Solvengine/solvengine-auth@v0.1.0"
```

Eigene Formulare der App brauchen das CSRF-Token (`solvengine_auth.csrf_token(request)`, Feldname
`csrf`). Beim ersten Start legt `AUTH_BOOTSTRAP_ADMIN` den ersten Admin an; alle weiteren Nutzer
verwaltet der Kunde unter `/admin`.

## Testlink für automatische Tests (E2E)

```bash
python -m solvengine_auth login-link e2e@solvengine.ai --create   # gibt https://…/auth/magic#t=… aus
```

Einmal-Link für einen eigenen Testnutzer (Rolle `user`, nie Admin), gilt höchstens 15 Minuten auf
jedem Gerät, Audit-Eintrag `login_link_cli`. Läuft nur mit Zugriff auf die Kunden-DB (im
App-Container); die Plattform holt ihn nach dem Staging-Deploy per `deploy-wrapper.sh e2e-login`.
Kein HTTP-Weg, keine Hintertür in der App.

## Kommandozeile: weiterer Admin, Rolle ändern

```bash
python -m solvengine_auth set-role <adresse> admin --create   # weiteren Admin anlegen (oder vorhandenes Konto hochstufen)
python -m solvengine_auth set-role <adresse> user             # Rolle eines bestehenden Kontos ändern
```

Der Weg für den Betreiber, wenn `/admin` nicht reicht (kein Admin erreichbar, Einrichtung vor der Übergabe);
im Alltag setzt der Kunde Rollen selbst unter `/admin`. Läuft wie `login-link` nur mit Zugriff auf die Kunden-DB
(im App-Container), kein HTTP-Weg. Ohne `--create` scheitert der Aufruf bei unbekannter Adresse (Exit 1), mit
`--create` entsteht das Konto gleich mit der genannten Rolle. Es gelten dieselben Regeln wie unter `/admin`
(`users.create`, `users.set_role`): der letzte aktive Admin lässt sich nicht herabstufen. Ein Rollenwechsel wirkt
sofort, auch in laufenden Sitzungen; eine Benachrichtigungsmail gibt es nicht.

Nachweis je Vorgang: eine Zeile im Betriebslog auf stderr, nur mit der Nutzer-ID, nie mit der Adresse:
`auth cli_role_set user_id=7 role=admin result=created active=1` (`created`, `changed` oder `unchanged`); dieselben
Angaben stehen als Ergebnis auf stdout. Ein Aufruf per `docker exec` landet nicht im Container-Log. Der dauerhafte
Nachweis ist deshalb der Audit-Eintrag `role_set_cli` in der Kunden-DB (ohne Akteur, Detail `<rolle> <ergebnis>`),
zusätzlich zu `user_created` bzw. `role_changed`: an ihm ist ein per Kommandozeile angelegter Admin vom
Bootstrap-Admin zu unterscheiden.

Gesperrte und wartende Konten: Die Rolle wird gesetzt, das Konto bleibt aber gesperrt bzw. wartend. Ausgabe und
Log-Zeile zeigen dann `active=0`, und auf stderr steht der Hinweis, dass sich das Konto so nicht anmelden kann
(Exit 0). Offen: Die Kommandozeile kann nicht entsperren oder freischalten; das geht nur unter `/admin`.

## Modi (`AUTH_MODE`)

| Modus | Anmeldung | Wer darf hinein |
|---|---|---|
| `local` | E-Mail + Passwort (argon2id, Regeln nach NIST 800-63B); Passwort setzt der Nutzer über einen Link, den der Admin schickt | nur vom Admin angelegte Nutzer |
| `magic` | E-Mail mit Link und 6-stelligem Code (15 Min, einmalig); Link fürs gleiche Gerät, Code zum Abtippen, wenn die Mail auf einem anderen Gerät ankommt — beides gilt nur für das Gerät, das die Anmeldung gestartet hat | nur vom Admin angelegte, freigeschaltete Nutzer; unbekannte Adressen sehen dieselbe neutrale Seite (oder mit `MAGIC_UNKNOWN_HINT=1` sofort den Hinweis „nicht freigeschaltet“) |
| `oidc` | „Mit Google / Microsoft anmelden“ (Plattform-Registrierung, `OIDC_PROVIDERS`) oder Firmenkonto des Kunden (`OIDC_ISSUER`); bei Plattform-Registrierung bleibt der E-Mail-Link als zweiter Weg aktiv | `OIDC_ALLOWED_DOMAIN` sofort, alle anderen „warten auf Freischaltung“ durch den Admin |
| `mixed` | OIDC + E-Mail-Link bzw. Passwort (`MIXED_LOCAL_MODE`) auf einer Seite — **Standard für gemischte Zielgruppen** | wie oben |
| `cloudflare` | Cloudflare Access vor der App; das Modul prüft das signierte Access-Token (nie den Klartext-Header) | wer Access hereinlässt — Sperren und Rollen trotzdem über `/admin` |

Wechsel zwischen den Modi ist eine `.env`-Änderung, kein Code.

## ENV

| Variable | Pflicht | Bedeutung |
|---|---|---|
| `AUTH_MODE` | nein (`local`) | `local` · `magic` · `oidc` · `mixed` · `cloudflare` |
| `SESSION_SECRET` | ja | ≥ 32 Zeichen (`openssl rand -hex 32`); signiert CSRF-Token, OIDC-Flow-Cookie, Rate-Limit-Schlüssel |
| `APP_BASE_URL` | ja | öffentliche https-Adresse der App; Basis für Links in Mails und OIDC-Redirect-URI |
| `DATABASE_URL` | ja (Prod) | Plattform-Postgres des Kunden; Tabellen `auth_*` werden idempotent angelegt |
| `AUTH_SQLITE_PATH` | nur lokal | SQLite statt Postgres (Entwicklung, Tests) |
| `AUTH_APP_NAME` | nein | Name in Seiten und Mails |
| `AUTH_BOOTSTRAP_ADMIN` | empfohlen | E-Mail des ersten Admins (wirkt nur, solange kein aktiver Admin existiert) |
| `SMTP_URL`, `MAIL_FROM` | bei `local`/`magic`/`mixed` | Plattform-Dienst Transaktionsmail (`scripts/mail-ctl.sh`): `smtp://user:pw@host:587` (STARTTLS) oder `smtps://…:465`; Absender `Kunde <noreply@mail.solvengine.ai>` |
| `MAGIC_LINK_TTL_MIN` | nein (15) | Gültigkeit des Login-Links, 1–60 |
| `MAGIC_UNKNOWN_HINT` | nein (`0`) | `1`: unbekannte oder gesperrte Adresse bekommt sofort „nicht freigeschaltet“ statt der neutralen Postfach-Seite. Verrät, welche Adressen Zugang haben — nur für geschlossene, kleine Nutzerkreise (vom Admin eingeladen), nicht für Apps mit Selbstregistrierung |
| `MIXED_LOCAL_MODE` | nein (`magic`) | lokaler Weg bei `mixed` und bei `oidc` mit Plattform-Registrierung: `magic` oder `local` |
| `OIDC_PROVIDERS` | Variante b | `google,microsoft` — Plattform-Apps (`scripts/auth-ctl.sh add-host` schreibt alles) |
| `OIDC_GOOGLE_CLIENT_ID/_SECRET`, `OIDC_MICROSOFT_CLIENT_ID/_SECRET` | je Anbieter | Werte der Plattform-Apps (1Password) |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | Variante a | IdP des Kunden (Entra ID, Google Workspace); Discovery über `.well-known/openid-configuration` |
| `OIDC_ALLOWED_DOMAIN` | nein | Domains (Komma), deren verifizierte Nutzer sofort aktiv sind |
| `OIDC_BUTTON_LABEL` | nein | Beschriftung für den Kunden-Tenant |
| `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD` | bei `cloudflare` | Team-Domain (`team.cloudflareaccess.com`) und Application-AUD |
| `AUTH_CLIENT_IP_HEADER` | Plattform: `Cf-Connecting-Ip` | Header mit der echten Client-IP für die Rate-Limits (setzt Caddy hinter dem Tunnel); leer = Peer-IP. Nie einen Header eintragen, den Fremde setzen können |
| `AUTH_AUDIT_RETENTION_DAYS` | nein (365) | Aufbewahrung des Audit-Logs |
| `AUTH_COOKIE_SECURE` | nur lokal `0` | ohne https (Entwicklung) |

Eigene Benachrichtigungen der App (auch mit Anhang) gehen über denselben Dienst: `SmtpMailer(SMTP_URL, MAIL_FROM).send_message(msg)` mit einer fertigen `EmailMessage`; der Absender wird immer auf `MAIL_FROM` gesetzt. In Tests `FakeMailer` (`messages`).

## Abläufe

**magic** — `GET /login` → Nutzer gibt E-Mail ein → `POST /login` (CSRF) → immer die Seite „Prüfe dein
Postfach“; nur für aktive Nutzer geht eine Mail mit `APP_BASE_URL/auth/magic#t=<token>` (Token im
Fragment: nie im Zugriffslog, nie im Referer). Klick → Seite mit Button → `POST /auth/magic` löst
das Token ein (atomar, einmalig) → Sitzung. Die Mail trägt zusätzlich einen sechsstelligen Code: kommt sie auf
einem anderen Gerät an, gibt der Nutzer ihn am anfragenden Gerät unter „Prüfe dein Postfach“ ein
(`POST /auth/magic/code`, nur mit dessen Vor-Sitzung gültig, 5 Versuche). Der Link auf dem anderen Gerät meldet
nicht an, sondern verweist auf den Code aus der Mail.

**local** — `POST /login` mit E-Mail + Passwort; Fehlermeldung für falsches Passwort und unbekannte
Adresse gleich, Rechenzeit ebenso. Passwort setzen/zurücksetzen nur über einen Link vom Admin
(`/auth/reset#t=…`, 60 Min), danach enden alle anderen Sitzungen des Nutzers.

**oidc / mixed** — `GET /auth/login/<anbieter>` → Weiterleitung zum Anbieter (Code-Flow, PKCE S256,
`state` und `nonce` im signierten Flow-Cookie, Redirect-URI fest aus `APP_BASE_URL`) →
`GET /auth/callback/<anbieter>` → Token-Tausch, ID-Token-Prüfung (RS256, JWKS, `iss`, `aud`, `exp`,
`nonce`) → Konto: bekannt über (Issuer, `sub`); sonst Verknüpfung mit vorhandenem Konto **nur bei
verifizierter E-Mail** (Google `email_verified`; Microsoft privates Konto oder `xms_edov`;
Kunden-Tenant `email_verified` oder eigene Domain); sonst neues Konto „wartet auf Freischaltung“
(verfällt nach 30 Tagen). Rolle kommt nie aus Claims. Anbieter gestört → Fehlerseite mit
E-Mail-Formular.

**cloudflare** — jede Anfrage trägt `Cf-Access-Jwt-Assertion` (oder Cookie `CF_Authorization`); das
Modul prüft Signatur (JWKS der Team-Domain), `iss`, `aud`, `exp` und legt unbekannte Nutzer an.
`/login` leitet weiter, `/logout` führt zu `/cdn-cgi/access/logout`.

## Sitzungen und Sicherheit

- Sitzung serverseitig (`auth_sessions`, nur Hash der Cookie-ID), Cookie `__Host-auth`
  httpOnly/Secure/SameSite=Lax; Leerlauf 14 Tage, höchstens 30 Tage, Admins 12 h Leerlauf.
  Rolle und Status liest jede Anfrage aus der DB: Sperren und Rollenwechsel wirken sofort.
- Rate-Limits je Adresse und IP (15 Min): Link 5/20, Passwort 10/30, Code 20; neue OIDC-Konten 10/h
  je IP. Gespeichert wird nur ein HMAC, nie Adresse oder IP.
- CSRF-Token auf jedem Formular, auch beim Einlösen von Login- und Reset-Links (kein Login-CSRF über
  fremde Einladungslinks); strenge CSP mit Nonce; `next` nur relative Pfade.
- Kontenverknüpfung über OIDC nie auf Admin-Konten und bei Microsoft/Entra nur mit privatem Konto oder
  `xms_edov`, auch beim Kunden-Tenant (der `email`-Claim ist dort vom Tenant-Admin beschreibbar).
- Audit-Log in der Kunden-DB (`auth_audit_log`): wer hat wann welchen Nutzer angelegt, gesperrt,
  Rolle geändert, Links gesendet/widerrufen, Logins, Mail-Fehler. Betriebslog (stdout) nur
  Ereignisse und IDs — nie Adressen, Tokens oder Links.
  Fehler, bei denen der Nutzer sein Ziel nicht erreicht (Mailversand, Anbieter nicht erreichbar, Token-Endpunkt
  abgelehnt, Access-Zertifikate nicht abrufbar), stehen auf ERROR (Logger `solvengine_auth`), damit Sentry sie als
  Ereignis sieht. Der Mailversand wiederholt bei Verbindungsfehlern vor dem Versand einmal nach 2 s, nie danach.
- Datensparsamkeit: Löschen eines Nutzers entfernt Konto, Sitzungen und Links; das Audit-Log behält
  nur die Nummer. Wartende OIDC-Konten verfallen nach 30 Tagen.

## /admin (Pflicht-Feature, Selbstverwaltung durch den Kunden)

Nutzer anlegen (einzeln, per Liste „eine Adresse je Zeile, optional `, admin`“), freischalten/sperren,
Rolle setzen, löschen, Login-Link (magic, 24 h, auf jedem Gerät einlösbar) bzw. Passwort-Link (local)
senden, offene Links widerrufen, Audit-Log einsehen. Der letzte aktive Admin kann sich nicht
selbst aussperren.

## Nutzerkontingent (zählbare Einheiten je Nutzer und Monat)

Für Apps, die je Nutzer begrenzen wollen: Fragen, Uploads, Exporte. Das Modul zählt, begrenzt und verwaltet.
Die App entscheidet, was eine Einheit ist, wann sie abbucht und wie sie Stand und Meldung zeigt; das Modul
kennt keine Kosten und keine Texte für Endnutzer.

```python
auth = setup_auth(app)
fragen = auth.kontingent("fragen", int(os.environ.get("FRAGEN_JE_MONAT", "50")), label="Fragen")

@app.post("/api/chat")
def chat(user: User = Depends(current_user())):
    if not fragen.verbrauche(user):          # bucht genau eine Einheit ab, False = Limit erreicht
        raise HTTPException(429, "Kontingent für diesen Monat aufgebraucht")
    ...

@app.get("/api/kontingent")
def kontingent(user: User = Depends(current_user())):
    return fragen.stand(user)                # {"limit": 50, "verbraucht": 3, "frei": 47, "monat": "2027-01"}
```

| Aufruf | Ergebnis |
|---|---|
| `auth.kontingent(name: str, standard: int \| None = None, label: str = "") -> Kontingent` | Meldet das Kontingent an (einmal beim Start). `name`: Kleinbuchstaben, Ziffern, `_`, `-`, höchstens 40 Zeichen. `standard`: Startwert der App. `label`: Beschriftung in `/admin`. Ein zweiter Aufruf mit demselben Namen liefert dasselbe Objekt. Alle Kontingente: `auth.kontingente` (dict). |
| `Kontingent.verbrauche(user) -> bool` | Bucht eine Einheit im laufenden Monat ab. `False`, wenn das Limit erreicht ist; dann wird nichts gezählt. Atomar, auch bei gleichzeitigen Anfragen und mehreren Prozessen (ein UPSERT mit Bedingung). |
| `Kontingent.stand(user) -> dict` | `{"limit": int \| None, "verbraucht": int, "frei": int \| None, "monat": "JJJJ-MM"}`; `limit` und `frei` sind `None` bei unbegrenzt, `frei` ist nie negativ. |
| `Kontingent.limit(user) -> int \| None` | Geltendes Limit, `None` = unbegrenzt. |
| `Kontingent.setze_standard(grenze)`, `Kontingent.setze_ausnahme(user, grenze)` | Dasselbe wie die Formulare in `/admin`, ohne Audit-Eintrag. `None` entfernt den Wert, `0` = unbegrenzt. |

| `Kontingent.uebersicht()` | Verbrauch, Ausnahme und Limit aller Nutzer für den laufenden Monat mit einer festen Zahl von Abfragen (`.verbraucht(user)`, `.ausnahme(user)`, `.limit(user)`); für Listen wie `/admin`. |

`user` ist überall ein `User` oder dessen ganzzahlige `id`; alles andere (`None` für anonym, Text) löst
`ValueError` aus.

Regeln:

- **Geltung:** Ausnahme je Nutzer, sonst Standardlimit aus `/admin`, sonst Startwert der App.
- **Unbegrenzt:** `None` oder `0`. Gezählt wird trotzdem.
- **Monat:** Kalendermonat nach UTC. Alte Monate bleiben stehen (Auswertung), es gibt keinen Reset-Job.
- **Senken unter den Verbrauch:** sperrt sofort, der Zähler bleibt.
- **Löschen eines Nutzers:** entfernt dessen Verbrauch und Ausnahme; auch ein verfallenes, nie freigeschaltetes
  Konto hinterlässt keine Zeilen.
- **Log:** `auth kontingent_erreicht name=… user_id=… limit=…` auf INFO, ohne Adresse. Ein erreichtes Limit ist
  kein Fehler.

`/admin` zeigt je angemeldetem Kontingent eine Spalte „verbraucht / Limit“ für den laufenden Monat, ein Feld für
die Ausnahme je Nutzer (leer = Standard, 0 = unbegrenzt) und ein Formular für das Standardlimit (leer = Vorgabe
der App). Jede Änderung braucht das CSRF-Token und schreibt einen Audit-Eintrag (`kontingent_standard`,
`kontingent_ausnahme`). Ohne angemeldetes Kontingent sieht die Seite aus wie bisher.

Tabellen (idempotent beim Start angelegt, Postgres und SQLite):

| Tabelle | Inhalt | Schlüssel |
|---|---|---|
| `auth_kontingent_verbrauch` | `name`, `user_id`, `monat` (`JJJJ-MM`), `verbraucht` | `(name, user_id, monat)` |
| `auth_kontingent_standard` | `name`, `grenze` (0 = unbegrenzt) | `name` |
| `auth_kontingent_ausnahme` | `name`, `user_id`, `grenze` (0 = unbegrenzt) | `(name, user_id)` |

Nicht im Modul: Meldungstexte, Balken, die Entscheidung, was zählt, Ausnahmen wie E2E-Testnutzer oder
fehlgeschlagene Antworten. Eine Rückbuchung gibt es nicht; wer nur gelungene Vorgänge zählen will, bucht nach
dem Erfolg ab und prüft vorher mit `stand()`.

## Entwicklung

```bash
cd packages/auth-fastapi
uv run --extra test pytest --cov                       # SQLite
docker run -d --rm --name pg -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:17-alpine
TEST_DATABASE_URL=postgresql://postgres:test@127.0.0.1:55432/postgres uv run --extra test pytest -q
```

TDD ist Pflicht (CI-Job `packages`, TDD-Gate für `packages/*/src`). OIDC-Tests laufen gegen einen
Fake-IdP ohne Netz (`tests/fake_idp.py`), Mail gegen `FakeMailer`.
