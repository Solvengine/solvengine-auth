# Changelog — solvengine-auth

## 0.3.0 (2027-01-01)

- **Nutzerkontingent:** zählbare Einheiten je Nutzer und Kalendermonat (UTC) begrenzen, für jede App mit Login und
  beliebige Einheiten (Fragen, Uploads, Exporte). `auth.kontingent(name, standard=None, label="")` meldet ein
  Kontingent an; `Kontingent.verbrauche(user) -> bool` bucht atomar eine Einheit ab (ein UPSERT mit Bedingung,
  auch bei gleichzeitigen Anfragen über mehrere Verbindungen), `Kontingent.stand(user)` liefert
  `limit`, `verbraucht`, `frei`, `monat`. Geltung: Ausnahme je Nutzer, sonst Standardlimit aus `/admin`, sonst
  Startwert der App; `None` oder `0` = unbegrenzt. Alte Monate bleiben stehen, kein Reset-Job.
- `/admin`: je angemeldetem Kontingent eine Spalte „verbraucht / Limit“, Feld für die Ausnahme je Nutzer und
  Formular für das Standardlimit; CSRF wie bisher, Audit-Einträge `kontingent_standard` und `kontingent_ausnahme`.
  Ohne angemeldetes Kontingent bleibt die Seite unverändert.
- Neue Tabellen `auth_kontingent_verbrauch`, `auth_kontingent_standard`, `auth_kontingent_ausnahme` (idempotent
  beim Start, Postgres und SQLite). Das Löschen eines Nutzers entfernt dessen Zeilen.
- Das Modul kennt keine Texte für Endnutzer und keine Kosten: Meldung, Balken und die Entscheidung, was zählt,
  bleiben in der App. Anlass: app-reprochat, 50 Chatfragen je Nutzerin und Monat.

## 0.2.8 (2026-12-29)

- Kommandozeile `set-role <adresse> <user|admin> [--create]`: unterstützter Weg, einen weiteren Admin anzulegen
  oder die Rolle eines bestehenden Kontos zu ändern (bisher nur von Hand über `users.create(role="admin")` im
  Container). Nutzt `users.create` und `users.set_role` samt deren Regeln (letzter aktiver Admin bleibt Admin) und
  Audit-Einträgen; je Vorgang zusätzlich der Audit-Eintrag `role_set_cli` (kennzeichnet den Weg) und eine Zeile
  `auth cli_role_set user_id=… role=… result=… active=0|1` im Betriebslog (stderr), ohne Adresse. Bei einem
  gesperrten oder wartenden Konto wird die Rolle gesetzt und ein Hinweis ausgegeben; entsperren kann der Befehl nicht. `python -m solvengine_auth` schreibt das Betriebslog des Moduls dafür ab INFO nach stderr.

## 0.2.7 (2026-12-28)

- `SmtpMailer.send_message(msg)`: sendet eine fertige `EmailMessage` (Anhänge, `Reply-To`) über denselben Weg wie
  `send` (eine Wiederholung bei Verbindungsfehlern, `MailError` ohne Adressen). Der Absender ist immer `MAIL_FROM`;
  ein `From` der App wird ersetzt. `send` baut nur noch die Nachricht und ruft `send_message`. `FakeMailer` merkt
  sich solche Nachrichten in `messages`. Anlass: Benachrichtigungen einer App mit Anhang (app-reprochat,
  „Fall einreichen“), ohne dass die App einen eigenen SMTP-Weg baut. Das Protokoll `Mailer` bleibt unverändert.

## 0.2.6 (2026-12-23)

- Fehlerregel: Ein abgefangener Fehler, bei dem der Nutzer nicht bekommt, was er wollte, steht auf Stufe ERROR im
  Log (damit Sentrys Logging-Integration ein Ereignis daraus macht), ohne Personendaten. Betroffen: `mail_failed`
  (Fehlertyp, SMTP-Code, Hostname; keine Adresse; Audit-Eintrag und neutrale Antwort bleiben), `oidc_provider_down`
  (auch wenn Discovery/JWKS mit 4xx antworten oder Pflichtfelder fehlen), Fehlkonfiguration am Token-Endpunkt
  (`oidc_token_endpoint`, Status und OAuth-Fehlercode; `invalid_grant` bleibt ein Nutzerfehler) und nicht
  abrufbare Cloudflare-Access-Zertifikate (`cloudflare_certs_unavailable`). Erwartbare Nutzerfehler (falscher Code,
  abgelaufener Link, abgebrochene Anmeldung, ungültiges Token) bleiben auf INFO.
- SMTP: Bei Verbindungsfehlern vor dem Versand (DNS, Timeout, Abbruch, 4xx beim Verbindungsaufbau/Login) einmal
  nach 2 s erneut versuchen. Nie nach 5xx und nie ab MAIL/RCPT/DATA (kein Doppelversand).

## 0.2.5 (2026-12-05)

- Review 0.2.3/0.2.4: Anmelde-Mail warnt vor der Weitergabe des Codes (Social Engineering: Angreifer fordert
  den Link an und fragt das Opfer nach dem Code); Einladungsmails des Admins versprechen keinen Code mehr;
  `csrf_ok()` ist die einzige CSRF-Prüfung (auch `/logout`); README beschreibt den Code-Weg; tote CSS-Klasse entfernt.

## 0.2.4 (2026-12-05)

- Die Anmelde-Mail enthält neben dem Link einen sechsstelligen Code (Erwartung aus Slack & Co.; Befund 0.2.2:
  Nutzer suchten den Code in der Mail). Der Code gilt nur auf dem Gerät, das die Anmeldung gestartet hat, so
  lange wie der Link, höchstens 5 Fehlversuche. Die Seite „Prüfe dein Postfach“ zeigt das Code-Feld direkt.
  Wird der Link auf einem anderen Gerät geöffnet, verweist die Seite auf den Code aus der Mail (vorher zeigte
  sie einen eigenen Code). Einladungen des Admins (ungebunden) bleiben ohne Code.

## 0.2.3 (2026-12-05)

- `/logout` ohne gültige Sitzung (veraltetes Formular nach der Zurück-Taste oder aus einem zweiten Tab)
  leitet zur Anmeldeseite, statt `403 {"detail": "CSRF-Prüfung fehlgeschlagen"}` zu zeigen. Mit Sitzung
  und falschem Token bleibt die Sitzung bestehen (kein erzwungenes Abmelden), die Antwort ist ebenfalls
  die Anmeldeseite — dort steht „Angemeldet als …“ mit frischem Abmelden-Formular. Befund ReproTraining-Staging.
- `MAGIC_UNKNOWN_HINT=1`: unbekannte oder gesperrte Adresse bekommt beim Anfordern des Links sofort
  „nicht freigeschaltet“ statt der neutralen Postfach-Seite. Standard bleibt neutral (verrät sonst, wer Zugang hat).

## 0.2.2 (2026-11-29)

- „Prüfe dein Postfach“: klare Anweisung (Link in der Mail klicken); das Code-Feld für den Sonderfall
  „Link am anderen Gerät geöffnet“ ist eingeklappt — Nutzer suchten den Code in der Mail.
- `/admin` und `/admin/audit`: Kopfzeile mit „← Zur App“, Nutzer, Audit-Log und Abmelden.

## 0.2.1 (2026-11-29)

- Seiten des Moduls senden `Cache-Control: no-store, no-transform`. Ohne `no-transform` ersetzte
  Cloudflares Email Address Obfuscation die Adressen in `/admin` durch „[email protected]“ (das
  Dekodier-Skript blockt die CSP zu Recht).

## 0.2.0 (2026-11-29)

- `python -m solvengine_auth login-link <email> [--create] [--ttl MIN]`: Einmal-Anmeldelink für
  automatische Tests nach dem Deploy (E2E). Ungebunden, höchstens 15 Minuten, nie für Admins,
  Eintrag `login_link_cli` im Audit-Log. Die Plattform ruft ihn nur auf Staging für den Testnutzer
  aus `E2E_USER_EMAIL` auf (`deploy-wrapper.sh`, Aktion `e2e-login`).

## 0.1.0 (2026-11-27)

Erste Fassung nach der Spezifikation in `templates/app-repo-template/README.md`.

- Modi `local`, `magic`, `oidc` (Kunden-Tenant und Plattform-Registrierung Google/Microsoft),
  `mixed`, `cloudflare`; Wechsel per ENV.
- Sitzungen in der Kunden-DB (SQLite lokal, Postgres über `DATABASE_URL`), Tabellen `auth_*`.
- Login per E-Mail-Link mit Gerätebindung und Code für ein zweites Gerät; Passwort-Login mit
  argon2id und Regeln nach NIST 800-63B; OIDC-Code-Flow mit PKCE, `state`, `nonce`, strenger
  ID-Token-Prüfung und Kontenverknüpfung nur über verifizierte E-Mail.
- `/admin`: Nutzer einzeln und per Liste anlegen, freischalten/sperren, Rolle, Links senden und
  widerrufen, Audit-Log.
- Rate-Limits je Adresse und IP, CSRF, CSP mit Nonce, Logs ohne Adressen und Tokens.
- Nach Sicherheitsreview (2026-11-27): Rate-Limit-Schlüssel normalisiert wie die Nutzersuche,
  Client-IP nur aus `AUTH_CLIENT_IP_HEADER`, CSRF auch auf `/auth/magic` und `/auth/reset`,
  Entra-`email`-Claim auch beim Kunden-Tenant nur mit `xms_edov`, keine automatische Verknüpfung mit
  Admin-Konten, Cookies mit vollen Attributen gelöscht, Rate-Limit vor dem OIDC-Token-Tausch,
  Zertifikats-Neuladen höchstens einmal pro Minute, Secrets nicht im `repr`, Admin-Seite warnt bei
  unbestätigten wartenden Konten.
