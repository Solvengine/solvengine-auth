"""Admin-Bereich /admin: Selbstverwaltung durch den Kunden (Nutzer anlegen einzeln und per Liste,
freischalten/sperren, Rolle, Login- bzw. Reset-Link senden, offene Links widerrufen, löschen,
Audit-Log). Server-gerendert, jede Aktion per POST mit CSRF-Token."""

from fastapi import APIRouter, Depends, HTTPException, Request

from . import tokens, users
from .html import esc, hidden, message


def register(router: APIRouter, auth) -> None:
    from .core import current_user, event

    admin_only = Depends(current_user(role="admin"))

    def status_of(u: users.User) -> str:
        if u.active:
            return "aktiv"
        return "wartet auf Freischaltung" if getattr(u, "pending", False) else "gesperrt"

    def render(request: Request, msg: str = "", kind: str = "ok", status: int = 200):
        me, csrf = auth.user_and_csrf(request)
        local = auth.settings.local_kind
        link_label = {"magic": "Login-Link senden", "local": "Passwort-Link senden"}.get(local, "")
        def form(uid: int, action: str, label: str, extra: str = "") -> str:
            return (f'<form method="post" action="/admin/users/{uid}/{action}" class="inline">{hidden("csrf", csrf)}'
                    f'{extra}<button class="small" type="submit">{esc(label)}</button></form>')

        # je Kontingent eine Übersicht (feste Zahl von Abfragen), nicht je Nutzer fragen
        kontingente = [(k, k.uebersicht()) for k in auth.kontingente.values()]

        def zahl(wert) -> str:
            return "unbegrenzt" if not wert else str(wert)

        def kontingent_zelle(k, stand, u) -> str:
            """Verbrauch des laufenden Monats und geltendes Limit; darunter das Formular für die Ausnahme."""
            ausnahme = stand.ausnahme(u)
            return (f"<td>{stand.verbraucht(u)} / {zahl(stand.limit(u))}"
                    f'<form method="post" action="/admin/users/{u.id}/kontingent/{esc(k.name)}" class="inline">'
                    f'{hidden("csrf", csrf)}<input name="limit" type="number" min="0" step="1" size="5" '
                    f'value="{"" if ausnahme is None else ausnahme}" aria-label="Limit für {esc(k.label)}" '
                    'placeholder="Standard"><button class="small" type="submit">Setzen</button></form></td>')

        rows = []
        for u in users.list_all(auth.store):
            def f(action, label, extra="", uid=u.id):
                return form(uid, action, label, extra)
            actions = [
                f("active", "Sperren" if u.active else "Freischalten", hidden("active", "0" if u.active else "1")),
                f("role", "Zum User" if u.is_admin else "Zum Admin", hidden("role", "user" if u.is_admin else "admin")),
            ]
            if link_label and u.active and u.email:
                actions.append(f("send-link", link_label))
            if local:
                actions.append(f("revoke-links", f"Offene Links widerrufen ({tokens.count_open(auth.store, u.id)})"))
            if u.id != me.id:
                actions.append(f("delete", "Löschen"))
            login = ", ".join(x for x in ("Passwort" if u.has_password else "", "Firmenkonto" if u.oidc_bound else "")
                              if x) or "–"
            ident = esc(u.email) if u.email else (
                f'<span class="err">{esc(u.oidc_email or "(ohne Adresse)")} – unbestätigt, Herkunft '
                f'{esc(u.oidc_issuer or "?")}. Nicht freischalten, wenn du diese Person nicht kennst.</span>')
            rows.append(f"<tr><td>{ident}</td><td>{esc(u.role)}</td>"
                        f"<td>{esc(status_of(u))}</td><td>{esc(login)}</td>"
                        f"<td>{esc((u.last_login_at or '')[:16].replace('T', ' '))}</td>"
                        f"{''.join(kontingent_zelle(k, st, u) for k, st in kontingente)}<td>{''.join(actions)}</td></tr>")
        body = (nav(csrf, "admin") + f"<h1>Nutzerverwaltung</h1>{message(msg, kind)}"
                f'<p class="muted">Angemeldet als {esc(me.email)}</p>'
                "<h2>Nutzer anlegen</h2>"
                f'<form method="post" action="/admin/users">{hidden("csrf", csrf)}'
                '<label for="email">E-Mail-Adresse</label><input id="email" name="email" type="email" required>'
                '<label for="role">Rolle</label><select id="role" name="role"><option value="user">user</option>'
                '<option value="admin">admin</option></select><button type="submit">Anlegen</button></form>'
                "<h2>Mehrere anlegen</h2>"
                f'<form method="post" action="/admin/users/bulk">{hidden("csrf", csrf)}'
                '<label for="text">Eine Adresse je Zeile (optional „, admin“)</label>'
                '<textarea id="text" name="text" rows="5"></textarea><button type="submit">Alle anlegen</button></form>'
                + kontingent_block([k for k, _ in kontingente], csrf) +
                f"<h2>Nutzer ({len(rows)})</h2><table><tr><th>E-Mail</th><th>Rolle</th><th>Status</th>"
                f"<th>Anmeldung</th><th>Letzter Login</th>"
                + "".join(f"<th>{esc(k.label)} (verbraucht / Limit)</th>" for k, _ in kontingente)
                + f"<th></th></tr>{''.join(rows)}</table>")
        return auth.html("Nutzerverwaltung", body, status, wide=True)

    def kontingent_block(kontingente, csrf: str) -> str:
        """Standardlimit je angemeldetem Kontingent. Ohne Kontingent bleibt die Seite wie ohne das Feature."""
        if not kontingente:
            return ""
        teile = ["<h2>Kontingente je Monat</h2>"
                 '<p class="muted">Leer = Vorgabe der App, 0 = unbegrenzt. In der Nutzerliste: leer = Standard, '
                 "0 = unbegrenzt. Gezählt wird je Kalendermonat (UTC).</p>"]
        for k in kontingente:
            gesetzt = k.standard_admin()
            vorgabe = "unbegrenzt" if not k.standard else str(k.standard)
            teile.append(
                f'<form method="post" action="/admin/kontingent/{esc(k.name)}/standard">{hidden("csrf", csrf)}'
                f'<label for="kontingent-{esc(k.name)}">{esc(k.label)}: Standardlimit je Nutzer '
                f'(Vorgabe der App: {vorgabe})</label>'
                f'<input id="kontingent-{esc(k.name)}" name="limit" type="number" min="0" step="1" '
                f'value="{"" if gesetzt is None else gesetzt}"><button type="submit">Speichern</button></form>')
        return "".join(teile)

    def kontingent_of(name: str):
        k = auth.kontingente.get(name)
        if k is None:
            raise HTTPException(status_code=404, detail="Kontingent nicht gefunden")
        return k

    def grenze_of(form: dict) -> int | None:
        """Formularfeld limit: leer = nicht gesetzt, sonst ganze Zahl ab 0. ValueError bei allem anderen."""
        text = form.get("limit", "").strip()
        if not text:
            return None
        if not text.isascii() or not text.isdigit() or len(text) > 9:
            raise ValueError("Bitte eine ganze Zahl ab 0 eingeben (leer = Standard, 0 = unbegrenzt).")
        return int(text)

    def grenze_text(wert) -> str:
        return "entfernt" if wert is None else ("unbegrenzt" if wert == 0 else str(wert))

    async def form_of(request: Request) -> dict:
        form = await request.form()
        auth.check_csrf(request, form.get("csrf"))
        return {k: str(v) for k, v in form.items()}

    def target(user_id: int) -> users.User:
        u = users.get(auth.store, user_id)
        if u is None:
            raise HTTPException(status_code=404, detail="Nutzer nicht gefunden")
        return u

    @router.get("/admin", include_in_schema=False)
    def admin_page(request: Request, me: users.User = admin_only):
        return render(request)

    @router.post("/admin/users", include_in_schema=False)
    async def create_user(request: Request, me: users.User = admin_only):
        form = await form_of(request)
        try:
            u = users.create(auth.store, form.get("email", ""), form.get("role", "user"), actor_id=me.id)
        except users.UserError as exc:
            return render(request, f"Nicht angelegt: {exc}", "err", 400)
        event("admin_user_created", actor=me.id, user_id=u.id)
        return render(request, f"{u.email} angelegt.")

    @router.post("/admin/users/bulk", include_in_schema=False)
    async def bulk(request: Request, me: users.User = admin_only):
        form = await form_of(request)
        result = users.bulk_create(auth.store, form.get("text", ""), actor_id=me.id)
        skipped = "; ".join(f"{e} ({why})" for e, why in result.skipped)
        event("admin_bulk_created", actor=me.id, created=len(result.created), skipped=len(result.skipped))
        return render(request, f"{len(result.created)} angelegt" + (f", übersprungen: {skipped}" if skipped else "."))

    @router.post("/admin/users/{user_id}/role", include_in_schema=False)
    async def role(request: Request, user_id: int, me: users.User = admin_only):
        form = await form_of(request)
        u = target(user_id)
        try:
            users.set_role(auth.store, u.id, form.get("role", ""), actor_id=me.id)
        except users.UserError as exc:
            return render(request, str(exc), "err", 400)
        return render(request, f"Rolle von {u.email} geändert.")

    @router.post("/admin/users/{user_id}/active", include_in_schema=False)
    async def active(request: Request, user_id: int, me: users.User = admin_only):
        form = await form_of(request)
        u = target(user_id)
        on = form.get("active") == "1"
        try:
            users.set_active(auth.store, u.id, on, actor_id=me.id)
        except users.UserError as exc:
            return render(request, str(exc), "err", 400)
        return render(request, f"{u.email or u.display_email} {'freigeschaltet' if on else 'gesperrt'}.")

    @router.post("/admin/users/{user_id}/delete", include_in_schema=False)
    async def delete(request: Request, user_id: int, me: users.User = admin_only):
        await form_of(request)
        u = target(user_id)
        try:
            users.delete(auth.store, u.id, actor_id=me.id)
        except users.UserError as exc:
            return render(request, str(exc), "err", 400)
        return render(request, "Nutzer gelöscht.")

    @router.post("/admin/users/{user_id}/send-link", include_in_schema=False)
    async def send_link(request: Request, user_id: int, me: users.User = admin_only):
        await form_of(request)
        u = target(user_id)
        if not u.active or not u.email:
            return render(request, "Nur für freigeschaltete Nutzer mit E-Mail-Adresse.", "err", 400)
        if auth.settings.local_kind == "magic":
            from .core import INVITE_TTL_MIN

            ok = auth.send_magic(u, binding="", actor_id=me.id, ttl_min=INVITE_TTL_MIN)
        elif auth.settings.local_kind == "local":
            ok = auth.send_reset(u, actor_id=me.id)
        else:
            raise HTTPException(status_code=404)
        if not ok:
            return render(request, "Mail wurde nicht versendet (Versanddienst gestört). Bitte später erneut.",
                          "err", 502)
        return render(request, f"Link an {u.email} gesendet.")

    @router.post("/admin/users/{user_id}/revoke-links", include_in_schema=False)
    async def revoke(request: Request, user_id: int, me: users.User = admin_only):
        await form_of(request)
        u = target(user_id)
        n = tokens.revoke_open(auth.store, u.id)
        users.audit(auth.store, "links_revoked", me.id, u.id, f"{n} offene")
        return render(request, f"{n} offene Links widerrufen.")

    @router.post("/admin/kontingent/{name}/standard", include_in_schema=False)
    async def kontingent_standard(request: Request, name: str, me: users.User = admin_only):
        form = await form_of(request)
        k = kontingent_of(name)
        try:
            grenze = grenze_of(form)
        except ValueError as exc:
            return render(request, str(exc), "err", 400)
        k.setze_standard(grenze)
        users.audit(auth.store, "kontingent_standard", me.id, None, f"{k.name}: {grenze_text(grenze)}")
        event("admin_kontingent_standard", actor=me.id, kontingent=k.name, limit=grenze_text(grenze))
        return render(request, f"Standardlimit für {k.label} gespeichert.")

    @router.post("/admin/users/{user_id}/kontingent/{name}", include_in_schema=False)
    async def kontingent_ausnahme(request: Request, user_id: int, name: str, me: users.User = admin_only):
        form = await form_of(request)
        k = kontingent_of(name)
        u = target(user_id)
        try:
            grenze = grenze_of(form)
        except ValueError as exc:
            return render(request, str(exc), "err", 400)
        k.setze_ausnahme(u, grenze)
        users.audit(auth.store, "kontingent_ausnahme", me.id, u.id, f"{k.name}: {grenze_text(grenze)}")
        event("admin_kontingent_ausnahme", actor=me.id, user_id=u.id, kontingent=k.name, limit=grenze_text(grenze))
        return render(request, f"Limit für {u.email or u.display_email} gespeichert.")

    def nav(csrf: str, here: str) -> str:
        """Kopfzeile aller Admin-Seiten: zurück in die App, zwischen den Seiten wechseln, abmelden."""
        link = lambda href, text, key: (f"<strong>{text}</strong>" if key == here  # noqa: E731
                                        else f'<a href="{href}">{text}</a>')
        return ('<nav class="top"><a href="/">← Zur App</a> · ' + link("/admin", "Nutzer", "admin") + " · "
                + link("/admin/audit", "Audit-Log", "audit") + f'<span class="right">{auth.logout_form(csrf)}</span></nav>')

    @router.get("/admin/audit", include_in_schema=False)
    def audit_page(request: Request, me: users.User = admin_only):
        rows = "".join(
            f"<tr><td>{esc(e['at'][:19].replace('T', ' '))}</td><td>{esc(e['action'])}</td>"
            f"<td>{esc(e['actor_email'] or e['actor_id'] or '–')}</td>"
            f"<td>{esc(e['target_email'] or e['target_id'] or '–')}</td><td>{esc(e['detail'] or '')}</td></tr>"
            for e in users.audit_entries(auth.store))
        _, csrf = auth.user_and_csrf(request)
        body = (nav(csrf, "audit") + "<h1>Audit-Log</h1>"
                "<table><tr><th>Zeit (UTC)</th><th>Aktion</th><th>von</th><th>betrifft</th><th>Detail</th></tr>"
                f"{rows}</table>")
        return auth.html("Audit-Log", body, wide=True)
