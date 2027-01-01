"""Nutzerkontingent: eine zählbare Einheit je Nutzer und Monat begrenzen (Fragen, Uploads, Exporte).

Das Modul zählt, begrenzt und verwaltet (/admin). Die App entscheidet, was eine Einheit ist, wann sie abbucht
und wie sie Stand und Meldung zeigt; das Modul kennt keine Chatfragen, keine Kosten und keine Texte für Endnutzer.

    fragen = auth.kontingent("fragen", 50, label="Fragen")   # einmal beim Start der App
    if not fragen.verbrauche(user): ...                       # Limit erreicht
    fragen.stand(user)  # {"limit": 50, "verbraucht": 3, "frei": 47, "monat": "2027-01"}

Geltung des Limits: Ausnahme je Nutzer, sonst Standard aus /admin, sonst Startwert der App. None oder 0 heißt
unbegrenzt (gezählt wird trotzdem). Monat nach UTC; alte Monate bleiben stehen, es gibt keinen Reset-Job.
"""

import logging
import re

from .store import Store, now

log = logging.getLogger("solvengine_auth")
_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")


def _user_id(user) -> int:
    return int(getattr(user, "id", user))


def _grenze(wert, was: str) -> int | None:
    """Eingabe → gespeicherter Wert: None bleibt None (nicht gesetzt), sonst eine ganze Zahl ≥ 0 (0 = unbegrenzt)."""
    if wert is None:
        return None
    if isinstance(wert, bool) or not isinstance(wert, int) or wert < 0:
        raise ValueError(f"{was}: ganze Zahl ab 0 erwartet (0 = unbegrenzt)")
    return wert


def monat() -> str:
    return now().strftime("%Y-%m")


def loesche_nutzer(store: Store, user_id: int) -> None:
    """Löschanfrage: Verbrauch und Ausnahme des Nutzers in allen Kontingenten entfernen (users.delete ruft das)."""
    store.run("DELETE FROM auth_kontingent_verbrauch WHERE user_id = ?", (user_id,))
    store.run("DELETE FROM auth_kontingent_ausnahme WHERE user_id = ?", (user_id,))


class Kontingent:
    def __init__(self, store: Store, name: str, standard: int | None = None, label: str = ""):
        if not isinstance(name, str) or not _NAME.match(name):
            raise ValueError("Kontingent-Name: Kleinbuchstaben, Ziffern, _ und -, höchstens 40 Zeichen")
        self.store, self.name, self.label = store, name, label or name
        self.standard = _grenze(standard, "Startwert")

    # --- Limit ---------------------------------------------------------------------
    def limit(self, user) -> int | None:
        """Geltendes Limit des Nutzers; None = unbegrenzt."""
        row = self.store.one(
            "SELECT (SELECT grenze FROM auth_kontingent_ausnahme WHERE name = ? AND user_id = ?) AS ausnahme, "
            "(SELECT grenze FROM auth_kontingent_standard WHERE name = ?) AS standard",
            (self.name, _user_id(user), self.name))
        for wert in (row["ausnahme"], row["standard"], self.standard):
            if wert is not None:
                return int(wert) or None
        return None

    def standard_admin(self) -> int | None:
        """In /admin gesetztes Standardlimit, roh: None = nicht gesetzt, 0 = unbegrenzt."""
        row = self.store.one("SELECT grenze FROM auth_kontingent_standard WHERE name = ?", (self.name,))
        return None if row is None else int(row["grenze"])

    def ausnahme(self, user) -> int | None:
        """Ausnahme des Nutzers, roh: None = keine, 0 = unbegrenzt."""
        row = self.store.one("SELECT grenze FROM auth_kontingent_ausnahme WHERE name = ? AND user_id = ?",
                             (self.name, _user_id(user)))
        return None if row is None else int(row["grenze"])

    def setze_standard(self, grenze: int | None) -> None:
        """Standardlimit für alle Nutzer; None entfernt es (dann gilt der Startwert der App), 0 = unbegrenzt."""
        grenze = _grenze(grenze, "Standardlimit")
        if grenze is None:
            self.store.run("DELETE FROM auth_kontingent_standard WHERE name = ?", (self.name,))
        else:
            self.store.run("INSERT INTO auth_kontingent_standard (name, grenze) VALUES (?, ?) "
                           "ON CONFLICT (name) DO UPDATE SET grenze = excluded.grenze", (self.name, grenze))

    def setze_ausnahme(self, user, grenze: int | None) -> None:
        """Limit nur für diesen Nutzer; None entfernt die Ausnahme (dann gilt der Standard), 0 = unbegrenzt."""
        grenze = _grenze(grenze, "Ausnahme")
        uid = _user_id(user)
        if grenze is None:
            self.store.run("DELETE FROM auth_kontingent_ausnahme WHERE name = ? AND user_id = ?", (self.name, uid))
        else:
            self.store.run("INSERT INTO auth_kontingent_ausnahme (name, user_id, grenze) VALUES (?, ?, ?) "
                           "ON CONFLICT (name, user_id) DO UPDATE SET grenze = excluded.grenze",
                           (self.name, uid, grenze))

    # --- Verbrauch -----------------------------------------------------------------
    def verbraucht(self, user, in_monat: str | None = None) -> int:
        row = self.store.one("SELECT verbraucht FROM auth_kontingent_verbrauch "
                             "WHERE name = ? AND user_id = ? AND monat = ?",
                             (self.name, _user_id(user), in_monat or monat()))
        return int(row["verbraucht"]) if row else 0

    def stand(self, user) -> dict:
        m = monat()
        limit, n = self.limit(user), self.verbraucht(user, m)
        return {"limit": limit, "verbraucht": n, "frei": None if limit is None else max(0, limit - n), "monat": m}

    def verbrauche(self, user) -> bool:
        """Bucht genau eine Einheit ab. False, wenn das Limit erreicht ist (dann wird nichts gezählt).

        Atomar auch bei gleichzeitigen Anfragen: ein UPSERT, dessen Erhöhung an die Bedingung „noch unter dem
        Limit“ gebunden ist. Die Datenbank entscheidet, nicht ein vorheriges Lesen."""
        uid, limit = _user_id(user), self.limit(user)
        sql = ("INSERT INTO auth_kontingent_verbrauch (name, user_id, monat, verbraucht) VALUES (?, ?, ?, 1) "
               "ON CONFLICT (name, user_id, monat) DO UPDATE SET verbraucht = auth_kontingent_verbrauch.verbraucht + 1")
        params: tuple = (self.name, uid, monat())
        if limit is not None:
            sql += " WHERE auth_kontingent_verbrauch.verbraucht < ?"
            params += (limit,)
        if self.store.query(sql + " RETURNING verbraucht", params):
            return True
        log.info("auth kontingent_erreicht name=%s user_id=%s limit=%s", self.name, uid, limit)
        return False
