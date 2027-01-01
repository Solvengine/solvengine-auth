"""Nutzerkontingent: zählen, begrenzen, verwalten. Das Modul kennt nur Einheiten, keine Chatfragen."""

import logging
import os
import threading
from datetime import datetime, timezone

import pytest

from solvengine_auth import kontingent as kmod
from solvengine_auth import users
from solvengine_auth.store import connect

from helpers import admin_client, csrf, make


def nutzer(store, email="anna@example.org"):
    return users.create(store, email)


def test_stand_ohne_verbrauch_zeigt_startwert_der_app(store):
    auth, _, _ = make(store)
    k = auth.kontingent("fragen", 50)
    u = nutzer(store)
    s = k.stand(u)
    assert s["limit"] == 50 and s["verbraucht"] == 0 and s["frei"] == 50
    assert s["monat"] == datetime.now(timezone.utc).strftime("%Y-%m")


def test_abbuchen_bis_zum_limit_dann_ablehnung(store):
    auth, _, _ = make(store)
    k = auth.kontingent("fragen", 3)
    u = nutzer(store)
    assert [k.verbrauche(u) for _ in range(5)] == [True, True, True, False, False]
    assert k.stand(u) == {"limit": 3, "verbraucht": 3, "frei": 0, "monat": k.stand(u)["monat"]}


def test_nutzer_als_objekt_oder_id_und_getrennte_zaehler_je_nutzer_und_name(store):
    auth, _, _ = make(store)
    fragen, uploads = auth.kontingent("fragen", 1), auth.kontingent("uploads", 1)
    a, b = nutzer(store), nutzer(store, "ben@example.org")
    assert fragen.verbrauche(a.id) is True and fragen.verbrauche(a) is False
    assert fragen.verbrauche(b) is True
    assert uploads.verbrauche(a) is True
    assert fragen.stand(a.id)["verbraucht"] == 1 and uploads.stand(b)["verbraucht"] == 0


@pytest.mark.parametrize("standard", [None, 0])
def test_none_oder_null_ist_unbegrenzt_zaehlt_aber_mit(store, standard):
    auth, _, _ = make(store)
    k = auth.kontingent("fragen", standard)
    u = nutzer(store)
    assert all(k.verbrauche(u) for _ in range(7))
    assert k.stand(u) == {"limit": None, "verbraucht": 7, "frei": None, "monat": k.stand(u)["monat"]}


def test_geltung_ausnahme_vor_standard_vor_startwert(store):
    auth, _, _ = make(store)
    k = auth.kontingent("fragen", 50)
    a, b = nutzer(store), nutzer(store, "ben@example.org")
    assert k.limit(a) == 50                      # Startwert der App
    k.setze_standard(20)
    assert k.limit(a) == 20 and k.limit(b) == 20  # Standard aus /admin schlägt den Startwert
    k.setze_ausnahme(a, 5)
    assert k.limit(a) == 5 and k.limit(b) == 20   # Ausnahme schlägt den Standard
    k.setze_ausnahme(a, 0)
    assert k.limit(a) is None                     # 0 = unbegrenzt
    k.setze_ausnahme(a, None)
    assert k.limit(a) == 20                       # leer = wieder Standard
    k.setze_standard(0)
    assert k.limit(b) is None
    k.setze_standard(None)
    assert k.limit(b) == 50                       # ohne Standard wieder der Startwert


def test_limit_senken_unter_den_verbrauch_sperrt_frei_ist_nie_negativ(store):
    auth, _, _ = make(store)
    k = auth.kontingent("fragen", 10)
    u = nutzer(store)
    for _ in range(4):
        k.verbrauche(u)
    k.setze_standard(2)
    assert k.verbrauche(u) is False
    assert k.stand(u)["frei"] == 0 and k.stand(u)["verbraucht"] == 4


def test_monatswechsel_neuer_zaehler_alter_monat_bleibt_stehen(store, monkeypatch):
    auth, _, _ = make(store)
    k = auth.kontingent("fragen", 1)
    u = nutzer(store)
    monkeypatch.setattr(kmod, "now", lambda: datetime(2027, 1, 31, 23, 59, tzinfo=timezone.utc))
    assert k.verbrauche(u) is True and k.verbrauche(u) is False
    assert k.stand(u)["monat"] == "2027-01"
    monkeypatch.setattr(kmod, "now", lambda: datetime(2027, 2, 1, 0, 0, tzinfo=timezone.utc))
    assert k.stand(u) == {"limit": 1, "verbraucht": 0, "frei": 1, "monat": "2027-02"}
    assert k.verbrauche(u) is True
    alt = store.one("SELECT verbraucht FROM auth_kontingent_verbrauch WHERE name = ? AND user_id = ? AND monat = ?",
                    ("fragen", u.id, "2027-01"))
    assert alt["verbraucht"] == 1


def test_gleichzeitige_abbuchungen_ueber_zwei_verbindungen_nie_ueber_das_limit(store, tmp_path):
    """Zwei Prozesse (zwei Verbindungen) buchen gleichzeitig ab: genau `limit` Erfolge, kein Lesen-dann-Schreiben."""
    auth, _, _ = make(store)
    u = nutzer(store)
    auth.kontingent("fragen", 10)
    if store.backend == "sqlite":
        zweite = connect(sqlite_path=str(tmp_path / "auth.sqlite"))
    else:
        zweite = connect(database_url=os.environ["TEST_DATABASE_URL"])
    try:
        ks = [kmod.Kontingent(s, "fragen", 10, "Fragen") for s in (store, zweite)]
        ergebnisse, start = [], threading.Barrier(8)

        def lauf(k):
            start.wait()
            for _ in range(5):
                ergebnisse.append(k.verbrauche(u.id))

        threads = [threading.Thread(target=lauf, args=(ks[i % 2],)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(ergebnisse) == 40 and ergebnisse.count(True) == 10
        assert ks[0].stand(u)["verbraucht"] == 10
    finally:
        zweite.close()


def test_name_und_werte_werden_geprueft_doppelte_anmeldung_liefert_dasselbe_kontingent(store):
    auth, _, _ = make(store)
    k = auth.kontingent("fragen", 50, label="Fragen")
    assert auth.kontingent("fragen", 50) is k
    for schlecht in ("", "Fragen", "a b", "x" * 41, "fragen;drop"):
        with pytest.raises(ValueError):
            auth.kontingent(schlecht, 1)
    with pytest.raises(ValueError):
        auth.kontingent("uploads", -1)
    with pytest.raises(ValueError):
        k.setze_standard(-5)


def test_nutzer_loeschen_entfernt_verbrauch_und_ausnahme(store):
    auth, _, _ = admin_client(store)
    k = auth.kontingent("fragen", 5)
    u = nutzer(store)
    k.verbrauche(u)
    k.setze_ausnahme(u, 9)
    users.delete(store, u.id)
    for tabelle in ("auth_kontingent_verbrauch", "auth_kontingent_ausnahme"):
        assert store.query(f"SELECT 1 AS x FROM {tabelle} WHERE user_id = ?", (u.id,)) == []


def test_log_nennt_nur_ereignis_name_und_id_keine_adresse(store, caplog):
    auth, _, _ = make(store)
    k = auth.kontingent("fragen", 1)
    u = nutzer(store)
    with caplog.at_level(logging.INFO, logger="solvengine_auth"):
        k.verbrauche(u)
        k.verbrauche(u)
    text = caplog.text
    assert "kontingent_erreicht" in text and f"user_id={u.id}" in text and "name=fragen" in text
    assert "anna@example.org" not in text


# --- /admin -------------------------------------------------------------------------------------------

def test_admin_ohne_angemeldetes_kontingent_bleibt_wie_bisher(store):
    _, client, _ = admin_client(store)
    r = client.get("/admin")
    assert r.status_code == 200 and "Kontingent" not in r.text


def test_admin_zeigt_spalte_verbraucht_von_limit_mit_beschriftung_der_app(store):
    auth, client, _ = admin_client(store)
    k = auth.kontingent("fragen", 50, label="Fragen <b>")
    u = nutzer(store)
    k.verbrauche(u)
    k.verbrauche(u)
    k.setze_ausnahme(u, 0)
    r = client.get("/admin")
    assert r.status_code == 200
    assert "Fragen &lt;b&gt;" in r.text and "<b>" not in r.text.replace("<body", "")   # Beschriftung escaped
    assert "2 / unbegrenzt" in r.text        # anna: Ausnahme 0
    assert "0 / 50" in r.text                # die Admin selbst: Startwert


def test_admin_standardlimit_setzen_mit_audit_und_leeren(store):
    auth, client, _ = admin_client(store)
    k = auth.kontingent("fragen", 50, label="Fragen")
    u = nutzer(store)
    r = client.post("/admin/kontingent/fragen/standard", data={"limit": "20", "csrf": csrf(client, "/admin")})
    assert r.status_code == 200 and k.limit(u) == 20
    eintrag = store.one("SELECT action, detail FROM auth_audit_log ORDER BY id DESC LIMIT 1")
    assert eintrag["action"] == "kontingent_standard" and "fragen" in eintrag["detail"] and "20" in eintrag["detail"]
    r = client.post("/admin/kontingent/fragen/standard", data={"limit": "", "csrf": csrf(client, "/admin")})
    assert r.status_code == 200 and k.limit(u) == 50


def test_admin_ausnahme_je_nutzer_leer_ist_standard_null_unbegrenzt_mit_audit(store):
    auth, client, _ = admin_client(store)
    k = auth.kontingent("fragen", 50, label="Fragen")
    u = nutzer(store)
    pfad = f"/admin/users/{u.id}/kontingent/fragen"
    assert client.post(pfad, data={"limit": "7", "csrf": csrf(client, "/admin")}).status_code == 200
    assert k.limit(u) == 7
    eintrag = store.one("SELECT action, target_id, detail FROM auth_audit_log ORDER BY id DESC LIMIT 1")
    assert eintrag["action"] == "kontingent_ausnahme" and eintrag["target_id"] == u.id and "7" in eintrag["detail"]
    client.post(pfad, data={"limit": "0", "csrf": csrf(client, "/admin")})
    assert k.limit(u) is None
    client.post(pfad, data={"limit": "", "csrf": csrf(client, "/admin")})
    assert k.limit(u) == 50


def test_admin_kontingent_formulare_verlangen_csrf_und_adminrolle(store):
    auth, client, _ = admin_client(store)
    k = auth.kontingent("fragen", 50)
    u = nutzer(store)
    r = client.post("/admin/kontingent/fragen/standard", data={"limit": "1", "csrf": "falsch"})
    assert r.status_code == 403 and k.limit(u) == 50
    r = client.post(f"/admin/users/{u.id}/kontingent/fragen", data={"limit": "1", "csrf": "falsch"})
    assert r.status_code == 403 and k.limit(u) == 50
    client.cookies.clear()
    assert client.post("/admin/kontingent/fragen/standard", data={"limit": "1"}).status_code in (303, 401, 403)
    assert k.limit(u) == 50


def test_admin_ungueltige_eingabe_und_unbekanntes_kontingent(store):
    auth, client, _ = admin_client(store)
    k = auth.kontingent("fragen", 50)
    u = nutzer(store)
    for wert in ("-1", "viele", "1.5"):
        r = client.post("/admin/kontingent/fragen/standard", data={"limit": wert, "csrf": csrf(client, "/admin")})
        assert r.status_code == 400, wert
    assert k.limit(u) == 50
    r = client.post("/admin/kontingent/gibtsnicht/standard", data={"limit": "1", "csrf": csrf(client, "/admin")})
    assert r.status_code == 404
    r = client.post("/admin/users/999999/kontingent/fragen", data={"limit": "1", "csrf": csrf(client, "/admin")})
    assert r.status_code == 404


# --- Review 2027-01-01 --------------------------------------------------------------------------------

def test_abgelaufenes_wartendes_konto_hinterlaesst_keine_kontingent_zeilen(store):
    """purge_pending löscht Konten ohne users.delete; SQLite vergäbe die id sonst samt Ausnahme neu."""
    auth, _, _ = make(store)
    k = auth.kontingent("fragen", 50)
    u = nutzer(store, "wartet@example.org")
    k.setze_ausnahme(u, 3)
    k.verbrauche(u)
    store.run("UPDATE auth_users SET active = 0, pending = 1, created_at = ? WHERE id = ?",
              ("2020-01-01T00:00:00.000000Z", u.id))
    users.purge_pending(store)
    assert users.get(store, u.id) is None
    for tabelle in ("auth_kontingent_verbrauch", "auth_kontingent_ausnahme"):
        assert store.query(f"SELECT 1 AS x FROM {tabelle} WHERE user_id = ?", (u.id,)) == []


def test_uebersicht_liefert_verbrauch_und_limit_aller_nutzer_in_festen_abfragen(store):
    auth, _, _ = make(store)
    k = auth.kontingent("fragen", 50)
    alle = [nutzer(store, f"n{i}@example.org") for i in range(12)]
    k.verbrauche(alle[0])
    k.setze_ausnahme(alle[1], 0)
    k.setze_ausnahme(alle[2], 7)
    gezaehlt = []
    echt = store.query
    store.query = lambda sql, params=(): (gezaehlt.append(sql), echt(sql, params))[1]
    try:
        u = k.uebersicht()
    finally:
        store.query = echt
    assert len(gezaehlt) <= 3, gezaehlt                       # unabhängig von der Zahl der Nutzer
    assert u.verbraucht(alle[0]) == 1 and u.verbraucht(alle[5]) == 0
    assert u.limit(alle[0]) == 50 and u.limit(alle[1]) is None and u.limit(alle[2]) == 7
    assert u.ausnahme(alle[1]) == 0 and u.ausnahme(alle[2]) == 7 and u.ausnahme(alle[0]) is None
    k.setze_standard(20)
    assert k.uebersicht().limit(alle[0]) == 20 and k.uebersicht().limit(alle[2]) == 7


def test_admin_seite_fragt_je_kontingent_fest_viele_zeilen_ab_nicht_je_nutzer(store):
    auth, client, _ = admin_client(store)
    auth.kontingent("fragen", 50)
    for i in range(3):
        nutzer(store, f"a{i}@example.org")

    def abfragen() -> int:
        n, echt = [], store.query
        store.query = lambda sql, params=(): (n.append(sql), echt(sql, params))[1]
        try:
            assert client.get("/admin").status_code == 200
        finally:
            store.query = echt
        return sum("auth_kontingent" in s for s in n)

    vorher = abfragen()
    for i in range(20):
        nutzer(store, f"b{i}@example.org")
    assert abfragen() == vorher


@pytest.mark.parametrize("wert", ["٣", "²", "1234567890", "1 0", "+5", "0x10"])
def test_admin_lehnt_unicode_ziffern_zu_lange_und_verzierte_zahlen_ab_ohne_audit(store, wert):
    auth, client, _ = admin_client(store)
    k = auth.kontingent("fragen", 50)
    u = nutzer(store)
    vorher = store.one("SELECT COUNT(*) AS n FROM auth_audit_log")["n"]
    r = client.post("/admin/kontingent/fragen/standard", data={"limit": wert, "csrf": csrf(client, "/admin")})
    assert r.status_code == 400
    r = client.post(f"/admin/users/{u.id}/kontingent/fragen", data={"limit": wert, "csrf": csrf(client, "/admin")})
    assert r.status_code == 400
    assert k.limit(u) == 50 and k.ausnahme(u) is None
    assert store.one("SELECT COUNT(*) AS n FROM auth_audit_log")["n"] == vorher


def test_admin_leerzeichen_um_die_zahl_sind_erlaubt(store):
    auth, client, _ = admin_client(store)
    k = auth.kontingent("fragen", 50)
    r = client.post("/admin/kontingent/fragen/standard", data={"limit": " 12 ", "csrf": csrf(client, "/admin")})
    assert r.status_code == 200 and k.standard_admin() == 12


@pytest.mark.parametrize("schlecht", [None, True, "5", 1.0])
def test_nutzer_muss_user_oder_ganzzahlige_id_sein(store, schlecht):
    auth, _, _ = make(store)
    k = auth.kontingent("fragen", 1)
    with pytest.raises(ValueError):
        k.verbrauche(schlecht)
    with pytest.raises(ValueError):
        k.stand(schlecht)


def test_kontingent_im_modus_cloudflare_zaehlt_je_angelegtem_nutzer(store):
    auth, _, _ = make(store, "cloudflare", CF_ACCESS_TEAM_DOMAIN="team.cloudflareaccess.com", CF_ACCESS_AUD="aud")
    k = auth.kontingent("fragen", 1)
    u = nutzer(store)
    assert k.verbrauche(u) is True and k.verbrauche(u) is False
