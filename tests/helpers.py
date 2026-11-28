import re

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from solvengine_auth import AuthSettings, User, current_user, setup_auth, users
from solvengine_auth.mail import FakeMailer

SECRET = "t" * 48


def settings(mode="magic", **kw) -> AuthSettings:
    env = {"AUTH_MODE": mode, "SESSION_SECRET": SECRET, "APP_BASE_URL": "https://testserver",
           "SMTP_URL": "smtp://u:p@mail.example.org:587", "MAIL_FROM": "Test <noreply@mail.example.org>",
           "AUTH_APP_NAME": "Testapp"}
    env.update(kw)
    return AuthSettings.from_env(env)


def make(store, mode="magic", http=None, **kw):
    """Minimal-App wie in der README: Router einbinden, eine geschützte Seite, eine Admin-API."""
    app = FastAPI()
    mailer = FakeMailer()
    auth = setup_auth(app, settings(mode, **kw), store=store, mailer=mailer, http=http)

    @app.get("/")
    def home(user: User = Depends(current_user())):
        return {"email": user.email, "role": user.role}

    @app.get("/api/only-admin")
    def only_admin(user: User = Depends(current_user(role="admin"))):
        return {"ok": True}

    client = TestClient(app, base_url="https://testserver", follow_redirects=False)
    return auth, client, mailer


def csrf(client, path="/login") -> str:
    html = client.get(path).text
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def last_link(mailer) -> str:
    return re.search(r"https://testserver(/auth/\S+)", mailer.sent[-1][2]).group(1)


def token_of(link: str) -> str:
    return link.split("#t=", 1)[1]


def redeem(client, token: str, next_path: str = "/"):
    """Wie der Browser: Linkseite laden (setzt Vor-Sitzung + CSRF-Token), dann das Formular absenden."""
    page = client.get("/auth/magic")
    assert page.status_code == 200
    form_csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    return client.post("/auth/magic", data={"token": token, "csrf": form_csrf, "next": next_path})


def reset_post(client, token: str, pw: str, pw2: str):
    page = client.get("/auth/reset")
    form_csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    return client.post("/auth/reset", data={"token": token, "csrf": form_csrf, "password": pw, "password2": pw2})


def magic_login(client, mailer, email) -> None:
    """Kompletter Ablauf auf einem Gerät: Link anfordern, Link öffnen, bestätigen."""
    client.post("/login", data={"email": email, "csrf": csrf(client)})
    r = redeem(client, token_of(last_link(mailer)))
    assert r.status_code == 303, r.text


def admin_client(store, mode="magic", **kw):
    auth, client, mailer = make(store, mode, **kw)
    users.create(store, "chefin@example.org", role="admin")
    magic_login(client, mailer, "chefin@example.org")
    return auth, client, mailer
