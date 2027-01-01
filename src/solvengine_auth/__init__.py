"""Auth-Modul der Solvengine-Plattform für FastAPI-Apps.

    from solvengine_auth import setup_auth, current_user, User
    setup_auth(app)                                   # liest die ENV, bindet /login, /admin, …
    @app.get("/")
    def home(user: User = Depends(current_user())): ...
"""

from .config import AuthSettings, ConfigError
from .core import Auth, csrf_token, current_user, setup_auth
from .kontingent import Kontingent
from .users import User

__all__ = ["Auth", "AuthSettings", "ConfigError", "Kontingent", "User", "csrf_token", "current_user", "setup_auth"]
