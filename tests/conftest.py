import os

import pytest

from solvengine_auth.store import Store, connect

BACKENDS = ["sqlite"] + (["postgres"] if os.environ.get("TEST_DATABASE_URL") else [])


@pytest.fixture(params=BACKENDS)
def store(request, tmp_path) -> Store:
    """Leere Auth-Datenbank: SQLite-Datei oder (mit TEST_DATABASE_URL) ein Wegwerf-Postgres."""
    if request.param == "sqlite":
        s = connect(sqlite_path=str(tmp_path / "auth.sqlite"))
    else:
        s = connect(database_url=os.environ["TEST_DATABASE_URL"])
        for t in ("auth_attempts", "auth_audit_log", "auth_login_tokens", "auth_sessions", "auth_users",
                  "auth_kontingent_verbrauch", "auth_kontingent_standard", "auth_kontingent_ausnahme"):
            s.run(f"DROP TABLE IF EXISTS {t}")
        s.migrate()
    yield s
    s.close()
