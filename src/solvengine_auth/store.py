"""Datenhaltung über SQLite (lokal, Tests) und Postgres (Plattform, DATABASE_URL).

Eine API für beide: SQL mit '?'-Platzhaltern, Zeilen als dict. Schema idempotent beim Start
(Plattform-Kontrakt: Migrationen beim Start). Alle Tabellen tragen das Präfix auth_, damit sie
neben den Tabellen der App in derselben Kunden-DB liegen können.
"""

import sqlite3
import threading
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_users (
    id INTEGER PRIMARY KEY,
    email TEXT UNIQUE,
    role TEXT NOT NULL DEFAULT 'user',
    active INTEGER NOT NULL DEFAULT 1,
    password_hash TEXT,
    oidc_issuer TEXT,
    oidc_subject TEXT,
    oidc_email TEXT,
    pending INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS auth_users_oidc ON auth_users (oidc_issuer, oidc_subject);
CREATE TABLE IF NOT EXISTS auth_sessions (
    id_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    csrf TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_sessions_user ON auth_sessions (user_id);
CREATE TABLE IF NOT EXISTS auth_login_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    purpose TEXT NOT NULL,
    binding_hash TEXT NOT NULL,
    code_hash TEXT,
    code_attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS auth_login_tokens_user ON auth_login_tokens (user_id);
CREATE TABLE IF NOT EXISTS auth_audit_log (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    actor_id INTEGER,
    action TEXT NOT NULL,
    target_id INTEGER,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS auth_attempts (
    key TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_attempts_key ON auth_attempts (key, at);
CREATE TABLE IF NOT EXISTS auth_kontingent_verbrauch (
    name TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    monat TEXT NOT NULL,
    verbraucht INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (name, user_id, monat)
);
CREATE TABLE IF NOT EXISTS auth_kontingent_standard (
    name TEXT PRIMARY KEY,
    grenze INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_kontingent_ausnahme (
    name TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    grenze INTEGER NOT NULL,
    PRIMARY KEY (name, user_id)
);
"""

_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"


def now() -> datetime:
    return datetime.now(timezone.utc)


def ts(dt: datetime | None = None, **delta) -> str:
    """Zeitstempel als sortierbarer UTC-Text (gleiches Format in SQLite und Postgres)."""
    return ((dt or now()) + timedelta(**delta)).strftime(_FMT)


def parse_ts(value: str) -> datetime:
    return datetime.strptime(value, _FMT).replace(tzinfo=timezone.utc)


class Store:
    """Eine Verbindung, durch ein Lock geschützt (kleine Apps, wenige parallele Anfragen)."""

    def __init__(self, conn, backend: str, reconnect=None):
        self.conn, self.backend, self._reconnect = conn, backend, reconnect
        self._lock = threading.RLock()

    def _sql(self, sql: str) -> str:
        return sql if self.backend == "sqlite" else sql.replace("?", "%s")

    def _cursor(self):
        if self.backend == "postgres":
            from psycopg.rows import dict_row

            if self.conn.closed and self._reconnect:
                self.conn = self._reconnect()
            return self.conn.cursor(row_factory=dict_row)
        return self.conn.cursor()

    def query(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._lock:
            cur = self._cursor()
            try:
                cur.execute(self._sql(sql), params)
                rows = [dict(r) for r in cur.fetchall()]
                self.conn.commit()
                return rows
            except Exception:
                self.conn.rollback()
                raise

    def one(self, sql: str, params: tuple = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def run(self, sql: str, params: tuple = ()) -> int:
        """Schreibender Befehl, sofort committet. Liefert die Zahl betroffener Zeilen."""
        with self._lock:
            cur = self._cursor()
            try:
                cur.execute(self._sql(sql), params)
                self.conn.commit()
                return cur.rowcount
            except Exception:
                self.conn.rollback()
                raise

    def insert(self, sql: str, params: tuple = ()) -> int:
        """INSERT … RETURNING id in beiden Backends."""
        row = self.query(sql + " RETURNING id", params)
        return int(row[0]["id"])

    def migrate(self) -> None:
        schema = SCHEMA if self.backend == "sqlite" else SCHEMA.replace("INTEGER PRIMARY KEY", "BIGSERIAL PRIMARY KEY")
        with self._lock:
            cur = self._cursor()
            for stmt in (s.strip() for s in schema.split(";")):
                if stmt:
                    cur.execute(stmt)
            self.conn.commit()

    def close(self) -> None:
        self.conn.close()


def connect(database_url: str = "", sqlite_path: str = "") -> Store:
    """DATABASE_URL (Plattform-Postgres) oder eine SQLite-Datei; Schema wird angelegt."""
    if database_url:
        import psycopg

        def open_pg():
            return psycopg.connect(database_url, autocommit=False)

        store = Store(open_pg(), "postgres", reconnect=open_pg)
    elif sqlite_path:
        conn = sqlite3.connect(sqlite_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        store = Store(conn, "sqlite")
    else:
        raise ValueError("DATABASE_URL oder AUTH_SQLITE_PATH angeben")
    store.migrate()
    return store
