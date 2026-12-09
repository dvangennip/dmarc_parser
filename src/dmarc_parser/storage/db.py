"""SQLite connection management and schema migrations."""

from __future__ import annotations

import os
import re
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path

_MIGRATION_NAME = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")


class StorageError(Exception):
    """Base class for storage failures."""


class SchemaTooNewError(StorageError):
    """The database was migrated by a newer version of the code than the one running."""


@dataclass(frozen=True, slots=True)
class Migration:
    version: int
    name: str
    sql: str


def load_migrations() -> list[Migration]:
    """Read ``migrations/NNNN_name.sql`` from the package, sorted by version."""
    folder = resources.files("dmarc_parser.storage") / "migrations"
    found: dict[int, Migration] = {}
    for entry in folder.iterdir():
        match = _MIGRATION_NAME.match(entry.name)
        if not entry.is_file() or match is None:
            continue
        version = int(match.group(1))
        if version in found:
            raise StorageError(f"duplicate migration version {version:04d}")
        found[version] = Migration(version, match.group(2), entry.read_text(encoding="utf-8"))
    return [found[v] for v in sorted(found)]


def _statements(script: str) -> Iterator[str]:
    """Split an SQL script into complete statements (trigger bodies stay intact)."""
    buffer = ""
    for char in script:
        buffer += char
        if char == ";" and sqlite3.complete_statement(buffer):
            yield buffer.strip()
            buffer = ""
    if buffer.strip():
        yield buffer.strip()


def _epoch_now() -> int:
    return int(datetime.now(UTC).timestamp())


class Database:
    """A SQLite database file with one connection per thread.

    Connections run in autocommit mode (``isolation_level=None``); all writes go through
    :meth:`transaction`, which issues ``BEGIN IMMEDIATE`` so lock contention surfaces at the
    start (and is covered by ``busy_timeout``) rather than as a failed upgrade mid-way.
    """

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            # Create the file ourselves so it is never world-readable, not even briefly.
            fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
            os.close(fd)
        self._local = threading.local()
        _ = self.connection  # open eagerly so a bad path fails here

    # -- connections ---------------------------------------------------------

    @property
    def connection(self) -> sqlite3.Connection:
        """The calling thread's connection, opened on first use."""
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
            self._local.depth = 0
        return conn

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, isolation_level=None, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def close(self) -> None:
        """Close the calling thread's connection. Safe to call repeatedly."""
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            self._local.conn = None
            self._local.depth = 0
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run a block atomically: commit on success, roll back on any exception.

        Re-entrant: a nested call becomes a savepoint, so an exception that escapes the
        inner block undoes only the inner work.
        """
        conn = self.connection
        depth: int = self._local.depth
        if depth == 0:
            conn.execute("BEGIN IMMEDIATE")
            self._local.depth = 1
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                self._local.depth = 0
        else:
            savepoint = f"sp_{depth}"
            conn.execute(f"SAVEPOINT {savepoint}")
            self._local.depth = depth + 1
            try:
                yield conn
                conn.execute(f"RELEASE {savepoint}")
            except BaseException:
                conn.execute(f"ROLLBACK TO {savepoint}")
                conn.execute(f"RELEASE {savepoint}")
                raise
            finally:
                self._local.depth = depth

    # -- migrations ----------------------------------------------------------

    def schema_version(self) -> int:
        """Highest applied migration version, or 0 for a fresh database."""
        conn = self.connection
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'"
        ).fetchone()
        if exists is None:
            return 0
        row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
        return int(row["v"] or 0)

    def migrate(self) -> int:
        """Apply pending migrations, each in its own transaction. Returns the schema version.

        Raises :class:`SchemaTooNewError` if the database is ahead of this code.
        """
        migrations = load_migrations()
        latest = migrations[-1].version if migrations else 0
        self._ensure_migrations_table()
        self._check_not_newer(latest)
        for migration in migrations:
            with self.transaction() as conn:
                # Re-read inside the write lock so concurrent migrators cannot double-apply.
                applied = conn.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = ?", (migration.version,)
                ).fetchone()
                if applied is not None:
                    continue
                for statement in _statements(migration.sql):
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (migration.version, migration.name, _epoch_now()),
                )
        return self.schema_version()

    def _ensure_migrations_table(self) -> None:
        with self.transaction() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                " version INTEGER PRIMARY KEY,"
                " name TEXT NOT NULL,"
                " applied_at INTEGER NOT NULL) STRICT"
            )

    def _check_not_newer(self, latest: int) -> None:
        current = self.schema_version()
        if current > latest:
            raise SchemaTooNewError(
                f"database schema version {current} is newer than this program supports "
                f"({latest}); refusing to run. Upgrade the program or restore an older database."
            )
