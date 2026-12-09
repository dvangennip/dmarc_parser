from __future__ import annotations

import sqlite3
import stat
import threading
from pathlib import Path

import pytest

from dmarc_parser.storage import Database, Migration, SchemaTooNewError
from dmarc_parser.storage import db as db_module


def test_creates_parent_dir_and_private_file(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b" / "x.sqlite"
    database = Database(path)
    try:
        assert path.exists()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    finally:
        database.close()


def test_pragmas(db: Database) -> None:
    conn = db.connection
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
    assert conn.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL
    assert conn.row_factory is sqlite3.Row


def test_migrate_idempotent_and_persistent(tmp_path: Path) -> None:
    path = tmp_path / "m.sqlite"
    first = Database(path)
    assert first.schema_version() == 0
    version = first.migrate()
    assert version >= 1
    assert first.migrate() == version
    rows = first.connection.execute("SELECT version, name FROM schema_migrations").fetchall()
    assert next((r["version"], r["name"]) for r in rows) == (1, "initial")
    first.close()
    first.close()  # repeated close is safe

    second = Database(path)
    assert second.schema_version() == version
    assert second.migrate() == version
    count = second.connection.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0]
    assert count == version
    second.close()


def test_schema_too_new_refused(db: Database) -> None:
    with db.transaction() as conn:
        conn.execute("INSERT INTO schema_migrations VALUES (999, 'future', 0)")
    with pytest.raises(SchemaTooNewError, match="999"):
        db.migrate()


def test_migrations_applied_in_order_each_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good = [
        Migration(1, "a", "CREATE TABLE a (x INTEGER);\nINSERT INTO a VALUES (1);"),
        Migration(2, "b", "CREATE TABLE b (x INTEGER);"),
    ]
    monkeypatch.setattr(db_module, "load_migrations", lambda: good)
    database = Database(tmp_path / "o.sqlite")
    assert database.migrate() == 2

    bad = [*good, Migration(3, "c", "CREATE TABLE c (x INTEGER); INSERT INTO nope VALUES (1);")]
    monkeypatch.setattr(db_module, "load_migrations", lambda: bad)
    with pytest.raises(sqlite3.OperationalError):
        database.migrate()
    assert database.schema_version() == 2
    tables = {r["name"] for r in database.connection.execute("SELECT name FROM sqlite_master")}
    assert "c" not in tables  # partial migration rolled back
    database.close()


def test_real_migrations_are_well_formed() -> None:
    migrations = db_module.load_migrations()
    assert [m.version for m in migrations] == list(range(1, len(migrations) + 1))


def test_transaction_commit_rollback_and_savepoint(db: Database) -> None:
    with db.transaction() as conn:
        conn.execute("INSERT INTO state VALUES ('a', '1', 0)")
    with pytest.raises(RuntimeError), db.transaction() as conn:
        conn.execute("INSERT INTO state VALUES ('b', '1', 0)")
        raise RuntimeError
    with db.transaction() as conn:
        conn.execute("INSERT INTO state VALUES ('c', '1', 0)")
        with pytest.raises(RuntimeError), db.transaction() as inner:
            inner.execute("INSERT INTO state VALUES ('d', '1', 0)")
            raise RuntimeError
    keys = {r["key"] for r in db.connection.execute("SELECT key FROM state")}
    assert keys == {"a", "c"}
    assert not db.connection.in_transaction


def test_close_then_reuse_reopens(db: Database) -> None:
    db.close()
    assert db.connection.execute("SELECT 1").fetchone()[0] == 1


def test_connections_are_per_thread(db: Database) -> None:
    seen: list[int] = []

    def worker() -> None:
        seen.append(id(db.connection))
        db.close()

    t = threading.Thread(target=worker)
    t.start()
    t.join()
    assert seen[0] != id(db.connection)


def test_two_threads_writing(db: Database) -> None:
    from datetime import UTC, datetime

    from dmarc_parser.storage import Repository

    repo = Repository(db)
    now = datetime(2026, 1, 1, tzinfo=UTC)
    errors: list[BaseException] = []

    def worker(prefix: str) -> None:
        try:
            for i in range(100):
                repo.set_state(f"{prefix}{i}", "v", now)
        except BaseException as exc:  # pragma: no cover - failure path
            errors.append(exc)
        finally:
            db.close()

    threads = [threading.Thread(target=worker, args=(p,)) for p in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert db.connection.execute("SELECT COUNT(*) FROM state").fetchone()[0] == 200
