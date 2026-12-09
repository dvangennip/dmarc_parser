from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from analysis_kit import Seeder, open_db

from dmarc_parser.storage import Database, Repository


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Database]:
    database = open_db(tmp_path)
    yield database
    database.close()


@pytest.fixture
def repo(db: Database) -> Repository:
    return Repository(db)


@pytest.fixture
def seeder(repo: Repository) -> Seeder:
    return Seeder(repo)
