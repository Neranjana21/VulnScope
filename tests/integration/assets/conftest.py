"""Integration fixtures for the asset import tests. They run ONLY against a disposable
per-task database made by ``scripts/with_task_db.py --mode task`` (never the shared ledger)."""

from __future__ import annotations

import os
import re
from collections.abc import AsyncIterator
from urllib.parse import urlsplit

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from vulnscope.db.session import get_async_engine

_TASK_DB = re.compile(r"vulnscope_task[a-z]_[0-9a-f]{8}")


@pytest.fixture
async def engine() -> AsyncIterator[AsyncEngine]:
    url = os.environ.get("VULNSCOPE_DATABASE_URL")
    if not url:
        pytest.skip("no task database configured (run through scripts/with_task_db.py)")
    parts = urlsplit(url)
    safe = (
        parts.hostname == "127.0.0.1"
        and parts.port == 5432
        and _TASK_DB.fullmatch(parts.path.lstrip("/")) is not None
        and not parts.query
    )
    if not safe:
        pytest.fail("the configured database is not a disposable task database", pytrace=False)
    built = get_async_engine(url)
    try:
        yield built
    finally:
        await built.dispose()
