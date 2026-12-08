"""Make the repository root importable: ``devpath`` lives outside ``src``."""

from __future__ import annotations

import sys
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest

_ROOT = str(Path(__file__).resolve().parents[3])
if _ROOT not in sys.path:
    sys.path.append(_ROOT)


@pytest.fixture
def body_data() -> None:
    """Marker fixture: see ``lab_fake.withhold_body_details``."""


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: Any, call: Any) -> Generator[None, Any, None]:
    outcome = yield
    from lab_fake import withhold_body_details

    withhold_body_details(item, call, outcome.get_result())
