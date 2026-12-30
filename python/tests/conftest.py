"""No test may touch the ledger in the home folder of whoever runs it."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from x402_buyer import ledger


@pytest.fixture(autouse=True)
def own_ledger_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("X402_BUYER_LEDGER", str(tmp_path / "shared-ledger.db"))
    monkeypatch.setattr(ledger, "_shared", [])
    yield
