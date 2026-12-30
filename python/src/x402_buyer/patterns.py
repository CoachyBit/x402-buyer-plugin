"""What a usable value looks like. The same rules as in the seller package."""

from __future__ import annotations

import re

TEXT = re.compile(r"[\x20-\x7e]{1,512}")
HEX64 = re.compile(r"[0-9a-f]{64}")
ATOMIC = re.compile(r"0|[1-9][0-9]{0,38}")
MAX_WHOLE = 2**53


def is_whole(value: object, *, low: int = 0) -> bool:
    """True for a whole number that every JSON reader sees the same way."""
    return isinstance(value, int) and not isinstance(value, bool) and low <= value < MAX_WHOLE
