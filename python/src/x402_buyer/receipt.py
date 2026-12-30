"""The `X-x402-Proof` receipt: how a buyer checks it offline."""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from . import jws
from .errors import ReceiptRejectedError
from .patterns import ATOMIC, HEX64, TEXT, is_whole


class RefundReason(StrEnum):
    """The six reasons of x402QA v1 why a seller charged nothing."""

    EMPTY_RESULT = "empty_result"
    DEGRADED_UPSTREAM = "degraded_upstream"
    STALE_DATA = "stale_data"
    UPSTREAM_ERROR = "upstream_error"
    SCHEMA_MISMATCH = "schema_mismatch"
    UNSAFE_QUOTE = "unsafe_quote"


MAX_CLOCK_SKEW = timedelta(seconds=60)

_ISO_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|\+00:00)")


def payload_sha256(body: bytes) -> str:
    """SHA-256 of the exact bytes of the response body."""
    return hashlib.sha256(body).hexdigest()


def parse_time(value: object) -> datetime:
    """Read an ISO 8601 UTC time, or raise."""
    if not isinstance(value, str) or not _ISO_UTC.fullmatch(value):
        raise ReceiptRejectedError("time is not ISO 8601 in UTC", code="bad_claim")
    try:
        return datetime.fromisoformat(value)
    except ValueError as exc:
        raise ReceiptRejectedError("time does not exist", code="bad_claim") from exc


@dataclass(frozen=True, slots=True)
class VerifiedReceipt:
    """The claims of a receipt that passed every check."""

    kid: str
    issuer: str
    resource: str
    order_id: str
    rail: str
    chain: str
    asset: str
    amount_atomic: str
    payment_identifier: str | None
    payment_ref: str | None
    payload_sha256: str
    issued_at: datetime
    settled_at: datetime | None
    generated_at: datetime | None
    max_age_seconds: int | None
    refund_reason: RefundReason | None


@dataclass(frozen=True, slots=True)
class Expected:
    """What the reader already knows. Every field that is set has to match."""

    issuer: str | None = None
    resource: str | None = None
    chain: str | None = None
    asset: str | None = None
    amount_atomic: str | None = None
    payment_identifier: str | None = None


def _section(claims: dict[str, object], name: str) -> dict[str, object]:
    value = claims.get(name)
    if not isinstance(value, dict):
        raise ReceiptRejectedError("receipt has no " + name, code="missing_claim")
    return value


def _text(section: dict[str, object], name: str) -> str:
    value = section.get(name)
    if not isinstance(value, str) or not TEXT.fullmatch(value):
        raise ReceiptRejectedError(f"claim {name} is missing or not usable", code="bad_claim")
    return value


def _optional_text(section: dict[str, object], name: str) -> str | None:
    return _text(section, name) if section.get(name) is not None else None


def _whole_number(value: object, name: str) -> int:
    if isinstance(value, float) and value.is_integer():
        value = int(value)  # 300.0 and 3e2 are the same JSON number as 300
    if not isinstance(value, int) or not is_whole(value):
        raise ReceiptRejectedError(f"claim {name} is not a whole number", code="bad_claim")
    return value


def _refund_reason(sale: dict[str, object]) -> RefundReason | None:
    value = sale.get("refund_reason")
    if value is None:
        return None
    if not isinstance(value, str) or value not in {r.value for r in RefundReason}:
        raise ReceiptRejectedError("refund_reason is not one of the six values", code="bad_claim")
    return RefundReason(value)


def _optional_time(section: dict[str, object], name: str) -> datetime | None:
    return parse_time(section[name]) if section.get(name) is not None else None


def _issued_at(claims: dict[str, object]) -> datetime:
    try:
        return datetime.fromtimestamp(_whole_number(claims.get("iat"), "iat"), UTC)
    except (OverflowError, ValueError, OSError) as exc:
        raise ReceiptRejectedError("claim iat is not a time", code="bad_claim") from exc


def _check_times(receipt: VerifiedReceipt, now: datetime) -> None:
    latest = now + MAX_CLOCK_SKEW
    if receipt.issued_at > latest or (receipt.generated_at is not None and receipt.generated_at > latest):
        raise ReceiptRejectedError("receipt is from the future", code="from_the_future")
    if receipt.generated_at is None or receipt.max_age_seconds is None:
        return
    if (now - receipt.generated_at).total_seconds() > receipt.max_age_seconds + MAX_CLOCK_SKEW.total_seconds():
        raise ReceiptRejectedError("the data is older than the receipt allows", code="expired")


def _check_expected(receipt: VerifiedReceipt, expected: Expected) -> None:
    for name in ("issuer", "resource", "chain", "asset", "amount_atomic", "payment_identifier"):
        want: str | None = getattr(expected, name)
        have: str | None = getattr(receipt, name)
        if want is not None and (have is None or not secrets.compare_digest(want.encode(), have.encode())):
            raise ReceiptRejectedError(f"receipt is for another {name}", code=f"{name}_mismatch")


def verify_receipt(
    token: str,
    keys: jws.PublicKeySet,
    *,
    body: bytes,
    now: datetime,
    expected: Expected | None = None,
) -> VerifiedReceipt:
    """Check signature, body, claims and age, in this order. Returns the claims, or raises with a stable `code`."""
    kid, claims = jws.verify(token, keys)
    data = _section(claims, "proof_of_data")
    digest = data.get("payload_sha256")
    if not isinstance(digest, str) or not HEX64.fullmatch(digest):
        raise ReceiptRejectedError("payload_sha256 is missing or not usable", code="bad_claim")
    if not secrets.compare_digest(digest, payload_sha256(body)):
        raise ReceiptRejectedError("the body is not the one that was signed", code="payload_mismatch")

    payment = _section(claims, "proof_of_payment")
    sale = _section(claims, "proof_of_sale")
    amount = payment.get("amount_atomic")
    if not isinstance(amount, str) or not ATOMIC.fullmatch(amount):
        raise ReceiptRejectedError("amount_atomic is not usable", code="bad_claim")
    reason = _refund_reason(sale)
    payment_ref = _optional_text(payment, "payment_ref")
    settled_at = _optional_time(sale, "settled_at")
    charged = amount != "0"
    if charged != (reason is None) or charged != (payment_ref is not None) or charged != (settled_at is not None):
        raise ReceiptRejectedError("amount, reason and settlement contradict each other", code="bad_claim")
    max_age = data.get("max_age_seconds")
    receipt = VerifiedReceipt(
        kid=kid,
        issuer=_text(claims, "iss"),
        resource=_text(sale, "resource"),
        order_id=_text(sale, "order_id"),
        rail=_text(payment, "rail"),
        chain=_text(payment, "chain"),
        asset=_text(payment, "asset"),
        amount_atomic=amount,
        payment_identifier=_optional_text(payment, "payment_identifier"),
        payment_ref=payment_ref,
        payload_sha256=digest,
        issued_at=_issued_at(claims),
        settled_at=settled_at,
        generated_at=_optional_time(data, "generated_at"),
        max_age_seconds=None if max_age is None else _whole_number(max_age, "max_age_seconds"),
        refund_reason=reason,
    )
    _check_times(receipt, now)
    _check_expected(receipt, expected or Expected())
    return receipt
