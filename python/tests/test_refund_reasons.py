"""The six refund reasons. The files in docs/schemas are the same as in the seller package, and Node runs them too."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from helpers import b64u

import x402_buyer as x

FOLDER = Path(__file__).resolve().parents[2] / "docs" / "schemas"
VALUES = json.loads((FOLDER / "refund-reason.schema.json").read_bytes())["enum"]
REFUSED = json.loads((FOLDER / "refund-reason.refused.json").read_bytes())["refused"]
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
KEY = Ed25519PrivateKey.generate()
_PUBLIC = b64u(KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
KEYS = x.PublicKeySet.from_json(
    json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": _PUBLIC}]}).encode()
)


def signed_with(value: object) -> str:
    """A $0 receipt with any refund_reason and a correct signature."""
    claims = {
        "iss": "https://seller.example",
        "iat": int(NOW.timestamp()),
        "proof_of_payment": {"rail": "x402_exact", "chain": "eip155:8453", "asset": "0xab", "amount_atomic": "0"},
        "proof_of_sale": {"order_id": "ord_1", "resource": "/data", "refund_reason": value},
        "proof_of_data": {"payload_sha256": x.payload_sha256(b"{}")},
    }
    head = {"alg": "EdDSA", "kid": "k1", "typ": "x402-receipt+jwt"}
    start = ".".join(b64u(json.dumps(part).encode()) for part in (head, claims))
    return start + "." + b64u(KEY.sign(start.encode()))


def test_the_schema_and_the_code_have_the_same_six() -> None:
    assert [r.value for r in x.RefundReason] == VALUES and len(VALUES) == 6 and len(REFUSED) >= 20


@pytest.mark.parametrize("value", VALUES)
def test_every_value_is_accepted(value: str) -> None:
    assert x.verify_receipt(signed_with(value), KEYS, body=b"{}", now=NOW).refund_reason == value


@pytest.mark.parametrize("value", [*REFUSED, None], ids=repr)
def test_nothing_else_is_accepted(value: object) -> None:
    with pytest.raises(x.ReceiptRejectedError) as caught:
        x.verify_receipt(signed_with(value), KEYS, body=b"{}", now=NOW)
    assert caught.value.code == "bad_claim"
