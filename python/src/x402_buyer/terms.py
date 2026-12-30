"""What a seller asks for in a 402, checked against a fixed list of tokens before anything is signed.

Only EIP-3009 payments (`exact` on EVM networks) are supported: there the client can read back what was signed.
"""

from __future__ import annotations

import base64
import binascii
import copy
import re
from dataclasses import dataclass, replace
from decimal import Decimal
from types import MappingProxyType
from typing import NamedTuple

from . import strict_json
from .errors import MalformedInputError, PaymentRefusedError
from .patterns import is_whole

USDC_DECIMALS = 6
USDC = MappingProxyType(
    {
        "eip155:8453": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        "eip155:137": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
        "eip155:42161": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
    }
)
"""Native USDC contracts by network (CAIP-2)."""

MAX_PAYMENT_CHARS = 16_384
MAX_OPTIONS = 32
MAX_EXPECTED = 8
_SOLANA = re.compile(r"[1-9A-HJ-NP-Za-km-z]{32,44}")
_BARE_EVM = re.compile(r"[0-9a-fA-F]{40}")
ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
_NONCE = re.compile(r"0x[0-9a-fA-F]{64}")
_SIGNATURE = re.compile(r"0x(?:[0-9a-fA-F]{2}){64,4096}")
_WHOLE = re.compile(r"0|[1-9][0-9]{0,14}")
_PAYMENT_FIELDS = ("scheme", "network", "asset", "amount", "payTo", "maxTimeoutSeconds", "extra")
_USD = re.compile(r"([0-9]{1,9})(?:\.([0-9]{1,6}))?")


def to_micro(value: Decimal | str | int) -> int:
    """US dollars to millionths: a Decimal, a whole number, or text such as "0.05", as in the Node package.

    A float is refused, because 0.05 is not exactly five cents there.
    """
    text: object = value
    if isinstance(value, Decimal) and value.is_finite() and abs(value.adjusted()) < 20:
        text = f"{value:f}"
        text = text.rstrip("0").rstrip(".") if "." in text else text
    elif isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 10**9:
        text = str(value)
    match = _USD.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        raise MalformedInputError('not an amount in US dollars: write it as text, for example "0.05"')
    return int(match[1] + (match[2] or "").ljust(USDC_DECIMALS, "0"))


def to_usd(micro: int) -> Decimal:
    """Millionths to US dollars."""
    return Decimal(micro).scaleb(-USDC_DECIMALS)


def _base64_object(text: str) -> dict[str, object]:
    if not isinstance(text, str) or len(text) > MAX_PAYMENT_CHARS:
        raise MalformedInputError("payment header is too large", code="too_large")
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise MalformedInputError("payment header is not base64") from exc
    if base64.b64encode(raw).decode() != text:
        raise MalformedInputError("payment header is base64 in another spelling")
    return strict_json.loads_object(raw)


@dataclass(frozen=True, slots=True)
class PaymentTerms:
    """One checked offer. Token and wallet are in lower case."""

    network: str
    asset: str
    amount_micro: int
    pay_to: str
    timeout_seconds: int
    raw: dict[str, object]
    """The offer as the seller wrote it, for the payer to echo in `accepted`."""
    expected_wallets: tuple[str, ...] = ()
    """What a router may find in the 402 of this seller: this wallet, and the Solana wallets of the same 402.

    Another EVM wallet is never among them. It could be the one of a thief, or the real one that a thief replaced here.
    """

    def for_payer(self) -> PaymentTerms:
        """A copy to give away. What the payer does to it cannot change what its answer is compared with."""
        return replace(self, raw=copy.deepcopy(self.raw))


def _read_option(option: object, max_timeout_seconds: int) -> PaymentTerms:
    if not isinstance(option, dict):
        raise PaymentRefusedError("an offer is not an object", code="bad_terms")
    network, asset, pay_to = option.get("network"), option.get("asset"), option.get("payTo")
    amount, timeout, extra = option.get("amount"), option.get("maxTimeoutSeconds"), option.get("extra")
    if option.get("scheme") != "exact" or not isinstance(network, str) or network not in USDC:
        raise PaymentRefusedError("scheme or network is not supported", code="network_not_supported")
    if not isinstance(asset, str) or asset.lower() != USDC[network]:
        raise PaymentRefusedError("the token is not USDC on this network", code="asset_mismatch")
    declared = [d.get("decimals") for d in (option, extra) if isinstance(d, dict) and "decimals" in d]
    if any(isinstance(d, bool) or d != USDC_DECIMALS for d in declared):
        raise PaymentRefusedError("the offer names other decimals than the token has", code="decimals_mismatch")
    if not isinstance(pay_to, str) or not ADDRESS.fullmatch(pay_to) or int(pay_to, 16) == 0:
        raise PaymentRefusedError("the receiving wallet is not an address", code="bad_terms")
    if not isinstance(amount, str) or not _WHOLE.fullmatch(amount) or amount == "0":
        raise PaymentRefusedError("the amount is not a whole number above 0", code="bad_terms")
    if isinstance(timeout, float) and timeout.is_integer():
        timeout = int(timeout)  # 60.0 and 60 are the same JSON number
    if not is_whole(timeout, low=1) or not isinstance(timeout, int):
        raise PaymentRefusedError("the offer has no usable deadline", code="bad_terms")
    if timeout > max_timeout_seconds:
        raise PaymentRefusedError("the signed payment would stay valid for too long", code="deadline_too_long")
    return PaymentTerms(network, asset.lower(), int(amount), pay_to.lower(), timeout, option)


def read_challenge(
    header: str | None,
    body: bytes,
    *,
    networks: tuple[str, ...],
    pay_to: str | None,
    max_timeout_seconds: int,
) -> PaymentTerms:
    """The cheapest acceptable offer of a 402. If there is none, raises the reason of the first offer."""
    try:
        doc = _base64_object(header) if header else strict_json.loads_object(body)
    except MalformedInputError as exc:
        raise PaymentRefusedError("the 402 cannot be read", code="bad_terms") from exc
    offers = doc.get("accepts")
    if doc.get("x402Version") != 2 or not isinstance(offers, list) or not 0 < len(offers) <= MAX_OPTIONS:
        raise PaymentRefusedError("the 402 has no x402 version 2 offers", code="bad_terms")
    good: list[PaymentTerms] = []
    problems: list[PaymentRefusedError] = []
    for offer in offers:
        try:
            terms = _read_option(offer, max_timeout_seconds)
            if terms.network not in networks:
                raise PaymentRefusedError("your policy does not allow this network", code="network_not_allowed")
            if pay_to is not None and terms.pay_to != pay_to.lower():
                raise PaymentRefusedError("the money would go to another wallet", code="payee_mismatch")
            good.append(terms)
        except PaymentRefusedError as exc:
            problems.append(exc)
    if not good:
        raise problems[0]
    best = min(good, key=lambda t: t.amount_micro)
    named = (offer.get("payTo") for offer in offers if isinstance(offer, dict))
    expected = tuple(dict.fromkeys((best.pay_to, *(w for w in named if isinstance(w, str) and _is_solana(w)))))
    # A router refuses a longer list without a look at the seller. With one wallet it looks, and finds the others.
    return replace(best, expected_wallets=expected if len(expected) <= MAX_EXPECTED else (best.pay_to,))


def _is_solana(wallet: str) -> bool:
    """40 hex characters are an EVM address without its 0x, and some routers read them as one."""
    return bool(_SOLANA.fullmatch(wallet)) and not _BARE_EVM.fullmatch(wallet)


def _misfit(where: str, rule: str) -> PaymentRefusedError:
    """Names the field that the wallet function got wrong. All texts are ours, so none of a seller gets into a log."""
    return PaymentRefusedError(f"your wallet function gave a wrong answer: {where} {rule}", code="payer_mismatch")


def _check_accepted(accepted: object, raw: dict[str, object]) -> None:
    """`accepted` is the offer. Fields that say nothing about the payment may be left out, as the x402 library does."""
    if not isinstance(accepted, dict):
        raise _misfit("accepted", "has to be terms.raw")
    for name in _PAYMENT_FIELDS:
        if name in raw and (name not in accepted or accepted[name] != raw[name]):
            raise _misfit(f"accepted.{name}", "has to be the one in terms.raw")
    if any(name not in raw or value != raw[name] for name, value in accepted.items()):
        raise _misfit("accepted", "has a field that is not in terms.raw, or has another value there")


class Signed(NamedTuple):
    """What the ledger keeps of a signed payment."""

    nonce: str
    payer: str
    expires: int


def check_signed(header: str, terms: PaymentTerms, *, now: float) -> Signed:
    """Compare the fields of the signed authorization with the offer.

    This does not verify the signature. It only makes sure that there is one.
    """
    try:
        doc = _base64_object(header)
    except MalformedInputError as exc:
        raise _misfit("the text", "has to be standard base64 of one JSON object") from exc
    if doc.get("x402Version") != 2:
        raise _misfit("x402Version", "has to be the number 2")
    _check_accepted(doc.get("accepted"), terms.raw)
    payload = doc.get("payload")
    signed = payload.get("authorization") if isinstance(payload, dict) else None
    if not isinstance(payload, dict) or not isinstance(signed, dict):
        raise _misfit("payload.authorization", "has to be an object")
    signature, sender = payload.get("signature"), signed.get("from")
    if not isinstance(signature, str) or not _SIGNATURE.fullmatch(signature):
        raise _misfit("payload.signature", "has to be 0x and at least 64 bytes in hex")
    if not isinstance(sender, str) or not ADDRESS.fullmatch(sender):
        raise _misfit("payload.authorization.from", "has to be the address of your wallet")
    nonce, to, until = signed.get("nonce"), signed.get("to"), signed.get("validBefore")
    if not isinstance(nonce, str) or not _NONCE.fullmatch(nonce):
        raise _misfit("payload.authorization.nonce", "has to be 0x and 32 bytes in hex")
    if not isinstance(to, str) or to.lower() != terms.pay_to:
        raise _misfit("payload.authorization.to", "has to be terms.pay_to")
    if signed.get("value") != str(terms.amount_micro):
        raise _misfit("payload.authorization.value", "has to be terms.amount_micro as text")
    text = str(until) if isinstance(until, int) and not isinstance(until, bool) else until
    if not isinstance(text, str) or not _WHOLE.fullmatch(text):
        raise _misfit("payload.authorization.validBefore", "has to be a time in whole seconds")
    if not now < int(text) <= now + terms.timeout_seconds + 60:
        raise _misfit("payload.authorization.validBefore", "has to be later than now and within terms.timeout_seconds")
    return Signed(nonce.lower(), sender.lower(), int(text))
