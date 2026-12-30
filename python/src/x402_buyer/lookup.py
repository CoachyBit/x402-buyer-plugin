"""Asks a router, before paying, whether a seller is safe to pay.

This package never signs a payment for the question. A prepaid pass used as key is charged by the router itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit, urlunsplit

from . import strict_json
from .errors import MalformedInputError, X402BuyerError
from .netguard import FetchLimits, fetch
from .terms import PaymentTerms

DEFAULT_ROUTER = "https://apix402data.com"
CHARGE_WARNING = "the router may charge your prepaid pass for this lookup, outside your caps"
NO_VERDICT = "the router gave no verdict"
NO_PRICE_SEEN = "the router saw no price when it asked this address itself, so it gave no verdict"
DOOR_CLOSED = "the router has closed the door that this client asks, so no seller can be checked"
NOT_CHECKED = "the router checks only GET and POST, so it gave no verdict"
_HIGHEST_LIMIT_USD = 1000
"""The most that apix402data.com takes. Your caps are checked here, against the price that you were asked. The router
asks without your query and body, so it can see another price, and must not call a seller unsafe for that."""
_ABOUT_THE_SELLER = (
    "bad_actor_clean",
    "prompt_injection_clean",
    "wallet_unchanged",
    "payee_consistent",
    "siwx_origin_valid",
)
_CLOSED = (404, 410, 501)
_ASKED_WRONGLY = (400, 415, 422)
"""A seller that needs a query or a body says one of these to a question without them."""
_KEY = re.compile(r"[\x21-\x7e]{1,512}")
_BEARER_KEYS = ("x402s_", "x402f_", "x402k_")


class LookupDoor(StrEnum):
    """Which door of the router to ask."""

    PILOT = "x402pilot"
    """`POST /api/x402pilot` with the mode `gate`. Works without a key; the router limits free calls per month."""
    V1_ROUTE = "v1_route"
    """`POST /v1/route` with the capability `preflight_402`. Needs a key for free calls, and costs more after them."""


class Safety(StrEnum):
    """`UNAVAILABLE`: no answer, no verdict, or the router wanted money for it.

    `NO_DOOR`: the router says that this door is closed or not there, so it will never check anybody. Then nothing is
    paid, also with `fail_closed=False`.
    """

    SAFE = "safe"
    UNSAFE = "unsafe"
    UNAVAILABLE = "unavailable"
    NO_DOOR = "no_door"


@dataclass(frozen=True, slots=True)
class Verdict:
    """What the router said. `reason` is a text of this package, for a missing verdict."""

    safety: Safety
    reason: str = NO_VERDICT


def _saw_no_price(answer: dict[str, object]) -> bool:
    """The seller did not ask the router for money, so "not safe" says nothing about the price that you were asked.

    What the router found about the seller itself still counts, for example its host in the block list.
    """
    probe, checks = answer.get("probe"), answer.get("checks")
    status = probe.get("status") if isinstance(probe, dict) else None
    if status not in _ASKED_WRONGLY or not isinstance(checks, dict):
        return False
    return not any(checks.get(name) is False for name in _ABOUT_THE_SELLER)


def _saw_wallet(answer: dict[str, object], terms: PaymentTerms) -> bool:
    """False if the router lists the offers that it saw, and none of them pays your wallet on your network.

    A seller can show the router other offers than you. Then nobody has checked the wallet that you would pay.
    """
    seen = answer.get("accepts_summary")
    if not isinstance(seen, list):
        return True
    return any(
        isinstance(offer, dict)
        and str(offer.get("payTo")).lower() == terms.pay_to
        and offer.get("network", terms.network) == terms.network
        for offer in seen
    )


@dataclass(frozen=True, slots=True)
class Router:
    """The router to ask. The key is never shown in a repr.

    A key of apix402data.com (`x402s_`, `x402f_` or `x402k_`) is sent as `Authorization: Bearer`. Any other
    key goes into `X-API-Key`.

    A prepaid pass as key costs money: after the free calls the router charges it, outside the caps and the ledger of
    this package. A key does not show whether it is one, so every key needs `accept_pass_charges=True`, and every
    lookup with a key adds a warning to the quote and the answer.

    `send_query`: ask with the query string of the seller's address. Off by default, because it can hold private data.
    Needed for sellers that name a price only when the query is right.
    """

    base_url: str = DEFAULT_ROUTER
    door: LookupDoor = LookupDoor.PILOT
    api_key: str | None = None
    accept_pass_charges: bool = False
    send_query: bool = False

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "door", LookupDoor(self.door))
        except ValueError as exc:
            raise MalformedInputError("the router has no such door", code="bad_router") from exc
        if not isinstance(self.base_url, str):
            raise MalformedInputError("the router needs an address", code="bad_router")
        if not isinstance(self.send_query, bool):
            raise MalformedInputError("send_query is True or False", code="bad_router")
        if self.api_key is None:
            return
        if not isinstance(self.api_key, str) or not _KEY.fullmatch(self.api_key):
            raise MalformedInputError("the router key is not printable ASCII without spaces", code="bad_router")
        if self.accept_pass_charges is not True:
            raise MalformedInputError(
                "a router key can be a prepaid pass, which the router charges outside your caps; "
                "set accept_pass_charges=True if you want that",
                code="pass_charges_not_accepted",
            )

    def __repr__(self) -> str:
        return f"Router(base_url={self.base_url!r}, door={self.door.value!r})"

    @staticmethod
    def can_check(method: str) -> bool:
        """Whether there is a question for this method. For all others nothing is asked, so nothing is charged."""
        return method in ("GET", "POST")

    def ask(self, url: str, method: str, terms: PaymentTerms, limits: FetchLimits) -> Verdict:
        """One question: the address, without its query string unless `send_query` is set, the method, the wallets."""
        if not self.can_check(method):
            return Verdict(Safety.UNAVAILABLE, NOT_CHECKED)
        parts = urlsplit(url)
        params: dict[str, object] = {
            "url": urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query if self.send_query else "", "")),
            "method": method,
            "max_acceptable_usd": _HIGHEST_LIMIT_USD,
            "expected_pay_to": ",".join(terms.expected_wallets or (terms.pay_to,)),
        }
        pilot = self.door == LookupDoor.PILOT
        question: dict[str, object] = {"capability": "preflight_402", "params": params}
        if pilot:
            question = {"mode": "gate", "params": {"action": "guard", **params}}
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key is not None:
            if self.api_key.startswith(_BEARER_KEYS):
                headers["Authorization"] = f"Bearer {self.api_key}"
            else:
                headers["X-API-Key"] = self.api_key
        path = "/api/x402pilot" if pilot else "/v1/route"
        try:
            answer = fetch(
                self.base_url.rstrip("/") + path,
                method="POST",
                headers=headers,
                body=strict_json.dumps(question),
                limits=limits,
            )
        except X402BuyerError:
            return Verdict(Safety.UNAVAILABLE)
        try:
            doc = strict_json.loads_object(answer.body, max_bytes=limits.max_bytes)
        except X402BuyerError:
            doc = {}
        data = doc.get("data")
        found = [part for part in (doc, data) if isinstance(part, dict) and "safe_to_pay" in part]
        refusals = [part for part in found if part["safe_to_pay"] is False]
        if refusals:  # whatever the status is: a router may refuse with 429
            unseen = all(_saw_no_price(part) for part in refusals)
            return Verdict(Safety.UNAVAILABLE, NO_PRICE_SEEN) if unseen else Verdict(Safety.UNSAFE)
        if answer.status in _CLOSED:
            return Verdict(Safety.NO_DOOR, DOOR_CLOSED)
        if answer.status != 200 or not found or found[0]["safe_to_pay"] is not True:
            return Verdict(Safety.UNAVAILABLE)
        return Verdict(Safety.SAFE if all(_saw_wallet(part, terms) for part in found) else Safety.UNSAFE)


def check_router(router: Router, limits: FetchLimits) -> None:
    """Refuse a router address that would send the key in the clear."""
    parts = urlsplit(router.base_url)
    if not parts.hostname or parts.query or (parts.scheme != "https" and not limits.allow_local):
        raise MalformedInputError("the router needs an https address")
