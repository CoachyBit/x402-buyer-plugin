"""What the buyer allows. Everything here is checked before a payment is signed.

The caps cover payments that your wallet signs for sellers. They do not cover what a router takes from a prepaid pass.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from types import MappingProxyType

from .address import read_address, read_host
from .errors import MalformedInputError, PaymentRefusedError
from .jws import PublicKeySet, b64u_decode
from .patterns import is_whole
from .terms import USDC, to_micro


class Mode(StrEnum):
    """What happens when the lookup says that a seller is not safe to pay."""

    STRICT = "strict"
    """Do not pay."""
    WARN = "warn"
    """Pay, within the caps, and put the reason into `PaidResponse.warnings`."""
    AUTO_ROUTE = "auto_route"
    """Do not pay this seller; try the alternatives that the caller gave for this request."""


_PLAIN_HOST = re.compile(r"[A-Za-z0-9._-]+")


def _host(name: str) -> str:
    """An entry of a list, spelled like the host of an address. Any other entry could never match, and is refused."""
    try:
        if _PLAIN_HOST.fullmatch(name):
            return read_host(name)
    except PaymentRefusedError:
        pass
    raise MalformedInputError("a domain in the policy is not a plain host name")


def _covers(domains: tuple[str, ...], host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


@dataclass(frozen=True, slots=True)
class KeyPin:
    """The keys that you expect from one seller, and until when you trust this list."""

    keys: tuple[str, ...]
    """The `x` of each key, as it is in the seller's `/.well-known/jwks.json`. Two while the seller changes its key."""
    until: datetime
    """With a time zone. After it this seller is not paid until you have looked at its keys again."""

    def __post_init__(self) -> None:
        if not isinstance(self.keys, tuple | list) or not self.keys:
            raise MalformedInputError("a key pin needs at least one key")
        for key in self.keys:
            if not isinstance(key, str) or len(b64u_decode(key)) != 32:
                raise MalformedInputError("a pinned key is the x of an Ed25519 key")
        if not isinstance(self.until, datetime) or self.until.tzinfo is None:
            raise MalformedInputError("a key pin needs a time with a time zone")
        object.__setattr__(self, "keys", tuple(self.keys))


@dataclass(frozen=True, slots=True)
class SpendPolicy:
    """Caps and lists. A domain also covers its subdomains; the block list wins over the allow list.

    The caps are for signed payments only, and not for a prepaid pass that the router charges for lookups.
    """

    max_per_call_usd: Decimal | str | int = Decimal("0.05")
    """A Decimal, a whole number, or text such as "0.05". A float is refused."""
    max_daily_usd: Decimal | str | int = Decimal("1.00")
    mode: Mode = Mode.STRICT
    fail_closed: bool = True
    """Do not pay when the lookup gives no answer. If False, pay within the caps and add a warning."""
    allow_domains: tuple[str, ...] = ()
    block_domains: tuple[str, ...] = ()
    networks: tuple[str, ...] = tuple(USDC)
    max_timeout_seconds: int = 300
    require_receipt: bool = False
    """Refuse sellers without a published key, and raise when a paid answer has no receipt."""
    pinned_keys: Mapping[str, KeyPin] = field(default_factory=dict)
    """By origin, such as `https://seller.example`. Such a seller is paid only while it publishes one of these keys, and
    only a receipt that one of them signed is good."""
    max_per_call_micro: int = field(init=False)
    max_daily_micro: int = field(init=False)

    def __post_init__(self) -> None:
        set_ = object.__setattr__
        if not isinstance(self.fail_closed, bool) or not isinstance(self.require_receipt, bool):
            raise MalformedInputError("fail_closed and require_receipt are True or False")
        for names in (self.allow_domains, self.block_domains, self.networks):
            # One text would be read letter by letter, and a block list would then block nothing.
            if not isinstance(names, tuple | list) or not all(isinstance(name, str) for name in names):
                raise MalformedInputError("domains and networks are tuples of texts")
        if not is_whole(self.max_timeout_seconds):
            raise MalformedInputError("max_timeout_seconds must be from 1 to 3600")
        pins = dict(self.pinned_keys) if isinstance(self.pinned_keys, Mapping) else {"": None}
        for origin, pin in pins.items():
            if not isinstance(origin, str) or not isinstance(pin, KeyPin) or read_address(origin).origin != origin:
                raise MalformedInputError("pinned_keys has an origin such as https://seller.example and its KeyPin")
        set_(self, "pinned_keys", MappingProxyType(pins))
        set_(self, "max_per_call_micro", to_micro(self.max_per_call_usd))
        set_(self, "max_daily_micro", to_micro(self.max_daily_usd))
        try:
            set_(self, "mode", Mode(self.mode))
        except ValueError as exc:
            raise MalformedInputError("mode is strict, warn or auto_route") from exc
        set_(self, "allow_domains", tuple(_host(d) for d in self.allow_domains))
        set_(self, "block_domains", tuple(_host(d) for d in self.block_domains))
        if not self.networks or not set(self.networks) <= set(USDC):
            raise MalformedInputError("the policy names a network that is not supported")
        if not 1 <= self.max_timeout_seconds <= 3_600:
            raise MalformedInputError("max_timeout_seconds must be from 1 to 3600")

    def check_keys(self, origin: str, found: PublicKeySet | None, *, now: float) -> PublicKeySet | None:
        """Only the pinned ones of the published keys, if you pinned any for this seller."""
        pin = self.pinned_keys.get(origin)
        if pin is None:
            return found
        if not now < pin.until.timestamp():
            raise PaymentRefusedError("your key pin for this seller is too old", code="key_pin_expired")
        kept = found.only(pin.keys) if found is not None else None
        if kept is None:
            raise PaymentRefusedError("the seller does not publish a key that you pinned", code="seller_key_changed")
        return kept

    def check_host(self, host: str) -> None:
        """Raise when the lists do not allow this host."""
        name = host.lower().rstrip(".")
        if _covers(self.block_domains, name):
            raise PaymentRefusedError("the host is on your block list", code="domain_blocked")
        if self.allow_domains and not _covers(self.allow_domains, name):
            raise PaymentRefusedError("the host is not on your allow list", code="domain_not_allowed")
