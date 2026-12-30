"""Asks the chain whether a signed payment was used, so that an open one does not hold your daily cap for good."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from . import strict_json
from .errors import MalformedInputError, X402BuyerError
from .ledger import OpenPayment
from .netguard import FetchLimits, fetch
from .patterns import is_whole
from .terms import USDC

_STATE_OF = "0xe94a0102"
"""`authorizationState(address,bytes32)` of the USDC contract."""


def _number(value: object) -> int | None:
    """A JSON-RPC quantity or word, or None."""
    if not isinstance(value, str) or not value.startswith("0x") or not 3 <= len(value) <= 66:
        return None
    try:
        return int(value, 16)
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class ChainCheck:
    """Your own RPC nodes, by network: `ChainCheck({"eip155:8453": "https://..."})`.

    The node learns your wallet address and the number of the payment. No node is set by default.
    """

    rpc_urls: Mapping[str, str]
    limits: FetchLimits = field(default_factory=FetchLimits)

    def __post_init__(self) -> None:
        urls = dict(self.rpc_urls) if isinstance(self.rpc_urls, Mapping) else {}
        if not urls or not set(urls) <= set(USDC) or not all(isinstance(url, str) for url in urls.values()):
            raise MalformedInputError("rpc_urls names an address for each network, for example eip155:8453")
        if not self.limits.allow_local and not all(url.startswith("https://") for url in urls.values()):
            raise MalformedInputError("an RPC node needs an https address")
        object.__setattr__(self, "rpc_urls", MappingProxyType(urls))

    def __repr__(self) -> str:
        return f"ChainCheck({sorted(self.rpc_urls)})"  # an RPC address often has a key in it

    def __call__(self, payment: OpenPayment, /) -> bool | None:
        """True: used, so count it. False: it was not used and is too old to be used now. None: no usable answer.

        A payment that its owner cancelled counts as used, because the chain does not tell the two apart here.
        """
        url = self.rpc_urls.get(payment.network or "")
        if url is None or payment.payer is None or payment.nonce is None or payment.expires is None:
            return None
        try:
            block = self._ask(url, "eth_getBlockByNumber", ["latest", False])
            height = _number(block.get("number")) if isinstance(block, dict) else None
            time = _number(block.get("timestamp")) if isinstance(block, dict) else None
            if height is None or time is None or time <= payment.expires:
                return None  # a node that is behind would call a payment unused that was used since
            data = _STATE_OF + payment.payer[2:].lower().rjust(64, "0") + payment.nonce[2:].lower()
            state = self._ask(url, "eth_call", [{"to": USDC[payment.network or ""], "data": data}, hex(height)])
        except X402BuyerError:
            return None
        return {0: False, 1: True}.get(_number(state) if isinstance(state, str) and len(state) == 66 else None)  # type: ignore[arg-type]

    def _ask(self, url: str, method: str, params: list[object]) -> object:
        answer = fetch(
            url,
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            body=strict_json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
            limits=self.limits,
        )
        if answer.status != 200:
            return None
        doc = strict_json.loads_object(answer.body, max_bytes=self.limits.max_bytes)
        return None if doc.get("error") is not None or not is_whole(doc.get("id")) else doc.get("result")
