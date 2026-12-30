"""`X402Client`: ask for the price, check it, pay at most once, and check what came back."""

from __future__ import annotations

import copy
import hashlib
import logging
import re
import secrets
import sqlite3
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Protocol

from .address import read_address
from .errors import (
    FetchFailedError,
    MalformedInputError,
    PaymentPendingError,
    PaymentRefusedError,
    ReceiptProblemError,
    UnsafeTargetError,
    X402BuyerError,
)
from .jws import PublicKeySet
from .ledger import Ledger, OpenPayment, shared_ledger
from .lookup import CHARGE_WARNING, Router, Safety, check_router
from .netguard import Fetched, FetchLimits, fetch
from .policy import Mode, SpendPolicy
from .receipt import MAX_CLOCK_SKEW, Expected, VerifiedReceipt, verify_receipt
from .terms import ADDRESS, PaymentTerms, check_signed, read_challenge, to_usd

_log = logging.getLogger(__name__)

PROOF_HEADER = "x-x402-proof"
_PASS_HEADER = "x-session-charged-usd"  # noqa: S105 - the name of a header
PASS_WARNING = "the seller charged a prepaid pass in your own headers, outside your caps"  # noqa: S105 - a message
OTHER_PATH_WARNING = "the receipt fits the answer and the payment, but it names another path of the seller"
OTHER_PATH_UNBOUND_WARNING = (
    "the receipt fits the answer and the price, but it names another path of the seller, and not this payment"
)
JWKS_PATH = "/.well-known/jwks.json"
_HEADERS_FOR_OTHERS = frozenset({"accept", "accept-language", "content-type", "user-agent"})
"""What an alternative seller at another address gets to see. A login or an API key belongs to the first one."""
_RESERVED_HEADERS = frozenset(
    {
        *("payment-signature", "x-payment", "host", "content-length", "transfer-encoding", "accept-encoding"),
        *("connection", "expect", "te", "trailer", "upgrade", "keep-alive"),
    }
)
"""Made by this package only. Another value could cost a paid answer, for example a compressed one."""
_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")
_HEADER_VALUE = re.compile(r"(?:[\x21-\x7e\x80-\xff](?:[\t\x20-\x7e\x80-\xff]*[\x21-\x7e\x80-\xff])?)?")
_METHOD = re.compile(r"(?!CONNECT$|TRACE$)[A-Z]{1,16}")


class Payer(Protocol):
    """Your wallet. It signs one EIP-3009 payment for exactly these terms and returns the PAYMENT-SIGNATURE header.

    It gets a copy of the terms. Its answer is compared with the original.
    """

    def __call__(self, terms: PaymentTerms, /) -> str: ...


@dataclass(frozen=True, slots=True)
class PaidResponse:
    """The answer. `charged_usd` is what was signed away, or 0 when the seller said, and signed, that it is free.

    Neither amount has in it what a router took from a prepaid pass for the lookup.
    """

    url: str
    status: int
    headers: Mapping[str, str]
    body: bytes
    signed_usd: Decimal = Decimal(0)
    charged_usd: Decimal = Decimal(0)
    payment_id: str | None = None
    receipt: VerifiedReceipt | None = None
    receipt_problem: str | None = None
    """`missing`, `no_seller_key`, or one that is good but for one thing: `not_bound` does not name the nonce of this
    payment, and `other_resource` names another path of the same seller."""
    warnings: tuple[str, ...] = ()
    """One for each lookup that may have cost something, also for sellers that were then not paid, and other remarks."""


@dataclass(frozen=True, slots=True)
class Quote:
    """A checked price. Nothing has been signed."""

    url: str
    terms: PaymentTerms
    keys: PublicKeySet | None
    safety: Safety
    warnings: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Request:
    method: str
    headers: Mapping[str, str]
    body: bytes | None

    def key(self, url: str) -> str:
        """The same request has the same key, whatever its headers are."""
        parts = (self.method, url, hashlib.sha256(self.body or b"").hexdigest())
        return hashlib.sha256("\n".join(parts).encode()).hexdigest()

    def for_seller(self, url: str, first: str) -> _Request:
        """Without private headers when the seller is not at the address that the caller wrote them for."""
        if read_address(url).origin == _origin_or_none(first):
            return self
        kept = {name: value for name, value in self.headers.items() if name.lower() in _HEADERS_FOR_OTHERS}
        return _Request(self.method, kept, self.body)


def _origin_or_none(url: str) -> str | None:
    try:
        return read_address(url).origin
    except PaymentRefusedError:
        return None


@dataclass(slots=True)
class X402Client:
    """Pays sellers within a policy.

    Each call works with the settings that it finds at its start. A change while it is running counts for the next one.

    `telemetry` is off unless `report_telemetry` is True. Then your own function gets the outcome, amount and duration
    of each call, and never an address, body or key. Apart from the lookup at the router, this package sends nothing to
    a third party.
    """

    payer: Payer
    policy: SpendPolicy = field(default_factory=SpendPolicy)
    router: Router = field(default_factory=Router)
    ledger: Ledger = field(default_factory=shared_ledger)
    limits: FetchLimits = field(default_factory=FetchLimits)
    settlement: Callable[[OpenPayment], bool | None] | None = None
    """Tells whether an open payment was used, for example `ChainCheck({"eip155:8453": "https://..."})`. Asked only for
    payments whose deadline is over, and only when one of them locks a request or fills the cap."""
    report_telemetry: bool = False
    telemetry: Callable[[Mapping[str, object]], None] | None = None
    now: Callable[[], float] = time.time

    def __post_init__(self) -> None:
        self._check()

    def _check(self) -> None:
        right = (
            isinstance(self.policy, SpendPolicy)
            and isinstance(self.ledger, Ledger)
            and isinstance(self.router, Router)
            and isinstance(self.limits, FetchLimits)
            and isinstance(self.report_telemetry, bool)
        )
        if not right or not callable(self.payer) or not callable(self.now):
            raise MalformedInputError("an option of the client has a wrong type")
        if self.settlement is not None and not callable(self.settlement):
            raise MalformedInputError("settlement is a function, for example a ChainCheck")
        if self.telemetry is None and self.report_telemetry:
            raise MalformedInputError("report_telemetry needs your own telemetry function")
        if self.telemetry is not None and not callable(self.telemetry):
            raise MalformedInputError("telemetry is a function")
        check_router(self.router, self.limits)

    def _snapshot(self) -> X402Client:
        """A private copy, which nobody can change while a call is running.

        Made without the constructor. A subclass can have its own one, which would make a new ledger for every call.
        """
        call = copy.copy(self)
        call._check()  # an option can have been changed since the client was made
        return call

    def get(self, url: str, *, pay_to: str | None = None, alternatives: Sequence[str] = ()) -> PaidResponse:
        """`request("GET", url)`."""
        return self.request("GET", url, pay_to=pay_to, alternatives=alternatives)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        pay_to: str | None = None,
        alternatives: Sequence[str] = (),
    ) -> PaidResponse:
        """Send a request and pay for it when the seller asks and the policy allows it.

        `pay_to` pins the wallet of the first address. `alternatives` are used in the mode `auto_route` only.
        """
        started = time.monotonic()
        request = self._read_request(method, headers, body)
        if pay_to is not None and (not isinstance(pay_to, str) or not ADDRESS.fullmatch(pay_to)):
            raise MalformedInputError("pay_to is not a wallet address")
        if isinstance(alternatives, str) or not all(isinstance(other, str) for other in alternatives):
            raise MalformedInputError("alternatives is a list of addresses")
        call = self._snapshot()
        outcome, signed = "error", Decimal(0)
        try:
            response = call._route(request, url, pay_to, tuple(alternatives))
            outcome, signed = ("paid" if response.charged_usd else "free"), response.signed_usd
            return response
        except X402BuyerError as exc:
            outcome = exc.code
            if isinstance(exc, PaymentPendingError):
                signed = exc.signed_usd
            elif isinstance(exc, ReceiptProblemError):
                signed = exc.response.signed_usd
            raise
        finally:
            call._report(outcome, signed, round((time.monotonic() - started) * 1000))

    def _report(self, outcome: str, signed: Decimal, duration_ms: int) -> None:
        if not self.report_telemetry or self.telemetry is None:
            return
        try:
            self.telemetry({"outcome": outcome, "signed_usd": str(signed), "duration_ms": duration_ms})
        except Exception as exc:  # a broken report must not cost the caller an answer that is already paid
            _log.warning("the telemetry function failed: %s", type(exc).__name__)

    def quote(self, method: str, url: str, *, body: bytes | None = None, pay_to: str | None = None) -> Quote | None:
        """Everything up to the signature, and the caps and locks. None means that the seller did not ask for money."""
        request, call = self._read_request(method, None, body), self._snapshot()
        warnings: list[str] = []
        try:
            found = call._quote(request, url, pay_to, _keys(request, (url,)), warnings)
        except X402BuyerError as exc:
            exc.warnings = tuple(warnings)
            raise
        return found if isinstance(found, Quote) else None

    def resolve(self, payment_id: str, *, moved: bool) -> None:
        """Unlock a request after you have looked its nonce up on chain.

        `moved=False` frees the amount. Only say so when the signature has expired and the nonce was not used. A payment
        that is already settled cannot be freed.
        """
        self.ledger.resolve(payment_id, moved=moved)

    def reconcile(self) -> dict[str, int]:
        """Ask `settlement` about every open payment whose deadline is over: how many were settled, freed and left."""
        if self.settlement is None:
            raise MalformedInputError("the client has no settlement function, for example a ChainCheck")
        return self.ledger.reconcile(self.settlement, now=self.now())

    def _check_ledger(self, keys: tuple[str, ...], amount_micro: int) -> None:
        """The cap and the locks. If an old open payment is in the way, the chain is asked about it first."""
        daily = self.policy.max_daily_micro
        try:
            self.ledger.check(keys, amount_micro, daily, now=self.now())
        except PaymentRefusedError as exc:
            if self.settlement is None or exc.code not in ("request_locked", "over_daily_cap"):
                raise
            self.ledger.reconcile(self.settlement, now=self.now())
            self.ledger.check(keys, amount_micro, daily, now=self.now())

    @classmethod
    def _read_request(cls, method: str, headers: Mapping[str, str] | None, body: bytes | None) -> _Request:
        if not isinstance(method, str) or not _METHOD.fullmatch(method.upper()):
            raise MalformedInputError("the method is not usable")
        if body is not None and not isinstance(body, bytes):
            raise MalformedInputError("a body is bytes")
        return _Request(method.upper(), cls._own_headers(headers), body)

    @staticmethod
    def _own_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
        out = dict(headers or {})
        for name, value in out.items():
            usable = isinstance(name, str) and isinstance(value, str) and name.lower() not in _RESERVED_HEADERS
            if not usable or not _HEADER_NAME.fullmatch(name) or not _HEADER_VALUE.fullmatch(value):
                raise MalformedInputError("a header is reserved or cannot be sent as it is", code="unsafe_header")
        if len({name.lower() for name in out}) != len(out):
            raise MalformedInputError("a header is given twice", code="unsafe_header")
        return out

    def _route(self, request: _Request, url: str, pay_to: str | None, others: tuple[str, ...]) -> PaidResponse:
        targets = (url, *others) if self.policy.mode is Mode.AUTO_ROUTE else (url,)
        keys = _keys(request, targets)
        first_problem: X402BuyerError | None = None
        charges: tuple[str, ...] = ()  # one for each lookup so far that a router may have charged
        refusals: tuple[str, ...] = ()  # what to tell when nobody is paid: all of the first seller, and every charge
        for position, target in enumerate(targets):
            warnings = list(charges)
            try:
                own = request.for_seller(target, url)
                found = self._quote(own, target, pay_to if position == 0 else None, keys, warnings)
                if not isinstance(found, Quote):
                    _note_pass(found, warnings)
                    return PaidResponse(
                        read_address(target).url, found.status, found.headers, found.body, warnings=tuple(warnings)
                    )
                if position:
                    warnings.append("alternative seller used")
                return self._pay(own, found, keys, warnings)
            except X402BuyerError as exc:
                exc.warnings = tuple(warnings)
                refused = isinstance(exc, PaymentRefusedError | FetchFailedError | UnsafeTargetError)
                if not refused or exc.code == "request_locked":
                    raise  # a payment for this job is open or done, so nobody else may be paid for it
                # All others mean that no signed payment has left, so another seller may be tried.
                fresh = tuple(warnings[len(charges) :])
                lookups = tuple(w for w in fresh if w == CHARGE_WARNING)
                charges += lookups
                refusals += fresh if first_problem is None else lookups
                first_problem = first_problem or exc
        first_problem = first_problem or PaymentRefusedError("no seller")
        first_problem.warnings = refusals
        raise first_problem

    def _quote(
        self, request: _Request, url: str, pay_to: str | None, keys_of_job: tuple[str, ...], warnings: list[str]
    ) -> Quote | Fetched:
        """`warnings` is filled on the way, so that they are not lost when this ends in an error."""
        address = read_address(url)
        url = address.url
        self.policy.check_host(address.host)
        answer = fetch(url, method=request.method, headers=request.headers, body=request.body, limits=self.limits)
        if answer.status != 402:
            return answer
        policy = self.policy
        terms = read_challenge(
            answer.headers.get("payment-required"),
            answer.body,
            networks=policy.networks,
            pay_to=pay_to,
            max_timeout_seconds=policy.max_timeout_seconds,
        )
        if terms.amount_micro > policy.max_per_call_micro:
            raise PaymentRefusedError("the price is over your cap for one call", code="over_call_cap")
        # Before the lookup, because a router can charge a prepaid pass for it.
        self._check_ledger(keys_of_job, terms.amount_micro)
        if self.router.api_key is not None and self.router.can_check(request.method):
            warnings.append(CHARGE_WARNING)
        verdict = self.router.ask(url, request.method, terms, self.limits)
        if verdict.safety is Safety.NO_DOOR:  # not a missing answer but no check at all, for this call and all others
            raise PaymentRefusedError(verdict.reason, code="lookup_closed")
        if verdict.safety is Safety.UNSAFE:
            if policy.mode is not Mode.WARN:
                raise PaymentRefusedError("the router says that this seller is not safe to pay", code="seller_unsafe")
            warnings.append("the router says that this seller is not safe to pay")
        elif verdict.safety is Safety.UNAVAILABLE:
            if policy.fail_closed:
                raise PaymentRefusedError(verdict.reason, code="lookup_unavailable")
            warnings.append(verdict.reason)
        keys = policy.check_keys(address.origin, self._seller_keys(address.origin), now=self.now())
        if keys is None and policy.require_receipt:
            raise PaymentRefusedError("the seller publishes no usable key", code="no_seller_key")
        return Quote(url, terms, keys, verdict.safety, tuple(warnings))

    def _seller_keys(self, origin: str) -> PublicKeySet | None:
        """Read before paying, so that a seller cannot choose a key after the fact."""
        try:
            answer = fetch(origin + JWKS_PATH, limits=self.limits)
            return PublicKeySet.from_json(answer.body, now=self.now()) if answer.status == 200 else None
        except X402BuyerError:
            return None

    def _pay(self, request: _Request, quote: Quote, or_instead: Sequence[str], warnings: list[str]) -> PaidResponse:
        terms, price = quote.terms, to_usd(quote.terms.amount_micro)
        payment_id = self.ledger.reserve(
            request.key(quote.url),
            terms.amount_micro,
            self.policy.max_daily_micro,
            now=self.now(),
            or_instead=or_instead,
        )
        started = self.now()
        try:
            header = self.payer(terms.for_payer())
            nonce, payer, expires = check_signed(header, terms, now=self.now())
            self.ledger.sending(payment_id, nonce, payer=payer, network=terms.network, expires=expires)
        except BaseException:
            self.ledger.drop(payment_id)  # nothing has left this process
            raise
        try:
            headers = {**request.headers, "PAYMENT-SIGNATURE": header}
            limits = self.limits.for_paid()
            answer = fetch(quote.url, method=request.method, headers=headers, body=request.body, limits=limits)
        except Exception as exc:  # whatever it is, the signed payment may have left
            partial = exc.partial if isinstance(exc, FetchFailedError) else None
            _note_pass(partial, warnings)
            raise PaymentPendingError(
                "the payment was sent and no whole answer came back",
                payment_id=payment_id,
                nonce=nonce,
                signed_usd=price,
                answer=partial,
            ) from exc
        _note_pass(answer, warnings)
        if not 200 <= answer.status < 300:
            raise PaymentPendingError(
                f"the payment was sent and the seller answered {answer.status}",
                payment_id=payment_id,
                nonce=nonce,
                signed_usd=price,
                answer=answer,
            )
        try:
            self.ledger.done(payment_id)
        except sqlite3.Error as exc:  # the request stays locked, and the caller still gets the paid answer
            _log.warning("the ledger could not be written: %s", type(exc).__name__)
        return self._check_answer(quote, answer, payment_id, nonce, started, tuple(warnings))

    def _check_answer(
        self,
        quote: Quote,
        answer: Fetched,
        payment_id: str,
        nonce: str,
        started: float,
        warnings: tuple[str, ...],
    ) -> PaidResponse:
        receipt: VerifiedReceipt | None
        try:
            receipt, problem = self._read_receipt(quote, answer, nonce, started)
        except Exception as exc:  # the call is paid, so the caller gets the answer in any case
            _log.warning("the receipt could not be read: %s", type(exc).__name__)
            receipt, problem = None, "receipt_unreadable"
        bound = receipt is not None and receipt.payment_identifier is not None  # then it is about this payment
        free = bound and receipt is not None and receipt.refund_reason is not None
        if problem == "other_resource":
            warnings = (*warnings, OTHER_PATH_WARNING if bound else OTHER_PATH_UNBOUND_WARNING)
        price = to_usd(quote.terms.amount_micro)
        response = PaidResponse(
            url=quote.url,
            status=answer.status,
            headers=answer.headers,
            body=answer.body,
            signed_usd=price,
            charged_usd=Decimal(0) if free else price,
            payment_id=payment_id,
            receipt=receipt,
            receipt_problem=problem,
            warnings=warnings,
        )
        weak = problem in ("missing", "no_seller_key", "not_bound", "other_resource")
        if problem is not None and (not weak or self.policy.require_receipt):
            raise ReceiptProblemError("the call was paid, but its receipt is not good", response=response, code=problem)
        return response

    def _read_receipt(
        self, quote: Quote, answer: Fetched, nonce: str, started: float
    ) -> tuple[VerifiedReceipt | None, str | None]:
        token = answer.headers.get(PROOF_HEADER)
        if token is None:
            return None, "missing"
        if quote.keys is None:
            return None, "no_seller_key"
        address = read_address(quote.url)
        expected = Expected(issuer=address.origin)
        try:
            receipt = verify_receipt(
                token, quote.keys, body=answer.body, now=datetime.fromtimestamp(self.now(), UTC), expected=expected
            )
        except X402BuyerError as exc:
            return None, exc.code
        problem = _payment_problem(receipt, quote.terms, nonce)
        if problem is None and receipt.issued_at.timestamp() < started - MAX_CLOCK_SKEW.total_seconds():
            problem = "signed_before_payment"
        if problem is None and not secrets.compare_digest(receipt.resource.encode(), address.path.encode()):
            return receipt, "other_resource"  # a gateway can name the door behind the one that was called
        if problem is None and receipt.payment_identifier is None:
            return receipt, "not_bound"  # good, but it could belong to another payment of the same size
        return (receipt, None) if problem is None else (None, problem)


def _keys(request: _Request, targets: tuple[str, ...]) -> tuple[str, ...]:
    """The keys of every seller that could do this job. An address that cannot be read is never paid, and has none."""
    out = []
    for target in targets:
        try:
            out.append(request.key(read_address(target).url))
        except PaymentRefusedError:
            continue
    return tuple(out)


def _note_pass(answer: Fetched | None, warnings: list[str]) -> None:
    """The caller's own headers can hold a prepaid pass, and the seller can charge it, also next to a signed payment."""
    if answer is not None and re.search("[1-9]", answer.headers.get(_PASS_HEADER, "")):
        warnings.append(PASS_WARNING)


def _payment_problem(receipt: VerifiedReceipt, terms: PaymentTerms, nonce: str) -> str | None:
    """Compare a good receipt with what was signed."""
    amount = str(terms.amount_micro) if receipt.refund_reason is None else "0"
    checks = (
        ("chain_mismatch", receipt.chain, terms.network),
        ("asset_mismatch", receipt.asset, terms.asset),
        ("amount_atomic_mismatch", receipt.amount_atomic, amount),
        ("payment_identifier_mismatch", receipt.payment_identifier, nonce),
    )
    for code, have, want in checks:
        if have is not None and not secrets.compare_digest(have.lower().encode(), want.encode()):
            return code
    return None
