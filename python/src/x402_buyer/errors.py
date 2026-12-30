"""Every error this package raises on purpose."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from decimal import Decimal

    from .client import PaidResponse
    from .netguard import Fetched


class X402BuyerError(Exception):
    """Base class: `code` is stable and safe to log, the message never holds untrusted text."""

    code = "x402_buyer_error"
    warnings: tuple[str, ...] = ()
    """Of the call that ended here, as in `PaidResponse.warnings`. A lookup may have cost something all the same."""

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class MalformedInputError(X402BuyerError):
    """Input that is not well-formed, too large or ambiguous."""

    code = "malformed_input"


class SignatureRejectedError(X402BuyerError):
    """A token whose header, key or signature is not acceptable."""

    code = "signature_rejected"


class ReceiptRejectedError(X402BuyerError):
    """A correctly signed receipt that does not fit the response, the payment or the time."""

    code = "receipt_rejected"


class UnsafeTargetError(X402BuyerError):
    """An outbound address that this package refuses to contact."""

    code = "unsafe_target"


class FetchFailedError(X402BuyerError):
    """An allowed address that did not answer in time or not in an acceptable way."""

    code = "fetch_failed"

    def __init__(self, message: str, *, code: str | None = None, partial: Fetched | None = None) -> None:
        super().__init__(message, code=code)
        self.partial = partial
        """Status, headers and the first part of the body, when that much had arrived."""


class PaymentRefusedError(X402BuyerError):
    """The client did not pay. No signed payment has left this process."""

    code = "payment_refused"


class PaymentPendingError(X402BuyerError):
    """A signed payment was sent and no good answer came back, so the money may have moved.

    The same request is locked until `X402Client.resolve(payment_id, ...)` is called. Look the nonce up on chain first.
    `answer` is what the seller did send, if anything. It can help you to find the payment.
    """

    code = "pending_verification"

    def __init__(
        self, message: str, *, payment_id: str, nonce: str, signed_usd: Decimal, answer: Fetched | None = None
    ) -> None:
        super().__init__(message)
        self.payment_id = payment_id
        self.nonce = nonce
        self.signed_usd = signed_usd
        self.answer = answer


class ReceiptProblemError(X402BuyerError):
    """The call was paid and answered, but its receipt is wrong or missing. `response` has the answer."""

    code = "receipt_problem"

    def __init__(self, message: str, *, response: PaidResponse, code: str) -> None:
        super().__init__(message, code=code)
        self.response = response
