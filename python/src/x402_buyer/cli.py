"""Look at a seller before paying it, or check a saved receipt offline. This command never pays.

Exit codes: 0 good, 1 not good, 2 wrong arguments or unreadable file, 3 the seller did not answer.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from .client import X402Client
from .errors import FetchFailedError, X402BuyerError
from .jws import PublicKeySet
from .ledger import Ledger
from .lookup import DEFAULT_ROUTER, Router
from .netguard import FetchLimits
from .policy import Mode, SpendPolicy
from .receipt import verify_receipt
from .terms import PaymentTerms, to_usd


def _never_pay(_terms: PaymentTerms, /) -> str:
    raise RuntimeError("this command has no wallet")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="x402-buyer", description=__doc__)
    what = parser.add_mutually_exclusive_group(required=True)
    what.add_argument("--verify", metavar="URL", help="ask this seller for its price and check the offer")
    what.add_argument("--receipt", type=Path, metavar="FILE", help="check this saved X-x402-Proof value offline")
    parser.add_argument("--method", choices=("GET", "POST"), default="GET")
    parser.add_argument("--max-usd", default="0.05", help="highest price you would pay (default: %(default)s)")
    parser.add_argument("--pay-to", help="the wallet you expect")
    parser.add_argument("--router", default=DEFAULT_ROUTER, help="who to ask about the seller (default: %(default)s)")
    parser.add_argument("--allow-local", action="store_true", help="allow http and private addresses, for tests")
    parser.add_argument("--body", type=Path, metavar="FILE", help="with --receipt: the response body")
    parser.add_argument("--jwks", type=Path, metavar="FILE", help="with --receipt: the seller's public keys")
    parser.add_argument("--at", metavar="TIME", help="with --receipt: check the age at this ISO 8601 time, not now")
    return parser


def _print(good: bool, **facts: object) -> int:
    sys.stdout.write(json.dumps({"ok": good, **facts}, default=str) + "\n")
    return 0 if good else 1


def _verify_seller(args: argparse.Namespace) -> int:
    policy = SpendPolicy(args.max_usd, args.max_usd, mode=Mode.WARN, fail_closed=False)
    limits = FetchLimits(allow_local=args.allow_local)
    client = X402Client(_never_pay, policy, Router(args.router), Ledger(":memory:"), limits)
    try:
        quote = client.quote(args.method, args.verify, pay_to=args.pay_to)
    except FetchFailedError as exc:
        sys.stderr.write(f"no answer: {exc.code}: {exc}\n")
        return 3
    except X402BuyerError as exc:
        return _print(False, reason=exc.code, detail=str(exc))
    if quote is None:
        return _print(False, reason="no_payment_asked", detail="the seller answered without a 402")
    terms = quote.terms
    return _print(
        quote.safety.value == "safe",
        lookup=quote.safety.value,
        price_usd=to_usd(terms.amount_micro),
        network=terms.network,
        asset=terms.asset,
        pay_to=terms.pay_to,
        publishes_keys=quote.keys is not None,
    )


def _verify_saved(args: argparse.Namespace) -> int:
    now = datetime.fromisoformat(args.at) if args.at else datetime.now(UTC)
    if now.tzinfo is None:
        raise ValueError("--at needs a time zone")
    token = args.receipt.read_text(encoding="ascii").strip()
    body, jwks = args.body.read_bytes(), args.jwks.read_bytes()
    try:
        receipt = verify_receipt(token, PublicKeySet.from_json(jwks), body=body, now=now)
    except X402BuyerError as exc:
        return _print(False, reason=exc.code, detail=str(exc))
    return _print(
        True,
        kid=receipt.kid,
        issuer=receipt.issuer,
        resource=receipt.resource,
        amount_atomic=receipt.amount_atomic,
        refund_reason=receipt.refund_reason,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command and return its exit code."""
    parser = _parser()
    args = parser.parse_args(argv)
    if args.receipt is not None and (args.body is None or args.jwks is None):
        parser.error("--receipt needs --body and --jwks")
    try:
        return _verify_saved(args) if args.receipt is not None else _verify_seller(args)
    except (OSError, ValueError, ArithmeticError, X402BuyerError) as exc:
        sys.stderr.write(f"cannot run: {type(exc).__name__}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
