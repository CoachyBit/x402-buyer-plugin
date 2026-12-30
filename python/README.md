> Version 0.1.0. Not on PyPI. For Python 3.11 or newer, from GitHub:
> `pip install "x402-buyer @ git+https://github.com/CoachyBit/x402-buyer-plugin@v0.1.0#subdirectory=python"`

# x402 buyer for Python

Buyer side of x402 version 2: price caps, seller checks, and offline checks of signed receipts. It never holds a private
key. You give it a function that signs.

## Connect your wallet

This package never sees your private key. You give it a function, here `my_wallet`, that signs one payment. This one is
complete and uses the package `eth-account` (`pip install eth-account`):

```python
import base64
import json
import os
import secrets
import time

from eth_account import Account
from x402_buyer import PaymentTerms

account = Account.from_key(os.environ["BUYER_PRIVATE_KEY"])
TYPES = {
    "TransferWithAuthorization": [
        {"name": "from", "type": "address"},
        {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
    ]
}


def my_wallet(terms: PaymentTerms, /) -> str:
    message = {
        "from": account.address,
        "to": terms.pay_to,
        "value": terms.amount_micro,
        "validAfter": 0,
        "validBefore": int(time.time()) + terms.timeout_seconds,
        "nonce": secrets.token_bytes(32),
    }
    domain = {
        "name": "USD Coin",  # what USDC calls itself on Base, Polygon and Arbitrum
        "version": "2",
        "chainId": int(terms.network.split(":")[1]),
        "verifyingContract": terms.asset,
    }
    signature = "0x" + bytes(account.sign_typed_data(domain, TYPES, message).signature).hex()
    authorization = {
        **{name: str(value) for name, value in message.items()},
        "nonce": "0x" + message["nonce"].hex(),
    }
    payment = {
        "x402Version": 2,
        "accepted": terms.raw,
        "payload": {"signature": signature, "authorization": authorization},
    }
    return base64.b64encode(json.dumps(payment).encode()).decode()
```

1. Make a new wallet for this and nothing else, and put only as much USDC into it as you can lose. It needs USDC on the
   network that the seller takes: Base, Polygon or Arbitrum. It needs no ETH, because the seller sends the payment.
2. Put its private key into the environment variable `BUYER_PRIVATE_KEY`, never into your code.
3. Pass `my_wallet` to `X402Client`, as in the example below.

If you write your own function, these are the rules. An answer that breaks one is refused before anything is sent
(`payer_mismatch`), and the error names the field.

| Field | Has to be |
|---|---|
| the whole text | standard base64 (not the URL form) of one JSON object |
| `x402Version` | the number `2` |
| `accepted` | `terms.raw`, unchanged. Fields that say nothing about the payment, such as `description`, may be missing |
| `payload.signature` | `0x` and the signature in hex, at least 64 bytes |
| `payload.authorization.from` | the address of your wallet |
| `payload.authorization.to` | `terms.pay_to` |
| `payload.authorization.value` | `terms.amount_micro` as text: `"10000"`, not `10000`. It is in millionths of a dollar |
| `payload.authorization.validAfter` | a time that is over, `"0"` is fine |
| `payload.authorization.validBefore` | seconds since 1970: later than now, and at most `terms.timeout_seconds` and 60 seconds from now |
| `payload.authorization.nonce` | `0x` and 32 new random bytes in hex, for each payment |

The payment that the official `x402` library makes for `terms.raw` keeps these rules too.

## Pay a seller

```python
from pathlib import Path
from x402_buyer import Ledger, SpendPolicy, X402Client

client = X402Client(
    my_wallet,  # the function from above
    SpendPolicy(max_per_call_usd="0.02", max_daily_usd="1.00"),
    ledger=Ledger(Path("x402-ledger.db")),  # without this line: a file in your home folder
)
answer = client.get("https://seller.example/weather")
print(answer.body, answer.charged_usd, answer.receipt, answer.warnings)
```

Every option is checked: a wrong name or type stops the call before anything is sent. Caps are text or whole numbers,
never floats. Compare the `code` of an error, not its class.

## Slow sellers

The request that carries the payment may take 120 seconds, all others 20 seconds. An answer that comes later is paid and
lost, so give a slow seller more: `X402Client(..., limits=FetchLimits(paid_seconds=300))`.

## Look before you pay

`x402-buyer --verify https://seller.example/weather --max-usd 0.02` asks for the price, checks the offer and asks the router
about the seller. It has no wallet and never pays. The command comes with this package.

## The lookup before paying

Before a purchase the package asks a router, by default `apix402data.com`, whether the seller is safe to pay. The router
learns the seller's address without its query string, the method, the wallet that you would pay and the Solana wallets
of the same 402. Without a key, 100 lookups a month were free there in December 2026. After that there is no verdict,
and a fail-closed client stops paying until the next month. More: [The router](https://github.com/CoachyBit/x402-buyer-plugin/blob/main/docs/guide.md#the-router).

## What the caps do not cover

They cover payments that your wallet signs, and nothing else.

- A prepaid pass as router key is charged by the router for each lookup after its free calls. So a key needs
  `accept_pass_charges=True`, and each such lookup adds a warning. Use a separate pass with a small balance.
- A prepaid pass in the headers that you give to a call is charged by the seller. You only get a warning, if the seller says
  so.

## When a payment is pending

`PaymentPendingError` means that a signed payment was sent and no 2xx answer came back. The money may have moved. The same
request stays locked, so a retry cannot pay twice.

1. Take `nonce` and `payment_id` from the error, or from `client.ledger.pending()`, a list of `(payment_id, nonce)`.
2. Wait until the deadline of the signature is over.
3. Look on the chain whether the USDC contract has marked this nonce as used (`authorizationState`).
4. Call `client.resolve(payment_id, moved=...)`: true if the nonce is used, false if not.

With `settlement=ChainCheck({"eip155:8453": "https://your-node.example"})` the package does steps 2 to 4
itself. An entry without a nonce was never sent. After an hour it locks nothing.

## Receipts

`receipt_problem` is empty when the receipt fits. `missing`, `no_seller_key`, `not_bound` (the receipt is good, but does
not name this payment) and `other_resource` (it is good, but names another path of this seller) are errors only with `require_receipt=True`, and then **after** the payment. Every other problem is an
error with the paid answer in `response`.

License: MIT, see `LICENSE`.
