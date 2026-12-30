> Version 0.1.0, the first public one. Until 1.0 the interfaces may still change.
>
> - Node 22.18 or newer: `npm install @apix402data/x402-buyer`
> - Python 3.11 or newer, from GitHub: `pip install "x402-buyer @ git+https://github.com/CoachyBit/x402-buyer-plugin@v0.1.0#subdirectory=python"`

# x402 buyer plugin

A fetch that can pay x402 version 2 sellers, and stops when something does not add up:

- **Before paying:** caps per call and per 24 hours, domain lists, a fixed list of USDC contracts, the receiving wallet,
  a short deadline, and a lookup at a router that knows bad sellers. The caps do not cover what a router charges a
  prepaid pass; see [Limits](#limits-of-this-version).
- **While paying:** your wallet signs, and the client compares what was signed with the offer: amount, wallets, nonce and
  deadline. While a payment is open, the same request is not paid again, at this seller or at an alternative one.
- **After paying:** the seller's signed receipt (`X-x402-Proof`) is checked offline against the exact bytes you got.

It never holds a private key. You give it a function that signs. **Start there:** a complete wallet function is in the
readme for [Python](python/README.md#connect-your-wallet) and for [Node](node/README.md#connect-your-wallet).

## Python (3.11+)

```python
from pathlib import Path
from x402_buyer import Ledger, SpendPolicy, X402Client

client = X402Client(
    my_wallet,  # your wallet function, see above
    SpendPolicy(max_per_call_usd="0.02", max_daily_usd="1.00"),
    ledger=Ledger(Path("x402-ledger.db")),
)
answer = client.get("https://seller.example/weather")
print(answer.body, answer.charged_usd, answer.receipt)
```

## Node (22.18+)

```ts
import { Ledger, x402Fetch } from "@apix402data/x402-buyer";

const options = { payer: myWallet, maxPerCallUsd: "0.02", maxDailyUsd: "1.00", ledger: new Ledger("x402-ledger.db") };
const answer = await x402Fetch("https://seller.example/weather", {}, options);
```

## Limits of this version

- It pays USDC on Base, Polygon and Arbitrum with EIP-3009. It does not pay on test networks such as Base Sepolia. It
  never pays on Solana or with other schemes, because the client cannot read back what was signed there. A seller that
  takes Solana too is fine: it is paid on one of the three.
- The caps cover payments that your wallet signs, and nothing else. A prepaid pass used as router key is charged by the
  router, outside the caps, so a router key needs `accept_pass_charges=True` (Node: `acceptPassCharges: true`). See
  [The router](docs/guide.md#the-router). A prepaid pass in the headers that you give to a call is charged by the seller,
  outside the caps too. That is only told in a warning.
- It does not verify the wallet's signature. It only makes sure that there is one.
- It does not look at the chain. After a payment without an answer you have to do that yourself; see
  [When a payment is pending](docs/guide.md#when-a-payment-is-pending).

More: [guide](docs/guide.md), [command line](cli/README.md), [conformance vectors](docs/examples/README.md).

## Checks

Once: `(cd python && pip install -e ".[dev]")` and `(cd node && npm ci)`. Then:

```sh
(cd python && pytest && mypy --strict src tests && ruff check . && ruff format --check .)
(cd node && npm run typecheck && npm test)
```

License: MIT.
