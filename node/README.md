> Version 0.1.0. `npm install @apix402data/x402-buyer` (Node 22.18 or newer)

# x402 buyer for Node

Buyer side of x402 version 2: price caps, seller checks, and offline checks of signed receipts. It never holds a private
key. You give it a function that signs.

## Connect your wallet

This package never sees your private key. You give it a function, here `myWallet`, that signs one payment. This one is
complete and uses the package `viem` (`npm install viem`):

```ts
import { randomBytes } from "node:crypto";
import { privateKeyToAccount } from "viem/accounts";
import type { Payer } from "@apix402data/x402-buyer";

const account = privateKeyToAccount(process.env["BUYER_PRIVATE_KEY"] as `0x${string}`);
const types = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

const myWallet: Payer = async (terms) => {
  const message = {
    from: account.address,
    to: terms.payTo as `0x${string}`,
    value: BigInt(terms.amountMicro),
    validAfter: 0n,
    validBefore: BigInt(Math.floor(Date.now() / 1000) + terms.timeoutSeconds),
    nonce: `0x${randomBytes(32).toString("hex")}` as const,
  };
  const domain = {
    name: "USD Coin", // what USDC calls itself on Base, Polygon and Arbitrum
    version: "2",
    chainId: Number(terms.network.split(":")[1]),
    verifyingContract: terms.asset as `0x${string}`,
  };
  const signature = await account.signTypedData({ domain, types, primaryType: "TransferWithAuthorization", message });
  const authorization = Object.fromEntries(Object.entries(message).map(([name, value]) => [name, String(value)]));
  const payment = { x402Version: 2, accepted: terms.raw, payload: { signature, authorization } };
  return Buffer.from(JSON.stringify(payment)).toString("base64");
};
```

1. Make a new wallet for this and nothing else, and put only as much USDC into it as you can lose. It needs USDC on the
   network that the seller takes: Base, Polygon or Arbitrum. It needs no ETH, because the seller sends the payment.
2. Put its private key into the environment variable `BUYER_PRIVATE_KEY`, never into your code.
3. Pass `myWallet` as `payer`, as in the example below.

If you write your own function, these are the rules. An answer that breaks one is refused before anything is sent
(`payer_mismatch`), and the error names the field.

| Field | Has to be |
|---|---|
| the whole text | standard base64 (not the URL form) of one JSON object |
| `x402Version` | the number `2` |
| `accepted` | `terms.raw`, unchanged. Fields that say nothing about the payment, such as `description`, may be missing |
| `payload.signature` | `0x` and the signature in hex, at least 64 bytes |
| `payload.authorization.from` | the address of your wallet |
| `payload.authorization.to` | `terms.payTo` |
| `payload.authorization.value` | `terms.amountMicro` as text: `"10000"`, not `10000`. It is in millionths of a dollar |
| `payload.authorization.validAfter` | a time that is over, `"0"` is fine |
| `payload.authorization.validBefore` | seconds since 1970: later than now, and at most `terms.timeoutSeconds` and 60 seconds from now |
| `payload.authorization.nonce` | `0x` and 32 new random bytes in hex, for each payment |

The payment that the official `x402` library makes for `terms.raw` keeps these rules too.

## Pay a seller

```ts
import { Ledger, x402Fetch } from "@apix402data/x402-buyer";

const ledger = new Ledger("x402-ledger.db"); // without this line: a file in your home folder
const options = { payer: myWallet, maxPerCallUsd: "0.02", maxDailyUsd: "1.00", ledger };
const answer = await x402Fetch("https://seller.example/weather", {}, options);
console.log(answer.body.toString(), answer.chargedUsd, answer.receipt, answer.warnings);
```

Every option is checked: a wrong name or type stops the call before anything is sent. Caps are text or whole numbers,
never floats. Compare the `code` of an error, not its class.

## Slow sellers

The request that carries the payment may take 120 seconds, all others 20 seconds. An answer that comes later is paid and
lost, so give a slow seller more: `limits: { paidMs: 300_000 }`.

## Look before you pay

This package has no command. The Python package has one that looks at a seller and never pays:
`x402-buyer --verify https://seller.example/weather --max-usd 0.02`.

## The lookup before paying

Before a purchase the package asks a router, by default `apix402data.com`, whether the seller is safe to pay. The router
learns the seller's address without its query string, the method, the wallet that you would pay and the Solana wallets
of the same 402. Without a key, 100 lookups a month were free there in December 2026. After that there is no verdict,
and a fail-closed client stops paying until the next month. More: [The router](https://github.com/CoachyBit/x402-buyer-plugin/blob/main/docs/guide.md#the-router).

## What the caps do not cover

They cover payments that your wallet signs, and nothing else.

- A prepaid pass as router key is charged by the router for each lookup after its free calls. So a key needs
  `acceptPassCharges: true`, and each such lookup adds a warning. Use a separate pass with a small balance.
- A prepaid pass in the headers that you give to a call is charged by the seller. You only get a warning, if the seller says
  so.

## When a payment is pending

`PaymentPendingError` means that a signed payment was sent and no 2xx answer came back. The money may have moved. The same
request stays locked, so a retry cannot pay twice.

1. Take `nonce` and `paymentId` from the error, or `nonce` and `id` from an entry of `ledger.pending()`.
2. Wait until the deadline of the signature is over.
3. Look on the chain whether the USDC contract has marked this nonce as used (`authorizationState`).
4. Call `ledger.resolve(paymentId, moved)`: true if the nonce is used, false if not.

With `settlement: chainCheck({ "eip155:8453": "https://your-node.example" })` the package does steps 2 to 4
itself. An entry without a nonce was never sent. After an hour it locks nothing.

## Receipts

`receiptProblem` is empty when the receipt fits. `missing`, `no_seller_key`, `not_bound` (the receipt is good, but does
not name this payment) and `other_resource` (it is good, but names another path of this seller) are errors only with `requireReceipt: true`, and then **after** the payment. Every other problem is an
error with the paid answer in `response`.

License: MIT, see `LICENSE`.
