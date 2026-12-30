# Guide

## Order of a call

1. The address is written in its one normal form: lower-case host, no default port, no fragment. That form is sent and
   locked. An address that two programs could read differently is refused (`bad_url`), for example with `..`, spaces or
   characters that need encoding. The host is checked against your lists and has to be on the public internet.
2. The request is sent without a payment. If the seller answers without a 402, that is the result.
3. The cheapest offer that passes every check is taken: scheme, network, USDC contract, decimals, wallet, deadline, cap.
4. The ledger is asked whether this job is still locked or would go over the daily cap. If so, the call ends here, before
   a lookup that could cost something. Then the router is asked whether this seller is safe to pay, with all wallets that
   the seller's 402 names.
5. The seller's public keys are read, before any money moves. `quote()` in Python ends here and never pays.
6. The amount is set aside in the ledger, your wallet signs, and the signed fields are compared with the
   offer. The signature itself is not verified, only its form.
7. The request is sent once more, with the payment. Redirects are never followed.
8. The receipt is checked against the body, the seller, the price, the nonce and the time of the payment.

| Limit | Default | Python `FetchLimits(...)` | Node `limits: { ... }` |
|---|---|---|---|
| time for the request that carries the payment | 120 seconds | `paid_seconds` | `paidMs` |
| time for every other request | 20 seconds | `total_seconds` | `totalMs` |
| size of an answer | 1,000,000 bytes | `max_bytes` | `maxBytes` |
| longest silence within a request | none | `read_seconds` | |

**Set these higher before you buy from a slow seller or buy large files.** A paid answer that comes too late or is too large
ends as a pending payment: the money may be gone, and the answer is lost. The request with the payment never gets less time
than the others. The headers of an answer may have 65,536 bytes. Compressed answers are refused.

A setting or an argument with a wrong name or type stops the call before anything is sent (`malformed_input`), because a
misspelled cap would protect nobody. The headers that this package makes itself are refused too (`unsafe_header`):
`Accept-Encoding`, `Connection`, `Host`, `Content-Length` and the payment headers, among others. Node takes `headers` as a
plain object and `body` as a `Uint8Array`.

A call works with the settings that it finds at its start. A change while it is running counts for the next one.

**Compare the `code` of an error, not its class.** The codes are the same in both languages, the classes are not:

| Python | Node | For example |
|---|---|---|
| `MalformedInputError` | `X402BuyerError` | `malformed_input`, `bad_router`, `ledger_unusable`, `pass_charges_not_accepted` |
| `PaymentRefusedError` | `PaymentRefusedError` | `over_call_cap`, `domain_blocked`, `seller_unsafe`, `lookup_closed`, `request_locked` |
| `UnsafeTargetError` | `FetchFailedError` | `unsafe_target` |
| `FetchFailedError` | `FetchFailedError` | `fetch_failed`, `too_large`, `timeout` |
| `PaymentPendingError` | `PaymentPendingError` | `pending_verification` |
| `ReceiptProblemError` | `ReceiptProblemError` | `issuer_mismatch`, `not_bound` |
| `SignatureRejectedError`, `ReceiptRejectedError` | `X402BuyerError` | `bad_signature`, `payload_mismatch` when you check a saved receipt yourself |

An exception of your own wallet function reaches you as it is. Nothing was sent then, and nothing stays set aside. An answer
of it that does not fit the offer is a `payer_mismatch`, and the error names the wrong field. The rules and a complete
function are in the readme for [Python](../python/README.md#connect-your-wallet) and
[Node](../node/README.md#connect-your-wallet).

## Domain lists

An entry is a plain host name such as `seller.example`, or an IPv4 address. It also covers all names below it, and the
block list wins. One dot at the end and upper case are fine. Anything else is refused (`malformed_input`), because it could
never match: an address with `https://`, a port or a path, `*`, a list in one string, an empty part as in
`.seller.example`. Names with other letters are written as `xn--...`. An IPv6 address cannot be listed.

## Modes

| Python / Node | The router says "not safe" | The router gives no verdict |
|---|---|---|
| `strict` (default) | not paid | not paid |
| `warn` | paid within the caps, with a warning | not paid |
| `auto_route` | the next address in `alternatives` is tried | the next address is tried |

With `fail_closed=False` / `failClosed: false`, a missing verdict becomes a warning in every mode. One case is no missing
verdict: when the router answers 404, 410 or 501, it has closed the door that this client asks, so it checks nobody any
more. Then nothing is paid in any mode (`lookup_closed`). Update this package, or name another door. `auto_route` uses only
addresses that you give, and each one passes the same checks. It stops as soon as a payment has been sent, and a
retry does not pay anyone while that payment is open: the first address and all alternatives are locked together.

Your headers were written for the first address. An alternative at another address only gets `Accept`, `Accept-Language`,
`Content-Type` and `User-Agent`, never a login or an API key.

## The router

The default is `https://apix402data.com`. Two doors are supported:

- `x402pilot` (default): `POST /api/x402pilot` with the mode `gate`. Works without a key.
- `v1_route`: `POST /v1/route` with the capability `preflight_402`, for callers with a key. It costs more.

What a lookup cost at apix402data.com in December 2026:

| Door | Free calls a month | After that, with a prepaid pass |
|---|---|---|
| `x402pilot` | 100 per caller, also without a key | $0.003 |
| `v1_route` | 100 for a pass | $0.012 |

The verdict "not safe" cost nothing at both doors.

This package never signs a payment for a lookup. When the free calls are used up, the router answers 402, which counts
as "no verdict", so a fail-closed client without a prepaid pass stops paying until the next month. An explicit
`safe_to_pay: false` counts as "not safe" with every status, for example 429; `true` counts only with status 200, and only
if the router lists an offer that pays your wallet on your network. The router learns the seller's address without its query
string, the method, the wallet that you would pay and the Solana wallets of the same 402.

**A seller with different EVM wallets for different networks is "not safe".** The router is never told to expect a second EVM
wallet, because a thief who got into the seller's server could add his own beside the real one.

**The router asks the seller itself, and not with your request.** It sends no query string, and a POST with an empty JSON
object as body. So:

- It can see another price than you. That is no reason to refuse: your caps are checked here, against your own offer.
- A seller that names a price only for a right query or body, and answers the router with 400, 415 or 422, gets no verdict
  (`lookup_unavailable`, "the router saw no price"). If the seller's host is in the router's block list, it is still "not
  safe". Without a price the router does not learn the wallet, so nobody has checked that one. If the query is what is missing, and it holds nothing private, set
  `Router(send_query=True)` (Node: `router: { sendQuery: true }`). If it is the body, only `fail_closed=False` helps.
- It knows GET and POST only. For PUT, PATCH and DELETE it is not asked at all, and there is no verdict.
- Sellers that also take a network other than Base, Polygon, Arbitrum or Solana can be "not safe" at apix402data.com, because
  it cannot price every offer there.

**A prepaid pass as router key costs money.** After the free calls the gateway charges the pass for each lookup. That
happens at the gateway, outside the caps and the ledger of this package, so neither the cap per call nor the
daily cap limits it. It also happens when the wallet or the payment fails afterwards, and in `auto_route` once for each
seller that is looked up. A call that is locked or over the daily cap ends before the lookup.

A key does not show whether it is a prepaid pass. So a router key is refused (`pass_charges_not_accepted`) until you set
`accept_pass_charges=True` (Node: `acceptPassCharges: true`), and after that each lookup with a key adds one warning to
`warnings`, on the answer or on the error that ended the call. The guard does not limit what the gateway charges: only the
balance and the policy of the pass do. **So use no key at all while the free calls last, and after that a separate pass
with a small balance, at the door `x402pilot`, not the pass you pay with elsewhere.**

A key that begins with `x402s_`, `x402f_` or `x402k_` is sent as `Authorization: Bearer`, any other key as `X-API-Key`.
A sub-key (`x402k_`) pays for nothing at a router that has the revocation of sub-keys switched off: a key that nobody
can end is a risk for the pass behind it.

## Caps

A cap is a text such as `"0.05"` or a whole number, in Python also a `Decimal`. Up to six decimals count. A float is
refused in both languages (`malformed_input`), because 0.05 is not exactly five cents there.

The caps are for signed payments only. **What a router takes from a prepaid pass is not in them**, and not in
`charged_usd`, `signed_usd` or the ledger either; see [The router](#the-router).

**The same holds for a prepaid pass in the headers that you give to a call.** The seller charges it and asks for no signed
payment, so there is nothing that a cap could stop, no lookup and no receipt check. If the seller says that it charged the
pass (`X-Session-Charged-Usd`), the answer or the error has a warning, also when a signed payment was sent as well. Do not
put a pass into the headers if the caps should hold.

A signed payment counts from the moment it is set aside, and for 24 hours after that. This includes answers that the
seller calls free: the seller still has a valid signature until its deadline. An open payment counts until it is resolved,
or until 24 hours after its deadline: whatever it moved, it moved before that.

**The ledger is a file**, so that the caps and locks hold over a restart and over several processes: `.x402-buyer/ledger.db`
in your home folder, or the file in the environment variable `X402_BUYER_LEDGER`, or the one that you give to `Ledger(...)`.
Python and Node use the same one. Only you can read it. It is refused (`ledger_unusable`) if it is a link, belongs to
somebody else, is damaged, or if others can write to its folder. The package then stops and does not go on without it.
`Ledger(":memory:")` keeps nothing and is for tests.

## When a payment is pending

`PaymentPendingError` means that a signed payment was sent and no 2xx answer came back. The money may have moved. The same
request (method, address and body) is locked, so a retry cannot pay twice. `answer` on the error has the status, the
headers and the body that did arrive, if any.

1. Take `nonce` from the error or from the ledger's list of pending payments.
2. Wait until the deadline of the signature is over.
3. Look on the chain whether the USDC contract has marked this nonce as used (`authorizationState`).
4. Call `client.resolve(payment_id, moved=...)` in Python or `ledger.resolve(paymentId, moved)` in Node, with exactly true
   or false. If you gave no ledger in Node, the one in use is `sharedLedger()`.

**Or let the package look.** Give it an RPC node of your own, and it does steps 2 to 4:

- Python: `X402Client(..., settlement=ChainCheck({"eip155:8453": "https://your-node.example"}))`
- Node: `settlement: chainCheck({ "eip155:8453": "https://your-node.example" })`

It asks when an old open payment locks a request or fills the cap, and with `client.reconcile()` in Python or
`ledger.reconcile(check, seconds)` in Node. It waits ten minutes after the deadline, and believes a node only when its last
block is newer than the deadline. A used nonce settles the payment, an unused one frees it, and without a clear answer
nothing changes. The node learns your wallet address. None is set by default. A function of your own works too.

The list can also show an entry without a nonce. Its wallet has not answered yet, or the process ended before it did, and
nothing was sent. After an hour it locks nothing and counts for nothing. If its wallet answers later than that, the payment
is stopped with `reservation_lost`. A settled payment cannot be resolved again.

## Pinned keys

A receipt is checked with the keys that the seller publishes. Whoever takes over the seller's server can publish others. If
you know the right ones, pin them:

- Python: `SpendPolicy(pinned_keys={"https://seller.example": KeyPin(("<x of the key>",), until=...)})`
- Node: `pinnedKeys: { "https://seller.example": { keys: ["<x of the key>"], until: new Date(...) } }`

Then this seller is paid only while it publishes one of them (`seller_key_changed`), and only until the time that you named
(`key_pin_expired`). Pin two keys while a seller changes its key. A published key with an `exp` that is over, or an `nbf`
that has not come, is not used either.

## Receipts

| `receipt_problem` / `receiptProblem` | Meaning | Raised as an error |
|---|---|---|
| none | the receipt fits | no |
| `missing`, `no_seller_key` | the seller has no receipts, or no published key | only if you require receipts |
| `not_bound` | the receipt is good but does not name your nonce, so it could belong to another payment | only if you require receipts |
| `other_resource` | the receipt fits the answer, the price and the seller, but names another path of the seller. There is a warning, which also says when the receipt does not name your nonce | only if you require receipts |
| `receipt_unreadable` | the check itself failed. The call is paid, and the answer is in `response` | always |
| anything else | the receipt is wrong, for example `signed_before_payment` | always, with the paid answer in `response` |

A $0 receipt lowers the charged amount only when it names your nonce.

**Not every seller names the nonce, or the path that you called.** A good receipt without the nonce ends as `not_bound`, and
one with another path as `other_resource`. With `require_receipt=True` (Node: `requireReceipt: true`) such a call raises an
error **after** the payment, with the paid answer in `response`. Require receipts only from sellers whose receipts you have
seen.

The receipts of apix402data.com name both since 2026-12-28 (UTC), also those of its `POST /v1/route`. Older ones have
no nonce, and the older ones of `POST /v1/route` name the tool behind that door.

The keys come from the seller itself. So a receipt shows that the seller stands by its answer, not that the answer is true.

## Telemetry

Off by default. If you turn it on you have to pass your own function, which gets the outcome, the amount and the duration.
Apart from the lookup at [the router](#the-router) it sends nothing to a third party. A public collection address does not exist.
