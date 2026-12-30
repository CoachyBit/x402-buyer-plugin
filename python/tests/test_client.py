from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterator, Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from helpers import BASE, BODY, WALLET, Json, Net, Wallet, make_client, offer, running

import x402_buyer as x
from x402_buyer.address import read_address


@pytest.fixture
def net() -> Iterator[Net]:
    with running(Net()) as started:
        yield started


@pytest.fixture
def wallet() -> Wallet:
    return Wallet()


def refused(client: x.X402Client, net: Net, code: str, **options: Any) -> None:
    with pytest.raises(x.X402BuyerError) as caught:
        client.request("GET", net.base + "/data", **options)
    assert caught.value.code == code
    assert net.paid == []


def test_a_good_call(net: Net, wallet: Wallet) -> None:
    client = make_client(net, wallet)
    got = client.get(net.base + "/data?token=private")
    assert (got.status, got.body, got.signed_usd, got.charged_usd) == (200, BODY, Decimal("0.01"), Decimal("0.01"))
    assert got.receipt is not None and got.receipt_problem is None and got.warnings == ()
    assert net.questions == [
        {
            "mode": "gate",
            "params": {
                "action": "guard",
                "url": net.base + "/data",
                "method": "GET",
                "max_acceptable_usd": 1000,
                "expected_pay_to": WALLET.lower(),
            },
        }
    ], "the query string stays private"
    assert (wallet.calls, len(net.paid), client.ledger.pending()) == (1, 1, [])


def test_the_other_door_and_its_key(net: Net, wallet: Wallet) -> None:
    net.router_answer = {"safe_to_pay": True}
    router = x.Router(net.base, x.LookupDoor.V1_ROUTE, "secret-key", accept_pass_charges=True)
    assert make_client(net, wallet, router=router).get(net.base + "/data").charged_usd
    assert net.questions[0]["capability"] == "preflight_402" and net.router_headers == [
        {"key": "secret-key", "auth": None}
    ]
    assert "secret-key" not in repr(router) and "secret-key" not in repr(make_client(net, wallet, router=router))


@pytest.mark.parametrize("key", ["x402s_0123", "x402f_0123", "x402k_0123"])
def test_a_key_of_the_default_router_is_a_bearer_login(net: Net, wallet: Wallet, key: str) -> None:
    router = x.Router(net.base, api_key=key, accept_pass_charges=True)
    make_client(net, wallet, router=router).get(net.base + "/data")
    assert net.router_headers == [{"key": None, "auth": f"Bearer {key}"}], "a sub-key works in no other header"
    assert net.seen == [("/data", None)] * 2, "the seller never sees the key of the router"


def test_a_free_answer_is_not_paid(net: Net, wallet: Wallet) -> None:
    got = make_client(net, wallet).get(net.base + "/free")
    assert (got.body, got.signed_usd, wallet.calls) == (b"free", Decimal(0), 0) and not net.questions


BAD_OFFERS: list[tuple[Json, str]] = [
    ({"asset": "0x" + "ab" * 20}, "asset_mismatch"),
    ({"asset": x.USDC["eip155:137"]}, "asset_mismatch"),
    ({"asset": None}, "asset_mismatch"),
    ({"network": "eip155:1"}, "network_not_supported"),
    ({"network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"}, "network_not_supported"),
    ({"scheme": "upto"}, "network_not_supported"),
    ({"extra": {"decimals": 18}}, "decimals_mismatch"),
    ({"decimals": "6"}, "decimals_mismatch"),
    ({"payTo": "0x123"}, "bad_terms"),
    ({"payTo": "0x" + "0" * 40}, "bad_terms"),
    ({"amount": "50001"}, "over_call_cap"),
    ({"amount": "0"}, "bad_terms"),
    ({"amount": "-1"}, "bad_terms"),
    ({"amount": "1e4"}, "bad_terms"),
    ({"amount": 10000}, "bad_terms"),
    ({"maxTimeoutSeconds": 301}, "deadline_too_long"),
    ({"maxTimeoutSeconds": None}, "bad_terms"),
]


@pytest.mark.parametrize(("change", "code"), BAD_OFFERS)
def test_bad_offers_are_not_signed(net: Net, wallet: Wallet, change: Json, code: str) -> None:
    net.offers = [offer(**change)]
    refused(make_client(net, wallet), net, code)
    assert wallet.calls == 0


def test_the_cheapest_good_offer_is_taken(net: Net, wallet: Wallet) -> None:
    net.offers = [offer(asset="0x00", amount="1"), offer(amount="20000"), offer(network="eip155:137", amount="5")]
    net.offers[2]["asset"] = x.USDC["eip155:137"]
    assert make_client(net, wallet, networks=(BASE,)).get(net.base + "/data").signed_usd == Decimal("0.02")


@pytest.mark.parametrize("offers", [[], [{}] * 33, "x", [1], None])
def test_a_402_without_usable_offers(net: Net, wallet: Wallet, offers: Any) -> None:
    net.offers = offers
    refused(make_client(net, wallet), net, "bad_terms")


def test_pinned_wallet_and_networks(net: Net, wallet: Wallet) -> None:
    refused(make_client(net, wallet), net, "payee_mismatch", pay_to="0x" + "ee" * 20)
    refused(make_client(net, wallet, networks=("eip155:137",)), net, "network_not_allowed")
    assert make_client(net, wallet).get(net.base + "/data", pay_to=WALLET.upper().replace("0X", "0x")).charged_usd


def test_domain_lists(net: Net, wallet: Wallet) -> None:
    refused(make_client(net, wallet, block_domains=("127.0.0.1",), allow_domains=("127.0.0.1",)), net, "domain_blocked")
    refused(make_client(net, wallet, allow_domains=("seller.example",)), net, "domain_not_allowed")
    policy = x.SpendPolicy(allow_domains=("Seller.Example.",), block_domains=("bad.seller.example",))
    policy.check_host("api.seller.example")
    for host in ("evilseller.example", "seller.example.evil.test", "x.bad.seller.example", "BAD.seller.example."):
        with pytest.raises(x.PaymentRefusedError):
            policy.check_host(host)
    for entry in ("https://a.example", "*.example", "", "b\u00fccher.example"):
        with pytest.raises(x.MalformedInputError):
            x.SpendPolicy(allow_domains=(entry,))


def test_router_says_unsafe(net: Net, wallet: Wallet) -> None:
    net.unsafe_paths = ("/data",)
    refused(make_client(net, wallet), net, "seller_unsafe")
    got = make_client(net, wallet, mode="warn").get(net.base + "/data")
    assert got.charged_usd and len(got.warnings) == 1
    net.offers = [offer(amount="50001")]
    net.paid.clear()
    refused(make_client(net, wallet, mode="warn"), net, "over_call_cap")


@pytest.mark.parametrize(
    ("status", "answer"),
    [
        (402, {}),
        (500, {}),
        (302, {}),
        (200, []),
        (200, {}),
        (200, {"data": {"safe_to_pay": "true"}}),
        (200, "x"),
        (429, {"safe_to_pay": True}),
        (200, {"safe_to_pay": None, "data": {"safe_to_pay": True}}),
    ],
)
def test_router_without_a_verdict(net: Net, wallet: Wallet, status: int, answer: object) -> None:
    net.router_status, net.router_answer = status, answer
    refused(make_client(net, wallet), net, "lookup_unavailable")
    refused(make_client(net, wallet, mode="warn"), net, "lookup_unavailable")
    assert make_client(net, wallet, fail_closed=False).get(net.base + "/data").warnings
    assert len(net.questions) == 3, "no second question, and no payment for one"


@pytest.mark.parametrize("status", [200, 402, 429, 500])
def test_an_explicit_no_counts_with_every_status(net: Net, wallet: Wallet, status: int) -> None:
    net.router_status = status
    for answer in (
        {"safe_to_pay": False},
        {"data": {"safe_to_pay": False}},
        {"safe_to_pay": True, "data": {"safe_to_pay": False}},
    ):
        net.router_answer = answer
        refused(make_client(net, wallet, fail_closed=False), net, "seller_unsafe")


def test_router_that_is_not_there(net: Net, wallet: Wallet) -> None:
    refused(make_client(net, wallet, router=x.Router("http://127.0.0.1:1")), net, "lookup_unavailable")


def test_router_needs_https() -> None:
    with pytest.raises(x.MalformedInputError):
        x.X402Client(Wallet(), router=x.Router("http://router.example", api_key="k", accept_pass_charges=True))


def test_a_router_key_needs_an_explicit_yes_to_charges_outside_the_caps(net: Net, wallet: Wallet) -> None:
    for answer in (False, None, 1, "yes"):
        with pytest.raises(x.MalformedInputError) as caught:
            x.Router(net.base, api_key="k", accept_pass_charges=answer)  # type: ignore[arg-type]
        assert caught.value.code == "pass_charges_not_accepted"
    assert net.questions == [] and wallet.calls == 0


@pytest.mark.parametrize("mode", list(x.Mode))
def test_every_lookup_with_a_key_warns_about_the_pass(net: Net, wallet: Wallet, mode: x.Mode) -> None:
    client = make_client(net, wallet, mode=mode, router=x.Router(net.base, api_key="k", accept_pass_charges=True))
    got = client.get(net.base + "/data")
    assert [w for w in got.warnings if "prepaid pass" in w and "outside your caps" in w] == list(got.warnings)
    assert len(got.warnings) == 1
    quote = client.quote("GET", net.base + "/data")
    assert quote is not None and quote.warnings == got.warnings
    assert client.get(net.base + "/free").warnings == (), "nothing was looked up"
    assert make_client(net, wallet).get(net.base + "/other").warnings == (), "no key, no pass"


@pytest.mark.parametrize("key", ["", " ", "a b", "a\r\nX-Evil: 1", "k\n", "caf\u00e9", "k" * 513, 5, b"k"])
def test_a_router_key_that_is_not_one_word_is_refused(key: Any) -> None:
    with pytest.raises(x.MalformedInputError) as caught:
        x.Router("https://router.example", api_key=key, accept_pass_charges=True)
    assert caught.value.code == "bad_router"


@pytest.mark.parametrize("door", ["v2", "", "GATE402", None])
def test_an_unknown_door_is_refused_and_not_replaced(door: Any) -> None:
    with pytest.raises(x.MalformedInputError):
        x.Router("https://router.example", door)
    assert x.Router("https://router.example", "v1_route").door is x.LookupDoor.V1_ROUTE  # type: ignore[arg-type]


def test_auto_route(net: Net, wallet: Wallet) -> None:
    net.unsafe_paths = ("/data", "/two")
    others = [net.base + "/two", net.base + "/three", net.base + "/four"]
    got = make_client(net, wallet, mode="auto_route").get(net.base + "/data", alternatives=others)
    assert got.url == others[1] and got.warnings == ("alternative seller used",) and len(net.paid) == 1
    net.paid.clear()
    refused(make_client(net, wallet, mode="auto_route"), net, "seller_unsafe", alternatives=others[:1])
    refused(make_client(net, wallet), net, "seller_unsafe", alternatives=others)


def test_auto_route_stops_when_money_may_have_moved(net: Net, wallet: Wallet) -> None:
    net.status = 500
    with pytest.raises(x.PaymentPendingError):
        make_client(net, wallet, mode="auto_route").get(net.base + "/a", alternatives=[net.base + "/b"])
    assert len(net.paid) == 1


def test_a_retry_never_pays_a_second_seller(net: Net, wallet: Wallet) -> None:
    """The first seller took the money and failed. The same job may not be paid again anywhere."""
    net.status = 500
    client = make_client(net, wallet, mode="auto_route")
    others = [net.base + "/b", net.base + "/c"]
    with pytest.raises(x.PaymentPendingError) as caught:
        client.get(net.base + "/a", alternatives=others)
    net.status = 200
    for first, rest in (
        ("/a", others),
        ("/b", [net.base + "/a"]),
        ("/d", [net.base + "/a"]),
        ("/c", [net.base + "/a#x"]),
    ):
        with pytest.raises(x.PaymentRefusedError) as again:
            client.get(net.base + first, alternatives=rest)
        assert again.value.code == "request_locked"
    net.unsafe_paths = ("/a",)
    with pytest.raises(x.PaymentRefusedError):
        client.get(net.base + "/a", alternatives=others)
    assert len(net.paid) == 1
    client.resolve(caught.value.payment_id, moved=False)
    assert client.get(net.base + "/a", alternatives=others).url == others[0]


def test_parallel_copies_of_one_job_pay_one_seller(net: Net, wallet: Wallet) -> None:
    net.delay = 0.1
    client = make_client(net, wallet, mode="auto_route")
    results: list[str] = []
    ready = threading.Barrier(4)

    def call() -> None:
        ready.wait()
        try:
            client.get(net.base + "/a", alternatives=[net.base + "/b"])
            results.append("paid")
        except x.X402BuyerError as exc:
            results.append(exc.code)

    threads = [threading.Thread(target=call) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == ["paid", "request_locked", "request_locked", "request_locked"]
    assert len(net.paid) == 1 and all(path != "/b" for path, _ in net.seen)


def test_private_headers_stay_with_the_first_seller(net: Net, wallet: Wallet) -> None:
    net.unsafe_paths = ("/a",)
    with running(Net()) as other:
        client = make_client(net, wallet, mode="auto_route")
        private = {"Authorization": "Bearer for-a", "X-Api-Key": "k", "Accept": "text/plain"}
        got = client.request("GET", net.base + "/a", headers=private, alternatives=[other.base + "/b"])
        assert got.charged_usd and {login for _, login in other.seen} == {None}
        client.request("GET", net.base + "/a", headers=private, alternatives=[net.base + "/b"])
    assert ("/b", "Bearer for-a") in net.seen, "the same address gets them"


@pytest.mark.parametrize("spelling", ["{}/data#x", "{}/data?", "{}/d%61ta"])
def test_another_spelling_is_the_same_request(net: Net, wallet: Wallet, spelling: str) -> None:
    net.status = 500
    client = make_client(net, wallet)
    for url in (net.base + "/data", spelling.format(net.base), net.base.replace("http", "HTTP") + "/data"):
        with pytest.raises(x.X402BuyerError):
            client.get(url)
    assert len(net.paid) == 1


@pytest.mark.parametrize("signature", [None, "", "0x", "0x00", "0x" + "5" * 131, "zz" * 65, 5])
def test_a_wallet_that_returns_no_signature(net: Net, signature: object) -> None:
    refused(make_client(net, Wallet(signature=signature)), net, "payer_mismatch")


def test_a_reservation_that_is_gone_stops_the_payment(net: Net) -> None:
    """Somebody frees the entry while the wallet is still asking its owner."""
    client = make_client(net, Wallet())
    signer = client.payer

    def slow(terms: x.PaymentTerms, /) -> str:
        ((payment_id, nonce),) = client.ledger.pending()
        assert nonce is None
        client.resolve(payment_id, moved=False)
        return signer(terms)

    client.payer = slow
    refused(client, net, "reservation_lost")


WRONG_SIGNATURES: list[Json] = [
    {"to": "0x" + "ee" * 20},
    {"value": "10001"},
    {"value": 10000},
    {"nonce": "0x12"},
    {"nonce": None},
    {"validBefore": "0"},
    {"validBefore": str(2**40)},
    {"validBefore": str(int(time.time()) + 60 + 120)},
    {"from": None},
    {"from": "0x12"},
    {"validBefore": "soon"},
]


@pytest.mark.parametrize("change", WRONG_SIGNATURES)
def test_a_wallet_that_signs_something_else(net: Net, change: Json) -> None:
    client = make_client(net, Wallet(change=change))
    refused(client, net, "payer_mismatch")
    assert client.ledger.spent_micro(now=time.time()) == 0


def test_a_wallet_that_answers_another_offer_or_fails(net: Net) -> None:
    refused(make_client(net, Wallet(accepted=offer(amount="9"))), net, "payer_mismatch")

    def garbage(_terms: x.PaymentTerms, /) -> str:
        return "%%%"

    def broken(_terms: x.PaymentTerms, /) -> str:
        raise RuntimeError("locked")

    limits = x.FetchLimits(allow_local=True)
    refused(x.X402Client(garbage, router=x.Router(net.base), limits=limits), net, "payer_mismatch")
    client = x.X402Client(broken, router=x.Router(net.base), limits=limits)
    with pytest.raises(RuntimeError):
        client.get(net.base + "/data")
    assert client.ledger.pending() == [] and net.paid == []


def test_a_nonce_is_used_once(net: Net) -> None:
    client = make_client(net, Wallet(change={"nonce": "0x" + "aa" * 32}))
    client.get(net.base + "/one")
    with pytest.raises(x.PaymentRefusedError) as caught:
        client.get(net.base + "/two")
    assert caught.value.code == "nonce_reused" and len(net.paid) == 1


def test_daily_cap(net: Net, wallet: Wallet) -> None:
    clock = [time.time()]
    client = make_client(net, wallet, max_daily_usd=Decimal("0.025"), now=lambda: clock[0])
    for path in ("/1", "/2"):
        client.get(net.base + path)
    with pytest.raises(x.PaymentRefusedError) as caught:
        client.get(net.base + "/3")
    assert caught.value.code == "over_daily_cap" and len(net.paid) == 2
    assert client.ledger.spent_micro(now=clock[0] + 86_401) == 0


def test_daily_cap_with_many_threads(net: Net, wallet: Wallet) -> None:
    client = make_client(net, wallet, max_daily_usd=Decimal("0.03"))
    results: list[str] = []

    def call(number: int) -> None:
        try:
            client.get(f"{net.base}/{number}")
            results.append("paid")
        except x.X402BuyerError as exc:
            results.append(exc.code)

    threads = [threading.Thread(target=call, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == ["over_daily_cap"] * 5 + ["paid"] * 3 and len(net.paid) == 3


def test_an_open_payment_counts_until_a_day_after_its_deadline(net: Net, wallet: Wallet) -> None:
    net.status = 500
    client = make_client(net, wallet)
    with pytest.raises(x.PaymentPendingError):
        client.get(net.base + "/data")
    assert client.ledger.spent_micro(now=time.time() + 86_400 + 30) == 10_000, "it could move money for 60 seconds"
    assert client.ledger.spent_micro(now=time.time() + 86_400 + 90) == 0
    assert len(client.ledger.pending()) == 1, "nobody has said yet what became of it"


def test_a_settled_payment_cannot_be_freed(net: Net, wallet: Wallet) -> None:
    client = make_client(net, wallet)
    payment_id = client.get(net.base + "/data").payment_id
    assert payment_id is not None
    for moved in (True, False):
        with pytest.raises(x.MalformedInputError):
            client.resolve(payment_id, moved=moved)
    assert client.ledger.spent_micro(now=time.time()) == 10_000


def test_a_failed_commit_does_not_block_the_ledger(tmp_path: Path) -> None:
    ledger = x.Ledger(tmp_path / "ledger.db")
    ledger._db.execute("PRAGMA busy_timeout = 50")
    reader = sqlite3.connect(tmp_path / "ledger.db", isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT * FROM payments").fetchall()
    with pytest.raises(sqlite3.OperationalError):
        ledger.reserve("r", 1, 10, now=0)
    reader.close()
    assert ledger.reserve("r", 1, 10, now=0)
    ledger.close()


def test_clients_share_one_ledger_unless_told_otherwise() -> None:
    first, second = x.X402Client(Wallet()), x.X402Client(Wallet())
    assert first.ledger is second.ledger


def test_the_answer_of_an_open_payment_is_kept(net: Net, wallet: Wallet) -> None:
    net.status, net.body = 502, b"tx 0x11"
    events: list[Mapping[str, object]] = []
    client = make_client(net, wallet, telemetry=events.append, report_telemetry=True)
    with pytest.raises(x.PaymentPendingError) as caught:
        client.get(net.base + "/data")
    answer = caught.value.answer
    assert answer is not None and (answer.status, answer.body) == (502, b"tx 0x11")
    assert events[0]["signed_usd"] == "0.010000" and events[0]["outcome"] == "pending_verification"
    net.status, net.body = 200, b"x" * 3_000
    client.limits = x.FetchLimits(allow_local=True, max_bytes=2_000)
    with pytest.raises(x.PaymentPendingError) as caught:
        client.get(net.base + "/large")
    answer = caught.value.answer
    assert answer is not None and answer.status == 200 and "x-x402-proof" in answer.headers
    assert answer.body == b"x" * 2_001


def test_a_receipt_that_is_not_bound_to_this_payment(net: Net, wallet: Wallet) -> None:
    net.claims = lambda c: c["proof_of_payment"].pop("payment_identifier")
    got = make_client(net, wallet).get(net.base + "/data")
    assert got.receipt_problem == "not_bound" and got.receipt is not None and got.charged_usd == Decimal("0.01")
    with pytest.raises(x.ReceiptProblemError) as caught:
        make_client(net, wallet, require_receipt=True).get(net.base + "/data")
    assert caught.value.code == "not_bound"
    net.refund_reason = "empty_result"
    assert make_client(net, wallet).get(net.base + "/data").charged_usd == Decimal("0.01"), "a loose $0 proves nothing"


@pytest.mark.parametrize(("shift", "code"), [(-3600, "signed_before_payment"), (3600, "from_the_future")])
def test_a_receipt_from_another_time(net: Net, wallet: Wallet, shift: int, code: str) -> None:
    net.claims = lambda c: c.update(iat=c["iat"] + shift)
    with pytest.raises(x.ReceiptProblemError) as caught:
        make_client(net, wallet).get(net.base + "/data")
    assert caught.value.code == code


@pytest.mark.parametrize("status", [302, 400, 402, 409, 500, 502])
def test_a_payment_without_an_answer_locks_the_request(net: Net, wallet: Wallet, status: int) -> None:
    net.status = status
    client = make_client(net, wallet)
    with pytest.raises(x.PaymentPendingError) as caught:
        client.get(net.base + "/data")
    assert client.ledger.pending() == [(caught.value.payment_id, caught.value.nonce)]
    net.status = 200
    with pytest.raises(x.PaymentRefusedError) as again:
        client.get(net.base + "/data")
    assert again.value.code == "request_locked" and len(net.paid) == 1
    assert client.get(net.base + "/other").charged_usd, "other requests go on"
    client.resolve(caught.value.payment_id, moved=False)
    assert client.get(net.base + "/data").charged_usd
    with pytest.raises(x.MalformedInputError):
        client.resolve("nothing", moved=True)


def test_a_timeout_locks_across_restarts(net: Net, wallet: Wallet, tmp_path: Path) -> None:
    net.delay = 0.6
    file = tmp_path / "ledger.db"
    client = make_client(net, wallet, ledger=x.Ledger(file))
    with pytest.raises(x.PaymentPendingError) as caught:
        client.get(net.base + "/data")
    client.ledger.close()
    net.delay = 0
    second = make_client(net, wallet, ledger=x.Ledger(file))
    with pytest.raises(x.PaymentRefusedError):
        second.get(net.base + "/data")
    second.resolve(caught.value.payment_id, moved=True)
    assert second.get(net.base + "/data").charged_usd
    assert second.ledger.spent_micro(now=time.time()) == 20_000
    second.ledger.close()


@pytest.mark.parametrize("reason", [r.value for r in x.RefundReason])
def test_a_free_skip(net: Net, wallet: Wallet, reason: str) -> None:
    net.refund_reason = reason
    client = make_client(net, wallet)
    got = client.get(net.base + "/data")
    assert got.receipt is not None and got.receipt.refund_reason == reason
    assert (got.charged_usd, got.signed_usd) == (Decimal(0), Decimal("0.01"))
    assert client.ledger.spent_micro(now=time.time()) == 10_000, "the seller still holds a valid signature"


CLAIMS: list[tuple[str, str, object, str]] = [
    ("proof_of_payment", "amount_atomic", "9999", "amount_atomic_mismatch"),
    ("proof_of_payment", "chain", "eip155:1", "chain_mismatch"),
    ("proof_of_payment", "asset", "0x00", "asset_mismatch"),
    ("proof_of_payment", "payment_identifier", "0x" + "00" * 32, "payment_identifier_mismatch"),
    ("proof_of_sale", "refund_reason", "because", "bad_claim"),
    ("proof_of_data", "payload_sha256", "00" * 32, "payload_mismatch"),
]


@pytest.mark.parametrize(("part", "name", "value", "code"), CLAIMS)
def test_a_wrong_receipt(net: Net, wallet: Wallet, part: str, name: str, value: object, code: str) -> None:
    net.claims = lambda claims: claims[part].update({name: value})
    with pytest.raises(x.ReceiptProblemError) as caught:
        make_client(net, wallet).get(net.base + "/data")
    assert caught.value.code == code and caught.value.response.body == BODY
    assert caught.value.response.charged_usd == Decimal("0.01")


def test_receipt_for_another_seller_and_changed_body(net: Net, wallet: Wallet) -> None:
    net.claims = lambda claims: claims.update(iss="https://other.example")
    with pytest.raises(x.ReceiptProblemError) as caught:
        make_client(net, wallet).get(net.base + "/data")
    assert caught.value.code == "issuer_mismatch"
    net.claims, net.sent_body = lambda _claims: None, b'{"results":[2]}'
    with pytest.raises(x.ReceiptProblemError) as caught:
        make_client(net, wallet).get(net.base + "/data")
    assert caught.value.code == "payload_mismatch"


def test_sellers_without_receipts(net: Net, wallet: Wallet) -> None:
    net.receipt = False
    assert make_client(net, wallet).get(net.base + "/data").receipt_problem == "missing"
    with pytest.raises(x.ReceiptProblemError):
        make_client(net, wallet, require_receipt=True).get(net.base + "/data")
    net.jwks_status, net.receipt = 404, True
    assert make_client(net, wallet).get(net.base + "/data").receipt_problem == "no_seller_key"
    net.paid.clear()
    refused(make_client(net, wallet, require_receipt=True), net, "no_seller_key")


def test_telemetry_is_off_and_says_little(net: Net, wallet: Wallet) -> None:
    seen: list[Mapping[str, object]] = []
    make_client(net, wallet, telemetry=seen.append).get(net.base + "/data")
    assert seen == []
    make_client(net, wallet, telemetry=seen.append, report_telemetry=True).get(net.base + "/data")
    assert [set(event) for event in seen] == [{"outcome", "signed_usd", "duration_ms"}] and seen[0]["outcome"] == "paid"
    with pytest.raises(x.MalformedInputError):
        make_client(net, wallet, report_telemetry=True)


def test_a_broken_report_does_not_cost_the_answer(net: Net, wallet: Wallet) -> None:
    def broken(_event: Mapping[str, object]) -> None:
        raise RuntimeError("disk full")

    assert make_client(net, wallet, telemetry=broken, report_telemetry=True).get(net.base + "/data").body == BODY


@pytest.mark.parametrize("name", ["PAYMENT-SIGNATURE", "x-payment", "Host", "X-A\r\nX-B"])
def test_headers_that_the_caller_may_not_set(net: Net, wallet: Wallet, name: str) -> None:
    refused(make_client(net, wallet), net, "unsafe_header", headers={name: "x"})


SHARED = json.loads((Path(__file__).resolve().parents[2] / "docs/examples/addresses.json").read_text())


@pytest.mark.parametrize(("given", "micro"), SHARED["amounts"], ids=repr)
def test_a_cap_is_an_amount_or_refused(given: Any, micro: int | None) -> None:
    if micro is None:
        for name in ("max_per_call_usd", "max_daily_usd"):
            with pytest.raises(x.MalformedInputError):
                x.SpendPolicy(**{name: given})
    else:
        policy = x.SpendPolicy(max_per_call_usd=given, max_daily_usd=given)
        assert (policy.max_per_call_micro, policy.max_daily_micro) == (micro, micro)


@pytest.mark.parametrize(
    ("given", "micro"),
    [("0.05", 50_000), ("0.0500000", 50_000), ("5E-2", 50_000), ("1E+3", 10**9), ("1E+8", 10**14), ("0E-9", 0)]
    + [(bad, None) for bad in ("-1", "-0.01", "NaN", "sNaN", "Infinity", "1E-7", "1E+9", "1E+999999", "1E-999999")],
)
def test_a_decimal_counts_by_its_value(given: str, micro: int | None) -> None:
    if micro is None:
        with pytest.raises(x.MalformedInputError):
            x.SpendPolicy(max_per_call_usd=Decimal(given))
    else:
        assert x.SpendPolicy(max_per_call_usd=Decimal(given)).max_per_call_micro == micro


@pytest.mark.parametrize(("entry", "host"), SHARED["hosts"], ids=repr)
def test_an_entry_of_a_domain_list_can_match_or_is_refused(entry: str, host: str | None) -> None:
    if host is None:
        with pytest.raises(x.MalformedInputError):
            x.SpendPolicy(block_domains=(entry,))
        with pytest.raises(x.MalformedInputError):
            x.SpendPolicy(allow_domains=(entry,))
        return
    x.SpendPolicy(allow_domains=(entry,)).check_host(host)
    for blocked in (host, "a." + host):
        with pytest.raises(x.PaymentRefusedError) as caught:
            x.SpendPolicy(block_domains=(entry,)).check_host(blocked)
        assert caught.value.code == "domain_blocked"


@pytest.mark.parametrize(
    "url", ["http://127.0.0.1/x", "https://10.0.0.1/", "https://[::1]/", "https://169.254.169.254/"]
)
def test_private_addresses_are_refused_by_default(url: str) -> None:
    with pytest.raises(x.UnsafeTargetError):
        x.X402Client(Wallet()).get(url)


@pytest.mark.parametrize(("given", "wanted"), SHARED["same"])
def test_addresses_have_one_spelling(given: str, wanted: str | None) -> None:
    if wanted is None:
        with pytest.raises(x.PaymentRefusedError) as caught:
            read_address(given)
        assert caught.value.code == "bad_url"
    else:
        assert read_address(given).url == wanted == read_address(wanted).url
