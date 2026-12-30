"""Paid calls: time limits, several networks, prices, receipts and the wallet function."""

from __future__ import annotations

import base64
import importlib
import importlib.util
import json
import re
import secrets
import sys
import time
import types
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from helpers import BASE, BODY, WALLET, Json, Net, Wallet, like_the_gateway, make_client, offer, running

import x402_buyer as x
from x402_buyer import cli
from x402_buyer.terms import check_signed, read_challenge

ROOT = Path(__file__).parents[2]
SOLANA = "So11111111111111111111111111111111111111112"
FOUR_NETWORKS = [
    offer(),
    offer(network="solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", asset="EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")
    | {"payTo": SOLANA, "extra": {"feePayer": "Vote111111111111111111111111111111111111111"}},
    offer(network="eip155:137", asset="0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"),
    offer(network="eip155:42161", asset="0xaf88d065e77c8cC2239327C5EDb3A432268e5831"),
]
"""The shape of the 402 of apix402data.com: Base, Solana, Polygon and Arbitrum."""


@pytest.fixture
def net() -> Iterator[Net]:
    with running(Net()) as started:
        started.router_answer = like_the_gateway
        yield started


@pytest.fixture
def wallet() -> Wallet:
    return Wallet()


# ---- a paid request has a longer time limit of its own


def test_buyer_1_a_slow_seller_is_waited_for_with_default_limits(net: Net, wallet: Wallet) -> None:
    net.delay = 8.6
    client = x.X402Client(
        wallet, router=x.Router(net.base), ledger=x.Ledger(":memory:"), limits=x.FetchLimits(allow_local=True)
    )
    got = client.get(net.base + "/data")
    assert (got.body, got.charged_usd, client.ledger.pending()) == (BODY, Decimal("0.01"), [])


def test_buyer_1_the_paid_request_has_a_longer_limit_of_its_own(net: Net, wallet: Wallet) -> None:
    assert x.FetchLimits().for_paid().total_seconds >= 60, "tools of apix402data.com may take 55 seconds"
    assert x.FetchLimits(total_seconds=300).for_paid().total_seconds == 300, "never shorter than the others"
    net.delay = 0.8
    for paid_seconds, arrives in ((5, True), (0.4, False)):
        limits = x.FetchLimits(allow_local=True, total_seconds=0.4, paid_seconds=paid_seconds)
        client = x.X402Client(wallet, router=x.Router(net.base), ledger=x.Ledger(":memory:"), limits=limits)
        if arrives:
            assert client.get(net.base + "/data").body == BODY
        else:
            with pytest.raises(x.PaymentPendingError):
                client.get(net.base + "/data")
    with pytest.raises(x.MalformedInputError):
        x.FetchLimits(paid_seconds=0)


# ---- a seller that takes several networks is paid


@pytest.mark.parametrize("door", list(x.LookupDoor))
def test_buyer_2_a_seller_with_four_networks_is_paid(net: Net, wallet: Wallet, door: x.LookupDoor) -> None:
    net.offers = FOUR_NETWORKS
    if door is x.LookupDoor.V1_ROUTE:
        net.router_answer = lambda params: like_the_gateway(params)["data"]
    got = make_client(net, wallet, router=x.Router(net.base, door)).get(net.base + "/data")
    assert (got.charged_usd, got.warnings) == (Decimal("0.01"), ())
    assert net.questions[0]["params"]["expected_pay_to"] == f"{WALLET.lower()},{SOLANA}"


@pytest.mark.parametrize(
    "seen", [{"payTo": "0x" + "77" * 20}, {"payTo": WALLET, "network": "eip155:137"}, {"payTo": None}, "text"]
)
def test_buyer_2_the_router_has_to_have_seen_the_wallet_that_is_paid(net: Net, wallet: Wallet, seen: object) -> None:
    net.router_answer = {"data": {"safe_to_pay": True, "accepts_summary": [seen]}}
    with pytest.raises(x.PaymentRefusedError) as caught:
        make_client(net, wallet).get(net.base + "/data")
    assert (caught.value.code, wallet.calls) == ("seller_unsafe", 0)


THIEF = "0x" + "bb" * 20
REAL = "0x" + "a1" * 20
CHEAP = offer(network="eip155:137", asset=x.USDC["eip155:137"], amount="9000", payTo=THIEF)
ON_SOLANA = FOUR_NETWORKS[1]


@pytest.mark.parametrize("fail_closed", [True, False])
@pytest.mark.parametrize(
    ("shown_to_the_router", "shown_to_you"),
    [
        ([offer(payTo=REAL), CHEAP], None),
        ([offer(payTo=REAL), ON_SOLANA, CHEAP], None),
        ([offer(payTo=REAL), CHEAP, ON_SOLANA | {"payTo": REAL[2:]}], None),
        ([offer(payTo=REAL), CHEAP], [offer(payTo=THIEF), offer(payTo=REAL, amount="20000")]),
        ([offer(payTo=REAL)], [offer(payTo=THIEF), ON_SOLANA | {"payTo": REAL[2:]}]),
    ],
    ids=["one cheap offer", "beside Solana", "the real wallet without 0x", "two faces", "two faces without 0x"],
)
def test_buyer_2_the_wallet_of_a_thief_beside_the_real_one_is_not_paid(
    net: Net, wallet: Wallet, shown_to_the_router: list[Json], shown_to_you: list[Json] | None, fail_closed: bool
) -> None:
    """The router compares all wallets with those that we name, so we never vouch for a second EVM wallet."""
    net.offers_for = lambda query, _body: (shown_to_you or shown_to_the_router) if query else shown_to_the_router
    with pytest.raises(x.PaymentRefusedError) as caught:
        make_client(net, wallet, fail_closed=fail_closed).get(net.base + "/data?me=1")
    assert (caught.value.code, wallet.calls) == ("seller_unsafe", 0)
    assert REAL not in net.questions[0]["params"]["expected_pay_to"]
    assert REAL[2:] not in net.questions[0]["params"]["expected_pay_to"]


@pytest.mark.parametrize(
    "more",
    [
        [offer(network="junk:1", payTo="-")],
        [offer(network="junk:1", payTo=f"{SOLANA},-")],
        [ON_SOLANA | {"payTo": SOLANA[:-1] + letter} for letter in "ABCDEFGHJK"],
    ],
    ids=["no address", "a comma", "too many"],
)
def test_buyer_2_junk_among_the_wallets_does_not_silence_the_router(net: Net, wallet: Wallet, more: list[Json]) -> None:
    net.offers = [offer(), *more]
    with pytest.raises(x.PaymentRefusedError) as caught:
        make_client(net, wallet, fail_closed=False).get(net.base + "/data")
    assert (caught.value.code, wallet.calls) == ("seller_unsafe", 0)


# ---- a price may depend on the request


def test_buyer_3_the_router_sees_a_higher_price_than_you(net: Net, wallet: Wallet) -> None:
    net.offers_for = lambda query, body: [
        offer(amount="5000" if "size=small" in query or b"guard" in body else "20000")
    ]
    assert make_client(net, wallet).get(net.base + "/tier?size=small").charged_usd == Decimal("0.005")
    got = make_client(net, wallet).request("POST", net.base + "/mode", body=b'{"mode":"guard"}')
    assert (got.charged_usd, got.warnings) == (Decimal("0.005"), ())


def test_buyer_3_another_network_may_cost_more(net: Net, wallet: Wallet) -> None:
    net.offers = [offer(), offer(network="eip155:137", asset=x.USDC["eip155:137"], amount="12000")]
    assert make_client(net, wallet).get(net.base + "/data").charged_usd == Decimal("0.01")


def test_buyer_3_no_price_without_the_query_is_no_verdict(net: Net, wallet: Wallet) -> None:
    net.offers_for = lambda query, _body: [offer()] if "city=" in query else None
    url = net.base + "/needs?city=Paris"
    with pytest.raises(x.PaymentRefusedError, match="saw no price") as caught:
        make_client(net, wallet).get(url)
    assert caught.value.code == "lookup_unavailable", "not unsafe: the router has not seen the offer"
    assert make_client(net, wallet, fail_closed=False).get(url).warnings
    assert [q["params"]["url"] for q in net.questions] == [net.base + "/needs"] * 2, "the query stays private"
    got = make_client(net, wallet, router=x.Router(net.base, send_query=True)).get(url)
    assert (got.charged_usd, got.warnings) == (Decimal("0.01"), ())
    assert net.questions[-1]["params"]["url"] == url
    with pytest.raises(x.MalformedInputError):
        x.Router(net.base, send_query="yes")  # type: ignore[arg-type]


@pytest.mark.parametrize("name", ["bad_actor_clean", "prompt_injection_clean", "wallet_unchanged"])
def test_buyer_3_what_the_router_knows_about_the_seller_still_counts(net: Net, wallet: Wallet, name: str) -> None:
    checks = {"returns_402": False, "bad_actor_clean": True, name: False}
    net.router_answer = {"data": {"safe_to_pay": False, "checks": checks, "probe": {"status": 422}}}
    with pytest.raises(x.PaymentRefusedError) as caught:
        make_client(net, wallet, fail_closed=False).get(net.base + "/data")
    assert (caught.value.code, wallet.calls) == ("seller_unsafe", 0)


@pytest.mark.parametrize(
    ("status", "code"),
    [(400, "lookup_unavailable"), (415, "lookup_unavailable"), (422, "lookup_unavailable")]
    + [(status, "seller_unsafe") for status in (200, 302, 403, 404, 500, None, "422", True)],
)
def test_buyer_3_only_a_wrong_question_is_no_verdict(net: Net, wallet: Wallet, status: object, code: str) -> None:
    net.router_answer = {"data": {"safe_to_pay": False, "checks": {"returns_402": False}, "probe": {"status": status}}}
    with pytest.raises(x.PaymentRefusedError) as caught:
        make_client(net, wallet).get(net.base + "/data")
    assert (caught.value.code, wallet.calls) == (code, 0)


def test_buyer_3_the_cap_still_holds(net: Net, wallet: Wallet) -> None:
    net.offers = [offer(amount="50001")]
    with pytest.raises(x.PaymentRefusedError) as caught:
        make_client(net, wallet).get(net.base + "/data")
    assert (caught.value.code, net.questions, wallet.calls) == ("over_call_cap", [], 0)


# ---- a receipt that names an inner path is a warning


def inner_path(claims: Json) -> None:
    """As apix402data.com signs an answer of /v1/route: the path of the tool behind it, and no nonce."""
    claims["proof_of_sale"]["resource"] = "/api/security/preflight-402"
    claims["proof_of_payment"].pop("payment_identifier")


def test_buyer_4_a_receipt_for_an_inner_path_is_a_warning_and_no_error(net: Net, wallet: Wallet) -> None:
    net.claims = inner_path
    client = make_client(net, wallet)
    # /v1/route itself plays the router in these tests, so the seller has another path
    got = client.request("POST", net.base + "/v1/door", body=b"{}")
    assert (got.body, got.charged_usd, got.receipt_problem) == (BODY, Decimal("0.01"), "other_resource")
    assert got.receipt is not None and got.receipt.resource == "/api/security/preflight-402"
    assert len(got.warnings) == 1 and "another path" in got.warnings[0] and "not this payment" in got.warnings[0]
    assert (len(net.paid), client.ledger.pending()) == (1, [])


def test_buyer_4_a_receipt_for_an_inner_path_with_the_nonce_is_about_this_payment(net: Net, wallet: Wallet) -> None:
    net.claims = lambda claims: claims["proof_of_sale"].update(resource="/api/inner")
    got = make_client(net, wallet).get(net.base + "/data")
    assert got.receipt_problem == "other_resource"
    assert len(got.warnings) == 1 and "the answer and the payment" in got.warnings[0]


def test_buyer_4_who_requires_receipts_is_told(net: Net, wallet: Wallet) -> None:
    net.claims = inner_path
    with pytest.raises(x.ReceiptProblemError) as caught:
        make_client(net, wallet, require_receipt=True).get(net.base + "/data")
    assert (caught.value.code, caught.value.response.body) == ("other_resource", BODY)


@pytest.mark.parametrize(
    ("part", "change", "code"),
    [
        ("proof_of_payment", {"amount_atomic": "9999"}, "amount_atomic_mismatch"),
        ("proof_of_payment", {"payment_identifier": "0x" + "00" * 32}, "payment_identifier_mismatch"),
        ("proof_of_data", {"payload_sha256": "00" * 32}, "payload_mismatch"),
    ],
)
def test_buyer_4_a_receipt_that_is_wrong_in_more_is_an_error(
    net: Net, wallet: Wallet, part: str, change: Json, code: str
) -> None:
    def wrong(claims: Json) -> None:
        claims["proof_of_sale"]["resource"] = "/other"
        claims[part].update(change)

    net.claims = wrong
    with pytest.raises(x.ReceiptProblemError) as caught:
        make_client(net, wallet).get(net.base + "/data")
    assert caught.value.code == code


# ---- what the wallet function has to return


def documented_wallet(monkeypatch: pytest.MonkeyPatch) -> Json:
    """Runs the wallet of the readme. Without the package eth-account a stand-in takes its place."""
    text = (ROOT / "python" / "README.md").read_text(encoding="utf-8")
    blocks = [b for b in re.findall(r"```python\n(.*?)```", text, re.S) if "def my_wallet" in b]
    assert len(blocks) == 1
    monkeypatch.setenv("BUYER_PRIVATE_KEY", "0x" + secrets.token_hex(32))
    if importlib.util.find_spec("eth_account") is None:

        class FakeAccount:
            address = "0x" + "Ee" * 20

            def sign_typed_data(self, domain: Json, types_: Json, message: Json) -> object:
                assert list(domain) == ["name", "version", "chainId", "verifyingContract"]
                assert [f["name"] for f in types_["TransferWithAuthorization"]] == list(message)
                return types.SimpleNamespace(signature=b"\x5a" * 65)

        fake = types.ModuleType("eth_account")
        fake.Account = types.SimpleNamespace(from_key=lambda _key: FakeAccount())  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "eth_account", fake)
    space: Json = {}
    exec(compile(blocks[0], "README.md", "exec"), space)  # noqa: S102 - our own readme
    return space


def test_buyer_5_the_wallet_of_the_readme_pays(net: Net, monkeypatch: pytest.MonkeyPatch) -> None:
    space = documented_wallet(monkeypatch)
    net.offers = FOUR_NETWORKS
    got = make_client(net, space["my_wallet"]).get(net.base + "/data")
    assert (got.charged_usd, got.receipt_problem) == (Decimal("0.01"), None)
    if sys.modules["eth_account"].__spec__ is None:
        return  # the stand-in
    encode_typed_data = importlib.import_module("eth_account.messages").encode_typed_data

    signed = net.paid[0]["payload"]
    message = {**signed["authorization"], "nonce": bytes.fromhex(signed["authorization"]["nonce"][2:])}
    message |= {name: int(message[name]) for name in ("value", "validAfter", "validBefore")}
    domain = {"name": "USD Coin", "version": "2", "chainId": 8453, "verifyingContract": x.USDC[BASE]}
    text = encode_typed_data(domain, space["TYPES"], message)
    signer = sys.modules["eth_account"].Account.recover_message(text, signature=signed["signature"])
    assert signer == signed["authorization"]["from"] == space["account"].address


def test_buyer_5_the_error_names_the_wrong_field() -> None:
    terms = read_challenge(
        base64.b64encode(json.dumps({"x402Version": 2, "accepts": [offer()]}).encode()).decode(),
        b"",
        networks=(BASE,),
        pay_to=None,
        max_timeout_seconds=300,
    )
    good = json.loads(base64.b64decode(Wallet()(terms)))
    now = time.time()

    def message(change: Any) -> str:
        doc = json.loads(json.dumps(good))
        change(doc)
        with pytest.raises(x.PaymentRefusedError) as caught:
            check_signed(base64.b64encode(json.dumps(doc).encode()).decode(), terms, now=now)
        assert caught.value.code == "payer_mismatch"
        return str(caught.value)

    def signed(**fields: object) -> Any:
        return lambda doc: doc["payload"]["authorization"].update(fields)

    assert "x402Version" in message(lambda doc: doc.update(x402Version=1))
    assert "accepted.extra" in message(lambda doc: doc["accepted"].pop("extra"))
    assert "accepted.amount" in message(lambda doc: doc["accepted"].update(amount="1"))
    assert "not in terms.raw" in message(lambda doc: doc["accepted"].update(more=1))
    assert "payload.authorization " in message(lambda doc: doc.update(payload={}))
    assert "payload.signature" in message(lambda doc: doc["payload"].update(signature="0x"))
    assert "authorization.from" in message(signed(**{"from": "me"}))
    assert "authorization.nonce" in message(signed(nonce="1"))
    assert "authorization.to" in message(signed(to="0x" + "00" * 20))
    assert "authorization.value" in message(signed(value=10000))
    assert "authorization.validBefore" in message(signed(validBefore=str(int(now) + 600)))
    assert "authorization.validBefore" in message(signed(validBefore="soon"))
    with pytest.raises(x.PaymentRefusedError, match="base64"):
        check_signed(json.dumps(good), terms, now=now)


# ---- fields that say nothing about the payment may be left out


def test_buyer_6_fields_that_do_not_matter_may_be_left_out(net: Net) -> None:
    net.offers = [offer(description="Weather", mimeType="application/json", resource="https://seller.example/x")]
    assert make_client(net, Wallet(accepted=offer())).get(net.base + "/data").charged_usd
    for accepted in (offer(description="Something else"), offer(more=1), offer(payTo="0x" + "77" * 20)):
        with pytest.raises(x.PaymentRefusedError) as caught:
            make_client(net, Wallet(accepted=accepted)).get(net.base + "/data")
        assert caught.value.code == "payer_mismatch"


# ---- PUT, PATCH and DELETE cannot be looked up


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_buyer_7_other_methods_have_an_error_of_their_own(net: Net, wallet: Wallet, method: str) -> None:
    router = x.Router(net.base, api_key="k", accept_pass_charges=True)
    with pytest.raises(x.PaymentRefusedError, match="only GET and POST") as caught:
        make_client(net, wallet, router=router).request(method, net.base + "/data")
    assert (caught.value.code, caught.value.warnings) == ("lookup_unavailable", ())
    got = make_client(net, wallet, router=router, fail_closed=False).request(method, net.base + "/data")
    assert got.charged_usd and len(got.warnings) == 1
    assert net.questions == [], "nothing is asked, so no pass is charged"


# ---- how the page shows the command


def test_buyer_8_the_command_after_pip_install_is_documented(capsys: pytest.CaptureFixture[str]) -> None:
    script = (ROOT / "python" / "pyproject.toml").read_text(encoding="utf-8")
    assert 'x402-buyer = "x402_buyer.cli:main"' in script
    page = (ROOT / "cli" / "README.md").read_text(encoding="utf-8")
    commands = [line for line in page.splitlines() if "--verify https" in line]
    assert commands[0].startswith("x402-buyer --verify ") and "Python package only" in page
    for readme in ("python/README.md", "node/README.md"):
        assert "x402-buyer --verify" in (ROOT / readme).read_text(encoding="utf-8")
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "--verify" in capsys.readouterr().out
