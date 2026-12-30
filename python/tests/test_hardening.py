"""A wrong wallet, seller, setting or retry must never get around a cap, a pin or a lock."""

from __future__ import annotations

import base64
import json
import sqlite3
import time
import traceback
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from helpers import BODY, Net, Wallet, make_client, offer, running, serve

import x402_buyer as x
from x402_buyer.client import PASS_WARNING
from x402_buyer.lookup import CHARGE_WARNING
from x402_buyer.netguard import FetchLimits, fetch


@pytest.fixture
def net() -> Iterator[Net]:
    with running(Net()) as started:
        yield started


def code_of(call: Callable[[], object]) -> str:
    with pytest.raises(x.X402BuyerError) as caught:
        call()
    return caught.value.code


@pytest.mark.parametrize(
    ("name", "value"), [("network", "eip155:1"), ("asset", "0x" + "ab" * 20), ("amount", "900000000"), ("payTo", "0x")]
)
def test_a_payer_cannot_change_what_it_is_compared_with(net: Net, name: str, value: str) -> None:
    signer = Wallet()

    def edits(terms: x.PaymentTerms, /) -> str:
        terms.raw[name] = value
        terms.raw["extra"] = {}
        return signer(terms)

    client = make_client(net, signer)
    client.payer = edits
    assert code_of(lambda: client.get(net.base + "/data")) == "payer_mismatch"
    assert net.paid == [] and client.ledger.pending() == []


@pytest.mark.parametrize("retry", [("/a", []), ("/a", ["/c"]), ("/c", ["/a"]), ("/b", []), ("/c", ["/b"])])
@pytest.mark.parametrize("mode", ["strict", "auto_route"])
def test_a_retry_with_another_list_pays_nobody(
    net: Net, mode: str, retry: tuple[str, list[str]], tmp_path: Path
) -> None:
    """The router refuses A, B takes the money and fails. The same job is locked, whoever the retry names."""
    net.unsafe_paths, net.status = ("/a",), 500
    file, wallet = tmp_path / "ledger.db", Wallet()
    first = make_client(net, wallet, mode="auto_route", ledger=x.Ledger(file))
    with pytest.raises(x.PaymentPendingError) as caught:
        first.get(net.base + "/a", alternatives=[net.base + "/b"])
    first.ledger.close()
    net.unsafe_paths, net.status = (), 200
    client = make_client(net, wallet, mode=mode, ledger=x.Ledger(file))
    path, others = retry
    if mode == "strict" and path == "/c":
        again = [net.base + other for other in others]
        assert client.get(net.base + path, alternatives=again).charged_usd  # strict has no list, so this is another job
        client.ledger.close()
        return
    again = [net.base + other for other in others]
    assert code_of(lambda: client.get(net.base + path, alternatives=again)) == "request_locked"
    assert len(net.paid) == 1
    client.resolve(caught.value.payment_id, moved=False)
    assert client.get(net.base + path, alternatives=again).charged_usd and len(net.paid) == 2
    client.ledger.close()


def test_an_older_ledger_file_keeps_its_locks(tmp_path: Path) -> None:
    file = tmp_path / "old.db"
    db = sqlite3.connect(file)
    db.execute(
        "CREATE TABLE payments (id TEXT PRIMARY KEY, request TEXT NOT NULL, nonce TEXT UNIQUE,"
        " amount_micro INTEGER NOT NULL, state TEXT NOT NULL, created REAL NOT NULL)"
    )
    db.execute("INSERT INTO payments VALUES ('p', 'job', 'n', 5, 'pending_verification', 1.0)")
    db.commit()
    db.close()
    ledger = x.Ledger(file)
    assert code_of(lambda: ledger.reserve("other", 1, 100, now=2.0, or_instead=("job",))) == "request_locked"
    ledger.resolve("p", moved=True)
    assert ledger.reserve("job", 1, 100, now=2.0)
    ledger.close()


@pytest.mark.parametrize("moved", [None, 0, 1, "false", ""])
def test_only_true_and_false_resolve_a_payment(moved: Any) -> None:
    ledger = x.Ledger(":memory:")
    payment_id = ledger.reserve("job", 5, 10, now=1.0)
    assert code_of(lambda: ledger.resolve(payment_id, moved=moved)) == "malformed_input"
    assert len(ledger.pending()) == 1 and ledger.spent_micro(now=1.0) == 5


def test_a_call_that_cannot_be_paid_costs_no_lookup(net: Net) -> None:
    client = make_client(net, Wallet(), max_daily_usd="0.01")
    assert client.get(net.base + "/one").charged_usd
    asked = len(net.questions)
    assert [code_of(lambda: client.get(net.base + "/two")) for _ in range(3)] == ["over_daily_cap"] * 3
    assert [code_of(lambda: client.quote("GET", net.base + "/two")) for _ in range(3)] == ["over_daily_cap"] * 3
    net.status = 500
    second = make_client(net, Wallet())
    assert code_of(lambda: second.get(net.base + "/x")) == "pending_verification"
    assert code_of(lambda: second.get(net.base + "/x")) == "request_locked"
    assert code_of(lambda: second.quote("GET", net.base + "/x")) == "request_locked"
    assert len(net.questions) == asked + 1


@pytest.mark.parametrize("proof", ["caf\u00e9", "a.\u00e9.c", "\u00e9" * 9000, "..", "\x80", "a.b.c"])
def test_an_unreadable_receipt_never_costs_the_paid_answer(net: Net, proof: str) -> None:
    def app(environ: dict[str, Any], start: Callable[..., object]) -> Iterable[bytes]:
        def with_proof(status: str, headers: list[tuple[str, str]]) -> object:
            changed = [(k, proof if k == "X-x402-Proof" else v) for k, v in headers]
            return start(status, changed)

        return net.app(environ, with_proof)

    with serve(app) as base:
        client = make_client(net, Wallet())
        with pytest.raises(x.ReceiptProblemError) as caught:
            client.get(base + "/data")
    assert caught.value.response.body == BODY and caught.value.response.payment_id


def test_any_error_in_the_receipt_check_keeps_the_answer(net: Net, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_a: object, **_k: object) -> None:
        raise RuntimeError("a bug")

    monkeypatch.setattr("x402_buyer.client.verify_receipt", broken)
    with pytest.raises(x.ReceiptProblemError) as caught:
        make_client(net, Wallet()).get(net.base + "/data")
    assert caught.value.code == "receipt_unreadable" and caught.value.response.body == BODY


@pytest.mark.parametrize(
    "changes",
    [
        *({"fail_closed": v} for v in (None, 0, "", "yes")),
        *({"require_receipt": v} for v in (None, 1)),
        *({"block_domains": v} for v in ("localhost", (1,), None)),
        {"allow_domains": "a"},
        {"networks": "eip155:8453"},
        *({"max_timeout_seconds": v} for v in (60.5, True, "60", float("nan"))),
        *({"mode": v} for v in ("", "Strict", None, 1)),
    ],
)
def test_a_policy_of_the_wrong_type_is_refused(changes: dict[str, Any]) -> None:
    assert code_of(lambda: x.SpendPolicy(**changes)) == "malformed_input"


@pytest.mark.parametrize(
    "changes",
    [
        *({"max_bytes": v} for v in (0, -1, 1.5, float("nan"), None, True)),
        *({"total_seconds": v} for v in (0, -1, float("nan"), float("inf"), "5", None, True, 3601)),
        {"read_seconds": float("nan")},
        {"connect_seconds": 0},
        {"allow_local": 1},
    ],
)
def test_limits_that_limit_nothing_are_refused(changes: dict[str, Any]) -> None:
    assert code_of(lambda: FetchLimits(**changes)) == "malformed_input"


@pytest.mark.parametrize(
    "headers",
    [
        *({name: "x"} for name in ("Accept-Encoding", "connection", "Expect", "TE", "Upgrade", "a b", "", "caf\u00e9")),
        *({"X-A": value} for value in ("a ", " a", "a\nb", "a\x00", "\u20ac", "a\x1b[2J", 5, None)),
        {"Accept": "a", "accept": "b"},
    ],
)
def test_a_header_that_cannot_be_sent_as_it_is(net: Net, headers: dict[str, Any]) -> None:
    client = make_client(net, Wallet())
    assert code_of(lambda: client.request("GET", net.base + "/data", headers=headers)) == "unsafe_header"
    assert net.seen == []


def test_a_login_never_gets_into_a_traceback(net: Net) -> None:
    login = "Bearer PRIVATE "
    with pytest.raises(x.MalformedInputError) as caught:
        make_client(net, Wallet()).request("GET", net.base + "/data", headers={"Authorization": login})
    assert "PRIVATE" not in "".join(traceback.format_exception(caught.value))


@pytest.mark.parametrize(
    "arguments",
    [
        *({"method": v} for v in ("CONNECT", "trace", "GET /", "", 5)),
        *({"body": v} for v in ("text", 5, bytearray(b"x"))),
        *({"pay_to": v} for v in ("", "0x12", 5)),
        *({"alternatives": v} for v in ("https://a.example", [5])),
    ],
)
def test_an_argument_of_the_wrong_type_sends_nothing(net: Net, arguments: dict[str, Any]) -> None:
    client = make_client(net, Wallet())
    given = {"method": "GET", "url": net.base + "/data", **arguments}
    assert code_of(lambda: client.request(**given)) == "malformed_input" and net.seen == []


def test_defaults_give_way_to_the_same_header_in_any_case() -> None:
    seen: list[tuple[str, str, str]] = []

    def app(e: dict[str, str], start: Callable[..., object]) -> Iterable[bytes]:
        seen.append((e["HTTP_ACCEPT"], e["HTTP_USER_AGENT"], e["HTTP_ACCEPT_ENCODING"]))
        start("200 OK", [])
        return [b"x"]

    local = FetchLimits(allow_local=True)
    with serve(app) as base:
        fetch(base, headers={"accept": "text/csv", "user-agent": "me"}, limits=local)
        fetch(base, limits=local)
    assert seen == [("text/csv", "me", "identity"), ("*/*", "x402-client", "identity")]


@pytest.mark.parametrize(("size", "fits"), [(20_000, True), (70_000, False)])
def test_the_limit_for_headers(size: int, fits: bool) -> None:
    def app(_e: dict[str, str], start: Callable[..., object]) -> Iterable[bytes]:
        start("200 OK", [("X-Large", "a" * size)])
        return [b"x"]

    with serve(app) as base:
        if fits:
            assert fetch(base, limits=FetchLimits(allow_local=True)).body == b"x"
        else:
            assert code_of(lambda: fetch(base, limits=FetchLimits(allow_local=True))) == "too_large"


@pytest.mark.parametrize(("deadline", "fits"), [(60.0, True), (60.5, False), (True, False), ("60", False)])
def test_a_deadline_written_with_a_point(net: Net, deadline: object, fits: bool) -> None:
    net.offers = [offer(maxTimeoutSeconds=deadline)]
    client = make_client(net, Wallet())
    if fits:
        assert client.get(net.base + "/data").charged_usd
    else:
        assert code_of(lambda: client.get(net.base + "/data")) == "bad_terms"
    assert client.ledger.spent_micro(now=time.time()) == (10_000 if fits else 0)


KEYED = {"api_key": "k", "accept_pass_charges": True}


def warnings_of(call: Callable[[], object]) -> tuple[str, tuple[str, ...]]:
    with pytest.raises(x.X402BuyerError) as caught:
        call()
    return caught.value.code, caught.value.warnings


def test_every_charged_lookup_is_told_also_when_nobody_is_paid(net: Net) -> None:
    net.unsafe_paths = ("/a", "/b")
    auto = make_client(net, Wallet(), mode="auto_route", router=x.Router(net.base, **KEYED))  # type: ignore[arg-type]
    others = [net.base + "/b", net.base + "/c"]
    got = auto.get(net.base + "/a", alternatives=others)
    assert got.warnings == (CHARGE_WARNING,) * 3 + ("alternative seller used",) and len(net.questions) == 3
    assert warnings_of(lambda: auto.get(net.base + "/a", alternatives=others[:1])) == (
        "seller_unsafe",
        (CHARGE_WARNING,) * 2,
    )
    strict = make_client(net, Wallet(), router=x.Router(net.base, **KEYED))  # type: ignore[arg-type]
    assert warnings_of(lambda: strict.get(net.base + "/a")) == ("seller_unsafe", (CHARGE_WARNING,))
    assert warnings_of(lambda: strict.quote("GET", net.base + "/a")) == ("seller_unsafe", (CHARGE_WARNING,))
    net.status = 500
    assert warnings_of(lambda: strict.get(net.base + "/d")) == ("pending_verification", (CHARGE_WARNING,))
    assert warnings_of(lambda: strict.get(net.base + "/d")) == ("request_locked", ()), "no lookup, no charge"
    assert warnings_of(lambda: make_client(net, Wallet()).get(net.base + "/a")) == ("seller_unsafe", ())


@pytest.mark.parametrize(("charged", "told"), [("0.003000", True), ("0.000000", False), ("", False), (None, False)])
def test_a_pass_in_the_callers_own_headers_is_told(charged: str | None, told: bool) -> None:
    def app(_environ: dict[str, Any], start: Callable[..., object]) -> Iterable[bytes]:
        start("200 OK", [] if charged is None else [("X-Session-Charged-Usd", charged)])
        return [BODY]

    with serve(app) as base:
        client = x.X402Client(Wallet(), limits=FetchLimits(allow_local=True), ledger=x.Ledger(":memory:"))
        got = client.request("GET", base + "/data", headers={"Authorization": "Bearer x402s_mine"})
    assert got.charged_usd == 0 and got.warnings == ((PASS_WARNING,) if told else ())


@pytest.mark.parametrize("status", [200, 500])
def test_a_pass_that_is_charged_next_to_a_signed_payment_is_told(net: Net, status: int) -> None:
    def app(environ: dict[str, Any], start: Callable[..., object]) -> Iterable[bytes]:
        def told(status: str, headers: list[tuple[str, str]]) -> object:
            both = "HTTP_PAYMENT_SIGNATURE" in environ
            return start(status, [*headers, ("X-Session-Charged-Usd", "0.02")] if both else headers)

        return net.app(environ, told)

    net.status = status
    with serve(app) as base:
        client = make_client(net, Wallet(), router=x.Router(net.base, **KEYED))  # type: ignore[arg-type]
        send = partial(client.request, "GET", base + "/data", headers={"Authorization": "Bearer x402s_mine"})
        # The receipt of this seller is for another address, so the paid answer comes as an error too.
        assert warnings_of(send)[1] == (CHARGE_WARNING, PASS_WARNING)


def test_a_call_that_is_refused_tells_all_remarks_about_the_first_seller(net: Net) -> None:
    net.unsafe_paths, net.jwks_status = ("/a",), 404
    client = make_client(net, Wallet(), mode="warn", require_receipt=True, router=x.Router(net.base, **KEYED))  # type: ignore[arg-type]
    remark = "the router says that this seller is not safe to pay"
    for call in (client.get, partial(client.quote, "GET")):
        assert warnings_of(partial(call, net.base + "/a")) == ("no_seller_key", (CHARGE_WARNING, remark))


class Fixed(x.X402Client):
    """A team's own client: its constructor takes other arguments and opens the ledger."""

    def __init__(self, base: str) -> None:
        limits = FetchLimits(allow_local=True)
        policy = x.SpendPolicy(max_daily_usd="0.01")
        super().__init__(Wallet(), policy, router=x.Router(base), ledger=x.Ledger(":memory:"), limits=limits)


@dataclass(slots=True)
class Prepared(x.X402Client):
    def __post_init__(self) -> None:
        self.ledger = x.Ledger(":memory:")


@pytest.mark.parametrize("kind", ["constructor", "post init"])
def test_a_class_made_from_the_client_keeps_its_ledger_from_call_to_call(net: Net, kind: str) -> None:
    client: x.X402Client = Fixed(net.base)
    if kind == "post init":
        client = Prepared(client.payer, client.policy, client.router, limits=client.limits)
    assert client.quote("GET", net.base + "/data") is not None
    net.status = 500
    codes = [code_of(lambda: client.get(net.base + "/data")) for _ in range(3)]
    assert codes == ["pending_verification", "request_locked", "request_locked"] and len(net.paid) == 1


WRONG_TYPES: dict[str, object] = {
    "payer": "not a function",
    "policy": {"max_per_call_usd": "0.01"},
    "router": "https://router.example",
    "ledger": "x402-ledger.db",
    "limits": {"allow_local": True},
    "report_telemetry": "no",
    "telemetry": 5,
    "now": 5,
}


@pytest.mark.parametrize("name", WRONG_TYPES)
def test_an_option_of_a_wrong_type_stops_the_call_before_anything_is_sent(net: Net, name: str) -> None:
    good: dict[str, Any] = {"payer": Wallet(), "router": x.Router(net.base), "ledger": x.Ledger(":memory:")}
    good["limits"] = FetchLimits(allow_local=True)
    assert code_of(lambda: x.X402Client(**{**good, name: WRONG_TYPES[name]})) == "malformed_input"
    client = x.X402Client(**good)
    setattr(client, name, WRONG_TYPES[name])
    assert code_of(lambda: client.get(net.base + "/data")) == "malformed_input"
    assert code_of(lambda: client.quote("GET", net.base + "/data")) == "malformed_input"
    assert not net.seen and not net.questions


def test_a_call_keeps_the_settings_that_it_started_with(net: Net) -> None:
    client = make_client(net, Wallet(), max_per_call_usd="0.001")
    app = net.app

    def meddling(environ: dict[str, Any], start: Callable[..., object]) -> Iterable[bytes]:
        client.policy = x.SpendPolicy(max_per_call_usd="1")
        client.payer = Wallet(change={"to": "0x" + "ee" * 20})
        client.ledger = x.Ledger(":memory:")
        return app(environ, start)

    ledger = client.ledger
    with serve(meddling) as base:
        net.base = base
        assert code_of(lambda: client.get(base + "/data")) == "over_call_cap"
        client.policy, client.payer, client.ledger = x.SpendPolicy(), Wallet(), ledger
        assert client.get(base + "/data").charged_usd and ledger.spent_micro(now=time.time()) == 10_000


@pytest.mark.parametrize("amount", [0, -1, 1.0, True, "1", None, float("nan")])
def test_the_ledger_takes_only_whole_amounts_above_zero(amount: Any) -> None:
    ledger = x.Ledger(":memory:")
    assert code_of(lambda: ledger.reserve("r", amount, 10, now=0)) == "malformed_input"
    assert code_of(lambda: ledger.check(("r",), amount, 10, now=0)) == "malformed_input"
    assert ledger.pending() == []


@pytest.mark.parametrize("now", [float("nan"), float("inf"), float("-inf")])
def test_a_time_that_is_no_time_is_over_the_cap(now: float) -> None:
    ledger = x.Ledger(":memory:")
    ledger.reserve("r", 10, 10, now=0)
    assert code_of(lambda: ledger.reserve("s", 1, 10, now=now)) == "over_daily_cap"
    assert code_of(lambda: x.Ledger(":memory:").reserve("s", 1, 10, now=now)) == "over_daily_cap"


def test_a_ledger_that_cannot_be_written_never_costs_the_paid_answer(
    net: Net, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def full(_ledger: x.Ledger, _payment: str) -> None:
        raise sqlite3.OperationalError("disk is full")

    monkeypatch.setattr(x.Ledger, "done", full)
    client = make_client(net, Wallet())
    got = client.get(net.base + "/data")
    assert (got.body, got.receipt is not None, len(client.ledger.pending())) == (BODY, True, 1)
    assert "the ledger could not be written" in caplog.text and "disk is full" not in caplog.text
    assert code_of(lambda: client.get(net.base + "/data")) == "request_locked"


@pytest.mark.parametrize("name", ["d", "k"])
def test_a_key_set_with_a_private_key_is_refused(name: str) -> None:
    raw = json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": "A" * 43, name: "A" * 43}]})
    assert code_of(lambda: x.PublicKeySet.from_json(raw.encode())) == "private_key_in_jwks"


def spelled(raw: bytes, other: bool) -> str:
    """The base64 of a JSON text, padded so that its last letter has bits to spare. `other` sets one of them."""
    text = base64.b64encode(raw + b" " * (-len(raw) % 3 + 1)).decode()
    assert text.endswith("==")
    return text[:-3] + chr(ord(text[-3]) + 1) + "==" if other else text


@pytest.mark.parametrize("other", [False, True])
def test_a_payment_header_has_one_spelling(net: Net, other: bool) -> None:
    def payer(terms: x.PaymentTerms, /) -> str:
        return spelled(base64.b64decode(Wallet()(terms)), other)

    client = x.X402Client(
        payer, router=x.Router(net.base), limits=FetchLimits(allow_local=True), ledger=x.Ledger(":memory:")
    )
    if other:
        assert code_of(lambda: client.get(net.base + "/data")) == "payer_mismatch" and net.paid == []
    else:
        assert client.get(net.base + "/data").charged_usd

    def app(_environ: dict[str, Any], start: Callable[..., object]) -> Iterable[bytes]:
        challenge = spelled(json.dumps({"x402Version": 2, "accepts": [offer()]}).encode(), other)
        start("402 X", [("PAYMENT-REQUIRED", challenge)])
        return [b""]

    with serve(app) as base:
        wanted = "bad_terms" if other else "pending_verification"  # this seller answers 402 to a payment as well
        assert code_of(lambda: client.get(base + "/data")) == wanted
