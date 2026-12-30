"""What the red-team audit of 2026-12-30 found in this package, attacked again."""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from helpers import BASE, Json, Net, Wallet, make_client, running, serve

import x402_buyer as x

HOUR, DAY = 3_600.0, 86_400.0


@pytest.fixture
def net() -> Iterator[Net]:
    with running(Net()) as started:
        yield started


def code_of(call: Callable[[], object]) -> str:
    try:
        call()
    except x.X402BuyerError as exc:
        return exc.code
    return "paid"


# --- 3: the check of the seller ---


@pytest.mark.parametrize("mode", ["strict", "warn", "auto_route"])
@pytest.mark.parametrize("status", [410, 404, 501])
def test_a_closed_door_is_no_check_and_nobody_is_paid(net: Net, mode: str, status: int) -> None:
    """The router closed its old door. With fail_closed=False every seller was then paid without any check."""
    net.router_status, net.router_answer = status, {"status": "retired", "cost_usd": 0.0}
    wallet = Wallet()
    client = make_client(net, wallet, fail_closed=False, mode=mode)
    options: dict[str, Any] = {"alternatives": [net.base + "/other"]} if mode == "auto_route" else {}
    assert code_of(lambda: client.get(net.base + "/data", **options)) != "paid"
    assert (wallet.calls, net.paid) == (0, [])


def test_a_closed_door_has_a_code_of_its_own(net: Net) -> None:
    net.router_status, net.router_answer = 410, "gone"
    for client in (make_client(net, Wallet()), make_client(net, Wallet(), fail_closed=False)):
        assert code_of(lambda client=client: client.get(net.base + "/data")) == "lookup_closed"  # type: ignore[misc]


def test_a_door_that_is_open_but_down_is_still_your_choice(net: Net) -> None:
    net.router_status, net.router_answer = 503, {"error": "busy"}
    assert code_of(lambda: make_client(net, Wallet()).get(net.base + "/data")) == "lookup_unavailable"
    got = make_client(net, Wallet(), fail_closed=False).get(net.base + "/data")
    assert got.signed_usd == Decimal("0.01") and got.warnings == ("the router gave no verdict",)


def test_the_default_door_is_one_that_is_open() -> None:
    asked = []

    def app(environ: Json, start: Callable[..., object]) -> Iterable[bytes]:
        asked.append(environ["PATH_INFO"])
        start("200 X", [])
        return [json.dumps({"ok": True, "data": {"safe_to_pay": True}}).encode()]

    with running(Net()) as net, serve(app) as router:
        make_client(net, Wallet(), router=x.Router(router)).get(net.base + "/data")
    assert asked == ["/api/x402pilot"]


# --- 5: open payments and the daily cap ---


class Rpc:
    """A pretend node: `used` nonces, the time of its last block, and what it answers instead if it is broken."""

    def __init__(self) -> None:
        self.used: set[str] = set()
        self.at = time.time()
        self.broken: Json | None = None
        self.asked: list[str] = []

    def app(self, environ: Json, start: Callable[..., object]) -> Iterable[bytes]:
        question = json.loads(environ["wsgi.input"].read(int(environ["CONTENT_LENGTH"])))
        self.asked.append(question["method"])
        start("200 X", [])
        if self.broken is not None:
            return [json.dumps({"jsonrpc": "2.0", "id": 1, **self.broken}).encode()]
        result: object = {"number": "0x10", "timestamp": hex(int(self.at))}
        if question["method"] == "eth_call":
            call, block = question["params"]
            assert (call["to"], call["data"][:10], block) == (x.USDC[BASE], "0xe94a0102", "0x10")
            assert call["data"][34:74] == "ee" * 20
            result = "0x" + f"{int('0x' + call['data'][74:] in self.used):064x}"
        return [json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode()]


class Clock:
    def __init__(self) -> None:
        self.ahead = 0.0

    def __call__(self) -> float:
        return time.time() + self.ahead


@pytest.fixture
def rpc() -> Iterator[tuple[Rpc, x.ChainCheck]]:
    node = Rpc()
    with serve(node.app) as url:
        yield node, x.ChainCheck({BASE: url}, x.FetchLimits(allow_local=True))


def open_payment(client: x.X402Client, net: Net, path: str = "/data") -> x.PaymentPendingError:
    net.status = 500
    with pytest.raises(x.PaymentPendingError) as caught:
        client.get(net.base + path)
    net.status = 200
    return caught.value


def test_a_broken_seller_does_not_hold_the_cap_for_good(net: Net) -> None:
    """Without any help of the chain: a day after its deadline a payment can have moved nothing of the last day."""
    clock = Clock()
    client = make_client(net, Wallet(), max_daily_usd="0.05", now=clock)
    for n in range(5):
        open_payment(client, net, f"/broken{n}")
    assert code_of(lambda: client.get(net.base + "/data")) == "over_daily_cap"
    clock.ahead = DAY + 30
    assert code_of(lambda: client.get(net.base + "/data")) == "over_daily_cap", "the last seconds of the signatures"
    clock.ahead = DAY + 120
    assert client.ledger.spent_micro(now=clock()) == 0


def test_what_the_chain_never_saw_is_free_again(net: Net, rpc: tuple[Rpc, x.ChainCheck]) -> None:
    node, check = rpc
    clock = Clock()
    client = make_client(net, Wallet(), max_daily_usd="0.01", now=clock, settlement=check)
    open_payment(client, net)
    assert code_of(lambda: client.get(net.base + "/data")) == "request_locked"
    assert code_of(lambda: client.get(net.base + "/other")) == "over_daily_cap"
    assert node.asked == [], "its deadline is not over, so the chain cannot say yet that it stays unused"
    clock.ahead = 900
    node.at = time.time() + 900
    assert client.ledger.spent_micro(now=clock()) == 10_000
    assert client.reconcile() == {"settled": 0, "freed": 1, "left": 0}
    assert client.ledger.spent_micro(now=clock()) == 0 and client.ledger.pending() == []


def test_a_call_that_is_in_the_way_asks_by_itself(net: Net, rpc: tuple[Rpc, x.ChainCheck]) -> None:
    node, check = rpc
    clock = Clock()
    client = make_client(net, Wallet(change={}), max_daily_usd="0.01", now=clock, settlement=check)
    open_payment(client, net)
    clock.ahead = node_ahead = 900.0
    node.at = time.time() + node_ahead
    client.payer.change = {"validBefore": str(int(clock()) + 60)}  # type: ignore[attr-defined]
    net.receipt = False
    assert client.get(net.base + "/data").signed_usd == Decimal("0.01")
    assert client.ledger.pending() == []


def test_money_that_moved_still_counts(net: Net, rpc: tuple[Rpc, x.ChainCheck]) -> None:
    node, check = rpc
    clock = Clock()
    client = make_client(net, Wallet(), max_daily_usd="0.01", now=clock, settlement=check)
    node.used.add(open_payment(client, net).nonce)
    clock.ahead = 900
    node.at = time.time() + 900
    assert client.reconcile() == {"settled": 1, "freed": 0, "left": 0}
    assert client.ledger.pending() == [] and client.ledger.spent_micro(now=clock()) == 10_000
    assert code_of(lambda: client.get(net.base + "/data")) == "over_daily_cap"


@pytest.mark.parametrize(
    "broken",
    [
        {"result": None},
        {"result": "0x"},
        {"error": {"code": -32005, "message": "limit"}},
        {"result": {"number": "0x10", "timestamp": "0x1"}},  # a node that is far behind
        {"result": {"number": 16, "timestamp": True}},
    ],
)
def test_no_answer_of_the_chain_frees_nothing(net: Net, rpc: tuple[Rpc, x.ChainCheck], broken: Json) -> None:
    node, check = rpc
    clock = Clock()
    client = make_client(net, Wallet(), now=clock, settlement=check)
    open_payment(client, net)
    clock.ahead, node.broken = 900, broken
    assert client.reconcile() == {"settled": 0, "freed": 0, "left": 1}
    assert client.ledger.spent_micro(now=clock()) == 10_000 and len(client.ledger.pending()) == 1


def test_only_true_and_false_are_answers(net: Net) -> None:
    def fails(_payment: x.OpenPayment) -> bool:
        raise OSError("no route")

    clock = Clock()
    for answer in (lambda _p: 0, lambda _p: None, lambda _p: "", fails):
        client = make_client(net, Wallet(), now=clock, settlement=answer)
        clock.ahead = 0
        open_payment(client, net)
        clock.ahead = 900
        assert client.reconcile()["left"] == 1


def test_a_crash_before_sending_locks_nothing_for_good() -> None:
    ledger = x.Ledger(":memory:")
    now = time.time()
    lost = ledger.reserve("job", 10_000, 10_000, now=now, or_instead=["same job elsewhere"])
    assert code_of(lambda: ledger.check(["same job elsewhere"], 1, 10_000, now=now + HOUR - 9)) == "request_locked"
    ledger.check(["same job elsewhere"], 10_000, 10_000, now=now + HOUR + 1)
    ledger.reserve("job", 10_000, 10_000, now=now + HOUR + 1)
    assert code_of(lambda: ledger.sending(lost, "0x1")) == "reservation_lost", "and it can never be sent after that"


# --- 15: the ledger file and pinned keys ---

RESTART = """
import sys, time
import x402_buyer as x
from x402_buyer.ledger import shared_ledger
ledger = shared_ledger()
if sys.argv[1] == "spend":
    ledger.sending(ledger.reserve("job", 900_000, 1_000_000, now=time.time()), "0x" + "ab" * 32)
print(ledger.spent_micro(now=time.time()), len(ledger.pending()))
"""


def restarted(home: Path, what: str, **env: str) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "PYTHONPATH": os.pathsep.join(sys.path), **env}
    return subprocess.run([sys.executable, "-B", "-c", RESTART, what], env=env, capture_output=True, text=True)  # noqa: S603


def test_a_restart_forgets_nothing(tmp_path: Path) -> None:
    assert restarted(tmp_path, "spend").stdout.split() == ["900000", "1"]
    assert restarted(tmp_path, "look").stdout.split() == ["900000", "1"]
    file = tmp_path / ".x402-buyer" / "ledger.db"
    assert [stat.S_IMODE(p.stat().st_mode) for p in (file, file.parent)] == [0o600, 0o700]


def test_the_file_can_be_named_in_the_environment(tmp_path: Path) -> None:
    named = tmp_path / "mine.db"
    assert restarted(tmp_path, "spend", X402_BUYER_LEDGER=str(named)).stdout.split() == ["900000", "1"]
    assert named.exists() and not (tmp_path / ".x402-buyer").exists()


def test_a_ledger_that_others_can_swap_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real.db"
    x.Ledger(real).close()
    link, hard, inside = tmp_path / "link.db", tmp_path / "hard.db", tmp_path / "folder"
    link.symlink_to(real)
    (tmp_path / "dangling.db").symlink_to(tmp_path / "nowhere.db")
    inside.symlink_to(tmp_path, target_is_directory=True)
    open_to_all = tmp_path / "open"
    open_to_all.mkdir()
    open_to_all.chmod(0o777)
    bad = [link, tmp_path / "dangling.db", inside / "real.db", open_to_all / "l.db", tmp_path, tmp_path / "no" / "l.db"]
    for path in [*bad, tmp_path / "x" / ".." / "real.db", Path("..") / "l.db", "", "a\0b"]:
        assert code_of(lambda path=path: x.Ledger(path)) == "ledger_unusable", path  # type: ignore[misc]
    assert not (tmp_path / "nowhere.db").exists()
    os.link(real, hard)
    assert code_of(lambda: x.Ledger(real)) == "ledger_unusable"


def test_a_home_folder_with_a_planted_link_is_refused(tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / ".x402-buyer").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    got = restarted(tmp_path, "spend")
    assert (got.returncode != 0 and "ledger_unusable" in got.stderr) or "cannot be used" in got.stderr
    assert list((tmp_path / "elsewhere").iterdir()) == []


def test_a_damaged_ledger_stops_the_client_and_is_not_replaced(tmp_path: Path) -> None:
    file = tmp_path / "l.db"
    file.write_bytes(b"not a database, but it may have been one" * 50)
    assert code_of(lambda: x.Ledger(file)) == "ledger_unusable"
    assert file.read_bytes().startswith(b"not a database")


def test_a_ledger_file_of_before_still_counts(tmp_path: Path) -> None:
    file, now = tmp_path / "l.db", time.time()
    with sqlite3.connect(file) as db:
        db.execute(
            "CREATE TABLE payments (id TEXT PRIMARY KEY, request TEXT NOT NULL, nonce TEXT UNIQUE,"
            " amount_micro INTEGER NOT NULL, state TEXT NOT NULL, created REAL NOT NULL)"
        )
        db.execute("INSERT INTO payments VALUES ('a', 'job', '0x1', 700, 'pending_verification', ?)", (now,))
        db.execute("INSERT INTO payments VALUES ('b', 'other', '0x2', 50, 'done', ?)", (now,))
    db.close()
    for _ in range(2):
        ledger = x.Ledger(file)
        assert ledger.spent_micro(now=now + 9) == 750 and ledger.pending() == [("a", "0x1")]
        ledger.close()


def raw_key(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def test_a_seller_with_another_key_than_the_pinned_one_is_not_paid(net: Net) -> None:
    good, soon = raw_key(net.key), datetime.now(UTC) + timedelta(days=30)
    wallet = Wallet()
    client = make_client(
        net, wallet, pinned_keys={net.base: x.KeyPin((good, raw_key(Ed25519PrivateKey.generate())), soon)}
    )
    assert client.get(net.base + "/data").receipt is not None
    net.key = Ed25519PrivateKey.generate()
    assert code_of(lambda: client.get(net.base + "/data2")) == "seller_key_changed"
    net.jwks_status = 500
    assert code_of(lambda: client.get(net.base + "/data3")) == "seller_key_changed", "and not one without keys"
    assert wallet.calls == 1


def test_an_old_pin_is_no_pin(net: Net) -> None:
    past = datetime.now(UTC) - timedelta(seconds=1)
    client = make_client(net, Wallet(), pinned_keys={net.base: x.KeyPin((raw_key(net.key),), past)})
    assert code_of(lambda: client.get(net.base + "/data")) == "key_pin_expired"
    assert net.paid == []


def test_a_pin_that_could_never_match_is_refused(net: Net) -> None:
    now, key = datetime.now(UTC), raw_key(net.key)
    for make in (
        lambda: x.KeyPin((), now),
        lambda: x.KeyPin(("short",), now),
        lambda: x.KeyPin((key,), now.replace(tzinfo=None)),
        lambda: x.SpendPolicy(pinned_keys={"https://seller.example/": x.KeyPin((key,), now)}),
        lambda: x.SpendPolicy(pinned_keys={"seller.example": x.KeyPin((key,), now)}),
        lambda: x.SpendPolicy(pinned_keys={"https://seller.example": key}),  # type: ignore[dict-item]
    ):
        assert code_of(make) != "paid"


@pytest.mark.parametrize(
    ("times", "usable"), [({}, 1), ({"exp": 50}, 0), ({"nbf": 150}, 0), ({"nbf": 50, "exp": 150}, 1)]
)
def test_a_published_key_has_its_own_times(times: Json, usable: int) -> None:
    entry = {"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": raw_key(Ed25519PrivateKey.generate()), **times}
    raw = json.dumps({"keys": [entry]}).encode()
    assert len(x.PublicKeySet.from_json(raw).keys) == 1, "an old receipt can still be checked"
    if usable:
        assert len(x.PublicKeySet.from_json(raw, now=100).keys) == 1
    else:
        assert code_of(lambda: x.PublicKeySet.from_json(raw, now=100)) == "bad_jwks"


def test_a_time_that_is_no_number_is_refused() -> None:
    for wrong in (None, True, "50"):
        entry: Any = {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "k1",
            "x": raw_key(Ed25519PrivateKey.generate()),
            "exp": wrong,
        }
        raw = json.dumps({"keys": [entry]}).encode()
        assert code_of(partial(x.PublicKeySet.from_json, raw, now=100)) == "bad_jwks"
