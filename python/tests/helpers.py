"""A pretend seller, router and wallet on free local ports. No real money, key or address."""

from __future__ import annotations

import base64
import http.client
import json
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from socketserver import ThreadingMixIn
from typing import Any
from urllib.parse import urlsplit
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import x402_buyer as x

BASE = "eip155:8453"
WALLET = "0x" + "Cd" * 20
BODY = b'{"results":[1]}'
Json = dict[str, Any]


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def offer(**changes: object) -> Json:
    good: Json = {
        "scheme": "exact",
        "network": BASE,
        "asset": x.USDC[BASE],
        "amount": "10000",
        "payTo": WALLET,
        "maxTimeoutSeconds": 60,
        "extra": {"name": "USD Coin", "version": "2"},
    }
    return {**good, **changes}


@dataclass
class Wallet:
    """Signs nothing real. `change` edits the authorization, to play a wrong or hostile wallet."""

    calls: int = 0
    change: Json = field(default_factory=dict)
    accepted: Json | None = None
    signature: object = "0x" + "5a" * 65

    def __call__(self, terms: x.PaymentTerms, /) -> str:
        self.calls += 1
        signed = {
            "from": "0x" + "ee" * 20,
            "to": terms.pay_to,
            "value": str(terms.amount_micro),
            "validAfter": "0",
            "validBefore": str(int(time.time()) + terms.timeout_seconds),
            "nonce": "0x" + secrets.token_hex(32),
            **self.change,
        }
        accepted = self.accepted if self.accepted is not None else terms.raw
        doc = {
            "x402Version": 2,
            "accepted": accepted,
            "payload": {"signature": self.signature, "authorization": signed},
        }
        return base64.b64encode(json.dumps(doc).encode()).decode()


@dataclass
class Net:
    """One server that plays the router (/api/x402pilot, /v1/route) and a seller (every other path)."""

    base: str = ""
    offers: list[Json] = field(default_factory=lambda: [offer()])
    router_status: int = 200
    router_answer: object = field(default_factory=lambda: {"data": {"safe_to_pay": True}})
    """An answer, or a function that makes one from the parameters of the question."""
    offers_for: Callable[[str, bytes], list[Json] | None] | None = None
    """For a seller whose price depends on the query and the body. None: it answers 422 and names no price."""
    unsafe_paths: tuple[str, ...] = ()
    questions: list[Json] = field(default_factory=list)
    router_headers: list[Json] = field(default_factory=list)
    paid: list[Json] = field(default_factory=list)
    seen: list[tuple[str, str | None]] = field(default_factory=list)
    status: int = 200
    delay: float = 0.0
    body: bytes = BODY
    sent_body: bytes | None = None
    refund_reason: str | None = None
    receipt: bool = True
    claims: Callable[[Json], None] = lambda _c: None
    key: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate)
    jwks_status: int = 200

    def sign(self, path: str, payment: Json) -> str:
        terms, signed = payment["accepted"], payment["payload"]["authorization"]
        free = self.refund_reason is not None
        claims: Json = {
            "iss": self.base,
            "iat": int(time.time()),
            "proof_of_payment": {
                "rail": "x402_exact",
                "chain": terms["network"],
                "asset": terms["asset"],
                "amount_atomic": "0" if free else terms["amount"],
                "payment_identifier": signed["nonce"],
            },
            "proof_of_sale": {"order_id": "ord_1", "resource": path},
            "proof_of_data": {"payload_sha256": x.payload_sha256(self.body)},
        }
        if free:
            claims["proof_of_sale"]["refund_reason"] = self.refund_reason
        else:
            claims["proof_of_payment"]["payment_ref"] = "0x" + "11" * 32
            claims["proof_of_sale"]["settled_at"] = "2026-01-02T03:04:05Z"
        self.claims(claims)
        head = {"alg": "EdDSA", "kid": "k1", "typ": "x402-receipt+jwt"}
        start = ".".join(b64u(json.dumps(p).encode()) for p in (head, claims))
        return start + "." + b64u(self.key.sign(start.encode()))

    def app(self, environ: Json, start: Callable[..., object]) -> Iterable[bytes]:
        path = environ["PATH_INFO"]
        body = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
        if path in ("/api/x402pilot", "/v1/route"):
            question = json.loads(body)
            self.questions.append(question)
            self.router_headers.append(
                {"key": environ.get("HTTP_X_API_KEY"), "auth": environ.get("HTTP_AUTHORIZATION")}
            )
            answer = self.router_answer(question["params"]) if callable(self.router_answer) else self.router_answer
            if urlsplit(question["params"]["url"]).path in self.unsafe_paths:
                answer = {"data": {"safe_to_pay": False}}
            start(f"{self.router_status} X", [])
            return [json.dumps(answer).encode()]
        if path == "/.well-known/jwks.json":
            raw = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            start(f"{self.jwks_status} X", [])
            return [json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": b64u(raw)}]}).encode()]
        if path == "/free":
            start("200 OK", [])
            return [b"free"]
        self.seen.append((path, environ.get("HTTP_AUTHORIZATION")))
        header = environ.get("HTTP_PAYMENT_SIGNATURE")
        if header is None:
            offers = self.offers_for(environ.get("QUERY_STRING", ""), body) if self.offers_for else self.offers
            if self.offers_for and offers is None:
                start("422 Unprocessable Content", [])
                return [b"{}"]
            challenge = json.dumps({"x402Version": 2, "accepts": offers}).encode()
            start("402 Payment Required", [("PAYMENT-REQUIRED", base64.b64encode(challenge).decode())])
            return [challenge]
        payment = json.loads(base64.b64decode(header))
        self.paid.append(payment)
        time.sleep(self.delay)
        headers = [("X-x402-Proof", self.sign(path, payment))] if self.receipt else []
        start(f"{self.status} X", [*headers, ("Location", "http://127.0.0.1:1/")] if self.status == 302 else headers)
        return [self.sent_body if self.sent_body is not None else self.body]


def like_the_gateway(params: Json) -> Json:
    """The guard of apix402data.com, cut down to its rules about price and wallets. It asks the seller itself.

    As there: a POST has an empty JSON object as body, every offer has to be under the limit and pay a named wallet,
    whatever is not a 402 is "not safe", and a list of wallets that it cannot read is an error without a verdict.
    """

    def norm(wallet: str) -> str:
        wallet = "0x" + wallet if re.fullmatch(r"[0-9a-fA-F]{40}", wallet) else wallet
        return wallet.lower() if wallet.startswith("0x") else wallet

    named = {norm(w) for w in params["expected_pay_to"].split(",")}
    readable = re.compile(r"0x[0-9a-f]{40}|[1-9A-HJ-NP-Za-km-z]{32,44}")
    if len(params["expected_pay_to"]) > 400 or not all(readable.fullmatch(w) for w in named):
        return {"error": "expected_pay_to must be one or more EVM or Solana addresses"}
    parts = urlsplit(params["url"])
    connection = http.client.HTTPConnection(parts.netloc, timeout=5)
    body = b"{}" if params["method"] == "POST" else None
    connection.request(params["method"], parts.path + ("?" + parts.query if parts.query else ""), body)
    answer = connection.getresponse()
    text = answer.read()
    connection.close()
    offers = json.loads(text)["accepts"] if answer.status == 402 else []
    checks = {
        "returns_402": answer.status == 402,
        "spend_cap_safe": bool(offers) and all(int(o["amount"]) <= params["max_acceptable_usd"] * 1e6 for o in offers),
        "payee_consistent": all(norm(o["payTo"]) in named for o in offers),
        "bad_actor_clean": True,
        "prompt_injection_clean": True,
        "wallet_unchanged": True,
        "siwx_origin_valid": True,
    }
    seen = [{"network": o["network"], "payTo": o["payTo"]} for o in offers]
    data = {"safe_to_pay": all(checks.values()), "checks": checks, "probe": {"status": answer.status}}
    return {"ok": True, "data": {**data, "accepts_summary": seen}}


class _Threaded(ThreadingMixIn, WSGIServer):
    """A slow answer does not hold up the next request."""

    daemon_threads = True


class _Quiet(WSGIRequestHandler):
    def log_message(self, *_args: object) -> None:
        """Keep test output clean."""


@contextmanager
def serve(app: Callable[..., Iterable[bytes]]) -> Iterator[str]:
    """Run a WSGI application on a free local port and give its address."""
    server = make_server("127.0.0.1", 0, app, _Threaded, _Quiet)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


@contextmanager
def running(net: Net) -> Iterator[Net]:
    with serve(net.app) as base:
        net.base = base
        yield net


def make_client(net: Net, wallet: Wallet, **changes: Any) -> x.X402Client:
    policy = x.SpendPolicy(**{k: changes.pop(k) for k in list(changes) if k in x.SpendPolicy.__slots__})
    changes.setdefault("router", x.Router(net.base))
    changes.setdefault("ledger", x.Ledger(":memory:"))
    limits = x.FetchLimits(allow_local=True, read_seconds=0.3)
    return x.X402Client(wallet, policy, limits=limits, **changes)
