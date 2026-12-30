from __future__ import annotations

import json
from pathlib import Path

import pytest
from helpers import Net, offer, running

from x402_buyer.cli import main

VECTORS = Path(__file__).resolve().parents[2] / "docs" / "examples"


def verify(net: Net, *more: str) -> int:
    return main(["--verify", net.base + "/data", "--allow-local", "--router", net.base, *more])


def test_verify_never_pays(capsys: pytest.CaptureFixture[str]) -> None:
    with running(Net()) as net:
        assert verify(net) == 0
        shown = json.loads(capsys.readouterr().out)
        assert (shown["ok"], shown["price_usd"], shown["lookup"]) == (True, "0.010000", "safe")
        assert verify(net, "--max-usd", "0.001") == 1
        assert json.loads(capsys.readouterr().out)["reason"] == "over_call_cap"
        net.offers = [offer(asset="0x\n\x1b[2J")]
        assert verify(net) == 1
        out = capsys.readouterr().out
        assert "\x1b" not in out and out.count("\n") == 1
        net.offers, net.unsafe_paths = [offer()], ("/data",)
        assert verify(net) == 1
        assert main(["--verify", net.base + "/free", "--allow-local"]) == 1
        assert net.paid == []
        assert main(["--verify", net.base + "/data"]) == 1, "a local address needs --allow-local"
        assert verify(net, "--max-usd", "lots") == 2
    assert main(["--verify", "http://127.0.0.1:1/", "--allow-local"]) == 3
    capsys.readouterr()


def test_saved_receipts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for name, code in (("valid-paid", 0), ("tampered-body", 1), ("forged-alg-none", 1), ("expired", 1)):
        vector = json.loads((VECTORS / f"{name}.vector.json").read_text())
        (tmp_path / "r").write_text(vector["receipt"] + "\n")
        (tmp_path / "b").write_text(vector["body"])
        files = ["--receipt", str(tmp_path / "r"), "--body", str(tmp_path / "b"), "--jwks", str(VECTORS / "jwks.json")]
        assert main([*files, "--at", vector["now"]]) == code, name
        assert main([*files, "--at", "2026-01-01"]) == 2
        assert json.loads(capsys.readouterr().out)["ok"] is (code == 0)
    assert main(["--receipt", "/nothing", "--body", "/nothing", "--jwks", "/nothing"]) == 2
    with pytest.raises(SystemExit) as caught:
        main(["--receipt", "x"])
    assert caught.value.code == 2
