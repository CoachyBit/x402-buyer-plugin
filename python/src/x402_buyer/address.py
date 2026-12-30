"""One spelling for each address, so that the same request cannot be paid twice under two names.

What two programs could read differently is refused: spaces, characters that need encoding, dot segments, user names,
and numbers for a host that are not a plain IPv4 address. The Node package has the same rules and the same test file.
"""

from __future__ import annotations

import ipaddress
import re
import string
from dataclasses import dataclass

from .errors import PaymentRefusedError

_PARTS = re.compile(
    r"(?P<scheme>https?)://(?P<host>[a-z0-9._-]+|\[[0-9a-f:]+\])(?::(?P<port>[0-9]{1,5}))?"
    r"(?P<path>/[^?#]*)?(?:\?(?P<query>[^#]*))?(?:#.*)?",
    re.IGNORECASE | re.ASCII | re.DOTALL,
)
_TEXT = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*")
_ENCODED = re.compile(r"%([0-9A-Fa-f]{2})")
_PLAIN = frozenset(string.ascii_letters + string.digits + "-._~")
_NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*")


@dataclass(frozen=True, slots=True)
class Address:
    """`url` is what is sent and what is locked. `origin` and `path` are what a receipt has to name."""

    url: str
    origin: str
    host: str
    path: str


def _refuse() -> PaymentRefusedError:
    return PaymentRefusedError("the address cannot be read in only one way", code="bad_url")


def read_host(text: str) -> str:
    """The one spelling of a host, or PaymentRefusedError. An entry of a domain list has to pass the same rule."""
    host = text.lower()
    if host.startswith("["):
        try:
            address = ipaddress.IPv6Address(host[1:-1])
        except ValueError as exc:
            raise _refuse() from exc
        if address.ipv4_mapped is not None:
            raise _refuse()
        return f"[{address.compressed}]"
    host = host.removesuffix(".")
    if not host or "" in host.split("."):
        raise _refuse()
    if _NUMBER.fullmatch(host.rsplit(".", 1)[-1]):
        try:
            return str(ipaddress.IPv4Address(host))
        except ValueError as exc:
            raise _refuse() from exc
    return host


def _same_spelling(text: str) -> str:
    """Decode what needs no encoding and write the rest in upper case (RFC 3986, 6.2.2)."""

    def one(match: re.Match[str]) -> str:
        char = chr(int(match[1], 16))
        return char if char in _PLAIN else match[0].upper()

    return _ENCODED.sub(one, text)


def read_address(url: str) -> Address:
    """The one spelling of an http or https address, or PaymentRefusedError with the code `bad_url`."""
    parts = _PARTS.fullmatch(url) if len(url) <= 8_192 else None
    if parts is None:
        raise _refuse()
    path, query = parts["path"] or "/", parts["query"] or ""
    if not _TEXT.fullmatch(path) or not _TEXT.fullmatch(query):
        raise _refuse()
    path, query = _same_spelling(path), _same_spelling(query)
    if {".", ".."} & set(path.split("/")):
        raise _refuse()
    scheme, host = parts["scheme"].lower(), read_host(parts["host"])
    port = int(parts["port"]) if parts["port"] else None
    if port is not None and not 0 < port < 65_536:
        raise _refuse()
    default = 443 if scheme == "https" else 80
    origin = f"{scheme}://{host}" + ("" if port in (None, default) else f":{port}")
    return Address(origin + path + (f"?{query}" if query else ""), origin, host.strip("[]"), path)
