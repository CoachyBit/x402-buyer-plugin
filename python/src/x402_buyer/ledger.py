"""Remembers every signed payment, so that caps and locks hold across threads, processes and restarts.

A signed payment counts against the daily cap from the moment it is reserved. A seller saying "not charged" does not
free the amount, because the seller still holds a valid signature. It is free again when `resolve(..., moved=False)` or
`reconcile` says that the chain never saw it, or 24 hours after its deadline: later than that it cannot have moved any
money of the last 24 hours. Its request stays locked until one of the first two has an answer.
"""

from __future__ import annotations

import logging
import math
import os
import sqlite3
import stat
import threading
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .errors import MalformedInputError, PaymentRefusedError
from .patterns import is_whole

DAY_SECONDS = 86_400
RESERVED, PENDING, DONE = "reserved", "pending_verification", "done"
RESERVED_SECONDS = 3_600
"""A reservation whose wallet has not answered by then is dropped. Nothing was sent for it."""
SETTLE_SECONDS = 600
"""So long after its deadline a payment is left alone, before the chain is asked whether it was used."""
PATH_VARIABLE = "X402_BUYER_LEDGER"
_MEMORY = ":memory:"
_ADDED = (("payer", "TEXT"), ("network", "TEXT"), ("expires", "REAL"))

_log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class OpenPayment:
    """A payment that was signed and sent, and nobody has said yet whether it moved any money."""

    id: str
    nonce: str | None
    payer: str | None
    network: str | None
    expires: float | None
    amount_micro: int


def default_path() -> Path:
    """The file in `X402_BUYER_LEDGER`, or `.x402-buyer/ledger.db` in your home folder."""
    given = os.environ.get(PATH_VARIABLE)
    return Path(given) if given else Path.home() / ".x402-buyer" / "ledger.db"


def _unusable(why: str) -> MalformedInputError:
    return MalformedInputError(f"the ledger file cannot be used: {why}", code="ledger_unusable")


def _private_file(path: Path) -> Path:
    """Make the file if it is missing, for you alone. Refuses one that somebody else could have made or can swap."""
    if ".." in path.parts or "\0" in str(path) or path.name in ("", "."):
        raise _unusable("its path has to be plain, without ..")
    path = path.absolute()
    mine = getattr(os, "getuid", lambda: None)()
    try:
        folder = path.parent.lstat()
        if not stat.S_ISDIR(folder.st_mode):
            raise _unusable("its folder is a link or no folder")
        if mine is not None and (folder.st_uid not in (mine, 0) or folder.st_mode & stat.S_IWOTH):
            raise _unusable("others can write to its folder")
        opened = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            file = os.fstat(opened)
            if path.is_symlink() or not stat.S_ISREG(file.st_mode) or file.st_nlink != 1:
                raise _unusable("it is a link or no file")
            if mine is not None and file.st_uid != mine:
                raise _unusable("it belongs to somebody else")
            if mine is not None and file.st_mode & 0o077:
                os.fchmod(opened, 0o600)
        finally:
            os.close(opened)
    except OSError as exc:
        raise _unusable(type(exc).__name__) from exc
    return path


class Ledger:
    """SQLite. Without a path it is the file of `default_path()`, so that a restart forgets nothing.

    `Ledger(":memory:")` is for tests: its caps and locks end with the process.
    """

    def __init__(self, path: Path | str | None = None) -> None:
        self._lock = threading.Lock()
        if path is None:
            path = default_path()
            if PATH_VARIABLE not in os.environ:
                try:
                    path.parent.mkdir(mode=0o700, exist_ok=True)
                except OSError as exc:
                    raise _unusable(type(exc).__name__) from exc
        if str(path) != _MEMORY:
            path = _private_file(Path(path))
        try:
            self._db = sqlite3.connect(str(path), timeout=5.0, isolation_level=None, check_same_thread=False)
            with self._write() as db:
                self._make_tables(db)
        except sqlite3.DatabaseError as exc:  # never go on without the payments that may be in it
            raise _unusable(type(exc).__name__) from exc

    @staticmethod
    def _make_tables(db: sqlite3.Connection) -> None:
        db.execute(
            "CREATE TABLE IF NOT EXISTS payments (id TEXT PRIMARY KEY, request TEXT NOT NULL, nonce TEXT UNIQUE,"
            " amount_micro INTEGER NOT NULL, state TEXT NOT NULL, created REAL NOT NULL)"
        )
        have = {row[1] for row in db.execute("PRAGMA table_info(payments)")}
        for name, kind in _ADDED:
            if name not in have:
                db.execute(f"ALTER TABLE payments ADD COLUMN {name} {kind}")
        db.execute("CREATE INDEX IF NOT EXISTS payments_created ON payments (created)")
        # Every seller that could do the job of an open payment. Kept with the payment, because a retry may name others.
        db.execute(
            "CREATE TABLE IF NOT EXISTS payment_locks (payment_id TEXT NOT NULL, request TEXT NOT NULL,"
            " PRIMARY KEY (request, payment_id))"
        )

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
                self._db.execute("COMMIT")
            except BaseException:  # also when COMMIT fails, or the file would stay locked for everyone
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def reserve(
        self, request: str, amount_micro: int, daily_cap_micro: int, *, now: float, or_instead: Sequence[str] = ()
    ) -> str:
        """Set the amount aside and return the payment id. Raises when the cap or a lock is in the way.

        `or_instead`: requests that would do the same job at another seller. They are all locked with this payment.
        """
        keys = tuple(dict.fromkeys((request, *or_instead)))
        with self._write() as db:
            if math.isfinite(now):  # a crash between here and `sending` leaves one that nobody will ever send
                stale = (RESERVED, now - RESERVED_SECONDS)
                old = "SELECT id FROM payments WHERE state = ? AND created <= ?"
                db.execute(f"DELETE FROM payment_locks WHERE payment_id IN ({old})", stale)  # noqa: S608 - our own text
                db.execute("DELETE FROM payments WHERE state = ? AND created <= ?", stale)
            self._refuse(db, keys, amount_micro, daily_cap_micro, now)
            payment_id = uuid.uuid4().hex
            db.execute(
                "INSERT INTO payments (id, request, amount_micro, state, created) VALUES (?, ?, ?, ?, ?)",
                (payment_id, request, amount_micro, RESERVED, now),
            )
            db.executemany("INSERT INTO payment_locks VALUES (?, ?)", [(payment_id, key) for key in keys])
        return payment_id

    def check(self, keys: Sequence[str], amount_micro: int, daily_cap_micro: int, *, now: float) -> None:
        """Raise what `reserve` would raise now, without setting anything aside."""
        with self._lock:
            self._refuse(self._db, keys, amount_micro, daily_cap_micro, now)

    def _refuse(self, db: sqlite3.Connection, keys: Sequence[str], amount: int, daily_cap: int, now: float) -> None:
        if not is_whole(amount, low=1):  # one below 0 would make room under the cap
            raise MalformedInputError("the amount is a whole number above 0")
        stale = now - RESERVED_SECONDS  # `reserve` removes these; until then they lock nothing
        locked = any(
            db.execute(
                "SELECT 1 FROM payment_locks WHERE request = ? AND payment_id NOT IN"
                " (SELECT id FROM payments WHERE state = ? AND created <= ?)",
                (key, RESERVED, stale),
            ).fetchone()
            or db.execute(
                "SELECT 1 FROM payments WHERE request = ? AND state != ? AND NOT (state = ? AND created <= ?)",
                (key, DONE, RESERVED, stale),
            ).fetchone()
            for key in keys
        )
        if locked:
            raise PaymentRefusedError("an earlier payment for this request is not settled", code="request_locked")
        # Written this way round so that a cap or a time that is not a number is refused.
        if not math.isfinite(now) or not self._spent(db, now) + amount <= daily_cap:
            raise PaymentRefusedError("this would go over your daily cap", code="over_daily_cap")

    def sending(
        self,
        payment_id: str,
        nonce: str,
        *,
        payer: str | None = None,
        network: str | None = None,
        expires: float | None = None,
    ) -> None:
        """Lock the request just before the signed payment leaves, so that a crash cannot lose it.

        The rest is what `reconcile` needs to look the payment up. `expires` is its `validBefore`.
        """
        try:
            with self._write() as db:
                found = db.execute(
                    "UPDATE payments SET nonce = ?, state = ?, payer = ?, network = ?, expires = ?"
                    " WHERE id = ? AND state = ?",
                    (nonce, PENDING, payer, network, expires, payment_id, RESERVED),
                )
                if found.rowcount != 1:
                    raise PaymentRefusedError("the reservation was removed meanwhile", code="reservation_lost")
        except sqlite3.IntegrityError as exc:
            raise PaymentRefusedError("the payer used a nonce for the second time", code="nonce_reused") from exc

    def done(self, payment_id: str) -> bool:
        """The answer arrived. The amount keeps counting for 24 hours. False: there is no such open payment."""
        with self._write() as db:
            found = db.execute("UPDATE payments SET state = ? WHERE id = ? AND state != ?", (DONE, payment_id, DONE))
            db.execute("DELETE FROM payment_locks WHERE payment_id = ?", (payment_id,))
            return found.rowcount == 1

    def drop(self, payment_id: str) -> bool:
        """Nothing was signed, or the chain shows that the signature was not used and has expired."""
        with self._write() as db:
            found = db.execute("DELETE FROM payments WHERE id = ? AND state != ?", (payment_id, DONE))
            if found.rowcount == 1:
                db.execute("DELETE FROM payment_locks WHERE payment_id = ?", (payment_id,))
            return found.rowcount == 1

    def resolve(self, payment_id: str, *, moved: bool) -> None:
        """Unlock a request after you have looked its nonce up on chain.

        `moved=False` frees the amount. Only say so when the signature has expired and the nonce was not used. A payment
        that is already settled cannot be freed.
        """
        if not isinstance(moved, bool):  # a missing lookup result must not free a payment
            raise MalformedInputError("moved is True or False")
        if not (self.done(payment_id) if moved else self.drop(payment_id)):
            raise MalformedInputError("there is no such open payment", code="unknown_payment")

    def overdue(self, *, now: float, at_most: int = 20) -> list[OpenPayment]:
        """Open payments whose deadline is over, so that the chain has the last word on them. In no fixed order."""
        with self._lock:
            rows = self._db.execute(
                "SELECT id, nonce, payer, network, expires, amount_micro FROM payments"
                " WHERE state = ? AND expires <= ? ORDER BY random() LIMIT ?",
                (PENDING, now - SETTLE_SECONDS, at_most),
            ).fetchall()
        return [OpenPayment(*row) for row in rows]

    def reconcile(
        self, was_used: Callable[[OpenPayment], bool | None], *, now: float, at_most: int = 20
    ) -> dict[str, int]:
        """Ask `was_used`, for example a `ChainCheck`, about every overdue payment.

        True settles it: its request is free, and its amount counts for 24 hours. False takes it out of the cap. After
        anything else, also an error, it stays as it is. Returns how many were settled, freed and left.
        """
        result = {"settled": 0, "freed": 0, "left": 0}
        for payment in self.overdue(now=now, at_most=at_most):
            try:
                used = was_used(payment)
            except Exception as exc:  # no answer is not "not used"
                _log.warning("an open payment could not be looked up: %s", type(exc).__name__)
                used = None
            if used is True:
                self.done(payment.id)
            elif used is False:
                self.drop(payment.id)
            result["settled" if used is True else "freed" if used is False else "left"] += 1
        return result

    def pending(self) -> list[tuple[str, str | None]]:
        """(payment id, nonce) of everything that is open. Without a nonce, no payment has been sent yet."""
        with self._lock:
            rows = self._db.execute(
                "SELECT id, nonce FROM payments WHERE state IN (?, ?) ORDER BY created", (RESERVED, PENDING)
            ).fetchall()
        return [(str(row[0]), row[1]) for row in rows]

    def spent_micro(self, *, now: float) -> int:
        """Signed in the last 24 hours, plus what is open and can still move money, or could in the last 24 hours."""
        with self._lock:
            return self._spent(self._db, now)

    @staticmethod
    def _spent(db: sqlite3.Connection, now: float) -> int:
        day = now - DAY_SECONDS
        row = db.execute(
            "SELECT COALESCE(SUM(amount_micro), 0) FROM payments WHERE NOT (state = ? AND created <= ?)"
            " AND (created > ? OR (state = ? AND COALESCE(expires, created + ?) > ?))",
            (RESERVED, now - RESERVED_SECONDS, day, PENDING, DAY_SECONDS, day),
        ).fetchone()
        return int(row[0])

    def close(self) -> None:
        """Close the database."""
        with self._lock:
            self._db.close()


_shared_lock = threading.Lock()
_shared: list[Ledger] = []


def shared_ledger() -> Ledger:
    """The ledger in the file of `default_path()`, which every client uses unless it is given another one."""
    with _shared_lock:
        if not _shared:
            _shared.append(Ledger())
        return _shared[0]
