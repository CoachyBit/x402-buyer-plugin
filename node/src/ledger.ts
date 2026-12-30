/**
 * Remembers every signed payment, so that caps and locks hold across calls, processes and restarts.
 *
 * A signed payment counts against the daily cap from the moment it is reserved. A seller saying "not charged" does not
 * free the amount, because the seller still holds a valid signature. It is free again when `resolve(id, false)` or
 * `reconcile` says that the chain never saw it, or 24 hours after its deadline: later than that it cannot have moved any
 * money of the last 24 hours. Its request stays locked until one of the first two has an answer.
 */
import { randomUUID } from "node:crypto";
import { closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdirSync, openSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve as absolute, sep } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { PaymentRefusedError, X402BuyerError } from "./errors.ts";
import { isWhole } from "./patterns.ts";

const DAY_SECONDS = 86_400;
/** A reservation whose wallet has not answered by then is dropped. Nothing was sent for it. */
const RESERVED_SECONDS = 3_600;
/** So long after its deadline a payment is left alone, before the chain is asked whether it was used. */
const SETTLE_SECONDS = 600;
const ADDED = [
  ["payer", "TEXT"],
  ["network", "TEXT"],
  ["expires", "REAL"],
] as const;

/** A payment that was signed and sent, and nobody has said yet whether it moved any money. */
export interface OpenPayment {
  readonly id: string;
  readonly nonce: string | null;
  readonly payer: string | null;
  readonly network: string | null;
  /** Its `validBefore`, in seconds. */
  readonly expires: number | null;
  readonly amountMicro: number;
}

/** The file in `X402_BUYER_LEDGER`, or `.x402-buyer/ledger.db` in your home folder. The Python package uses the same. */
export function defaultPath(): string {
  return process.env["X402_BUYER_LEDGER"] || join(homedir(), ".x402-buyer", "ledger.db");
}

function unusable(why: string): X402BuyerError {
  return new X402BuyerError("ledger_unusable", `the ledger file cannot be used: ${why}`);
}

/** Makes the file if it is missing, for you alone. Refuses one that somebody else could have made or can swap. */
function privateFile(given: string): string {
  if (given.split(/[/\\]/).includes("..") || given.includes("\0") || ["", "."].includes(basename(given)) || given.endsWith(sep)) {
    throw unusable("its path has to be plain, without ..");
  }
  const path = absolute(given);
  const mine = process.getuid?.();
  try {
    const folder = lstatSync(dirname(path));
    if (!folder.isDirectory()) throw unusable("its folder is a link or no folder");
    if (mine !== undefined && (![mine, 0].includes(folder.uid) || (folder.mode & 0o002) !== 0)) {
      throw unusable("others can write to its folder");
    }
    const opened = openSync(path, constants.O_RDWR | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0), 0o600);
    try {
      const file = fstatSync(opened);
      if (lstatSync(path).isSymbolicLink() || !file.isFile() || file.nlink !== 1) throw unusable("it is a link or no file");
      if (mine !== undefined && file.uid !== mine) throw unusable("it belongs to somebody else");
      if (mine !== undefined && (file.mode & 0o077) !== 0) fchmodSync(opened, 0o600);
    } finally {
      closeSync(opened);
    }
  } catch (error) {
    throw error instanceof X402BuyerError ? error : unusable("it cannot be opened");
  }
  return path;
}

export class Ledger {
  readonly #db: DatabaseSync;

  /**
   * SQLite. Without a path it is the file of `defaultPath()`, so that a restart forgets nothing. `":memory:"` is for tests:
   * its caps and locks end with the process. The tables are the same as in the Python package.
   */
  constructor(path?: string) {
    if (path !== undefined && typeof path !== "string") throw unusable("its path is a text");
    if (path === undefined && !process.env["X402_BUYER_LEDGER"]) {
      try {
        mkdirSync(dirname(defaultPath()), { mode: 0o700 });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw unusable("its folder cannot be made");
      }
    }
    const file = path ?? defaultPath();
    try {
      this.#db = new DatabaseSync(file === ":memory:" ? file : privateFile(file), { timeout: 5000 });
      this.#write(() => {
        this.#makeTables();
      });
    } catch (error) {
      // Never go on without the payments that may be in it.
      throw error instanceof X402BuyerError ? error : unusable("it is not a database that can be written");
    }
  }

  #makeTables(): void {
    this.#db.exec(
      "CREATE TABLE IF NOT EXISTS payments (id TEXT PRIMARY KEY, request TEXT NOT NULL, nonce TEXT UNIQUE," +
        " amount_micro INTEGER NOT NULL, state TEXT NOT NULL, created REAL NOT NULL)",
    );
    const have = this.#db.prepare("PRAGMA table_info(payments)").all().map((row) => row["name"]);
    for (const [name, kind] of ADDED) {
      if (!have.includes(name)) this.#db.exec(`ALTER TABLE payments ADD COLUMN ${name} ${kind}`);
    }
    this.#db.exec(
      "CREATE INDEX IF NOT EXISTS payments_created ON payments (created);" +
        // Every seller that could do the job of an open payment. Kept with it, because a retry may name others.
        "CREATE TABLE IF NOT EXISTS payment_locks (payment_id TEXT NOT NULL, request TEXT NOT NULL," +
        " PRIMARY KEY (request, payment_id))",
    );
  }

  #write<T>(work: () => T): T {
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      const result = work();
      this.#db.exec("COMMIT");
      return result;
    } catch (error) {
      if (this.#db.isTransaction) this.#db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * Sets the amount aside and returns the payment id. Throws when the cap or a lock is in the way.
   *
   * `orInstead`: requests that would do the same job at another seller. They are all locked with this payment.
   */
  reserve(
    request: string,
    amountMicro: number,
    dailyCapMicro: number,
    nowSeconds: number,
    orInstead: readonly string[] = [],
  ): string {
    const keys = [...new Set([request, ...orInstead])];
    return this.#write(() => {
      if (Number.isFinite(nowSeconds)) {
        // A crash between here and `sending` leaves one that nobody will ever send.
        const stale = "FROM payments WHERE state = 'reserved' AND created <= ?";
        const before = nowSeconds - RESERVED_SECONDS;
        this.#db.prepare(`DELETE FROM payment_locks WHERE payment_id IN (SELECT id ${stale})`).run(before);
        this.#db.prepare(`DELETE ${stale}`).run(before);
      }
      this.check(keys, amountMicro, dailyCapMicro, nowSeconds);
      const id = randomUUID().replaceAll("-", "");
      this.#db
        .prepare("INSERT INTO payments (id, request, amount_micro, state, created) VALUES (?, ?, ?, 'reserved', ?)")
        .run(id, request, amountMicro, nowSeconds);
      const lock = this.#db.prepare("INSERT INTO payment_locks VALUES (?, ?)");
      for (const key of keys) lock.run(id, key);
      return id;
    });
  }

  /** Throws what `reserve` would throw now, without setting anything aside. */
  check(keys: readonly string[], amountMicro: number, dailyCapMicro: number, nowSeconds: number): void {
    if (!isWhole(amountMicro, 1)) {
      // One below 0 would make room under the cap.
      throw new X402BuyerError("malformed_input", "the amount is a whole number above 0");
    }
    const stale = nowSeconds - RESERVED_SECONDS; // `reserve` removes these; until then they lock nothing
    const locked = this.#db.prepare(
      "SELECT 1 FROM payment_locks WHERE request = ? AND payment_id NOT IN" +
        " (SELECT id FROM payments WHERE state = 'reserved' AND created <= ?)",
    );
    const open = this.#db.prepare(
      "SELECT 1 FROM payments WHERE request = ? AND state != 'done' AND NOT (state = 'reserved' AND created <= ?)",
    );
    if (keys.some((key) => locked.get(key, stale) !== undefined || open.get(key, stale) !== undefined)) {
      throw new PaymentRefusedError("request_locked", "an earlier payment for this request is not settled");
    }
    // Written this way round so that a cap or a time that is not a number is refused.
    if (!(this.spentMicro(nowSeconds) + amountMicro <= dailyCapMicro) || !Number.isFinite(nowSeconds)) {
      throw new PaymentRefusedError("over_daily_cap", "this would go over your daily cap");
    }
  }

  /**
   * Locks the request just before the signed payment leaves, so that a crash cannot lose it. The rest is what `reconcile`
   * needs to look the payment up.
   */
  sending(id: string, nonce: string, more: Partial<Pick<OpenPayment, "payer" | "network" | "expires">> = {}): void {
    if (this.#db.prepare("SELECT 1 FROM payments WHERE nonce = ?").get(nonce)) {
      throw new PaymentRefusedError("nonce_reused", "the payer used a nonce for the second time");
    }
    const { changes } = this.#db
      .prepare(
        "UPDATE payments SET nonce = ?, state = 'pending_verification', payer = ?, network = ?, expires = ?" +
          " WHERE id = ? AND state = 'reserved'",
      )
      .run(nonce, more.payer ?? null, more.network ?? null, more.expires ?? null, id);
    if (Number(changes) !== 1) {
      throw new PaymentRefusedError("reservation_lost", "the reservation was removed meanwhile");
    }
  }

  /** The answer arrived. The amount keeps counting for 24 hours. */
  done(id: string): void {
    this.#write(() => {
      this.#db.prepare("UPDATE payments SET state = 'done' WHERE id = ?").run(id);
      this.#db.prepare("DELETE FROM payment_locks WHERE payment_id = ?").run(id);
    });
  }

  /** Nothing was sent. A settled payment stays. */
  drop(id: string): void {
    this.#write(() => {
      const { changes } = this.#db.prepare("DELETE FROM payments WHERE id = ? AND state != 'done'").run(id);
      if (Number(changes) === 1) this.#db.prepare("DELETE FROM payment_locks WHERE payment_id = ?").run(id);
    });
  }

  /**
   * Unlocks a request after you have looked its nonce up on chain. `moved: false` frees the amount. Only say so when
   * the signature has expired and the nonce was not used. A payment that is already settled cannot be freed.
   */
  resolve(id: string, moved: boolean): void {
    if (typeof moved !== "boolean") {
      // A forgotten argument or a missing lookup result must not free a payment.
      throw new X402BuyerError("malformed_input", "moved is true or false");
    }
    if (!this.#db.prepare("SELECT 1 FROM payments WHERE id = ? AND state != 'done'").get(id)) {
      throw new X402BuyerError("unknown_payment", "there is no such open payment");
    }
    if (moved) this.done(id);
    else this.drop(id);
  }

  /** Open payments whose deadline is over, so that the chain has the last word on them. In no fixed order. */
  overdue(nowSeconds: number, atMost = 20): OpenPayment[] {
    const rows = this.#db
      .prepare(
        "SELECT id, nonce, payer, network, expires, amount_micro AS amountMicro FROM payments" +
          " WHERE state = 'pending_verification' AND expires <= ? ORDER BY random() LIMIT ?",
      )
      .all(nowSeconds - SETTLE_SECONDS, atMost);
    return rows.map((row) => ({ ...row }) as unknown as OpenPayment);
  }

  /**
   * Asks `wasUsed`, for example a `chainCheck`, about every overdue payment. True settles it: its request is free, and its
   * amount counts for 24 hours. False takes it out of the cap. After anything else, also an error, it stays as it is.
   */
  async reconcile(
    wasUsed: (payment: OpenPayment) => Promise<boolean | null>,
    nowSeconds: number,
    atMost = 20,
  ): Promise<{ settled: number; freed: number; left: number }> {
    const result = { settled: 0, freed: 0, left: 0 };
    for (const payment of this.overdue(nowSeconds, atMost)) {
      const used: unknown = await Promise.resolve(payment).then(wasUsed).catch(() => null); // no answer is not "not used"
      if (used === true) this.done(payment.id);
      else if (used === false) this.drop(payment.id);
      result[used === true ? "settled" : used === false ? "freed" : "left"] += 1;
    }
    return result;
  }

  /** Everything that is open. Without a nonce, no payment has been sent yet. */
  pending(): { readonly id: string; readonly nonce: string | null }[] {
    const rows = this.#db.prepare("SELECT id, nonce FROM payments WHERE state != 'done' ORDER BY created").all();
    return rows.map((row) => ({ id: String(row["id"]), nonce: row["nonce"] === null ? null : String(row["nonce"]) }));
  }

  /** Signed in the last 24 hours, plus what is open and can still move money, or could in the last 24 hours. */
  spentMicro(nowSeconds: number): number {
    const day = nowSeconds - DAY_SECONDS;
    const row = this.#db
      .prepare(
        "SELECT COALESCE(SUM(amount_micro), 0) AS sum FROM payments WHERE NOT (state = 'reserved' AND created <= ?)" +
          " AND (created > ? OR (state = 'pending_verification' AND COALESCE(expires, created + ?) > ?))",
      )
      .get(nowSeconds - RESERVED_SECONDS, day, DAY_SECONDS, day);
    return Number(row?.["sum"]);
  }

  close(): void {
    this.#db.close();
  }
}

let shared: Ledger | undefined;

/** The ledger in the file of `defaultPath()`, which every call uses unless it is given another one. */
export function sharedLedger(): Ledger {
  return (shared ??= new Ledger());
}
