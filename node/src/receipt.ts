/** The X-x402-Proof receipt: how a buyer checks it offline. */
import { createHash, timingSafeEqual } from "node:crypto";
import { X402BuyerError } from "./errors.ts";
import { verifyClaims, type PublicKeySet } from "./jws.ts";
import { onlyNames } from "./options.ts";
import { ATOMIC, HEX64, isWhole, TEXT } from "./patterns.ts";
import { isObject, type JsonObject } from "./strict-json.ts";

/** The six reasons of x402QA v1 why a seller charged nothing. */
export const REFUND_REASONS = [
  "empty_result",
  "degraded_upstream",
  "stale_data",
  "upstream_error",
  "schema_mismatch",
  "unsafe_quote",
] as const;
export type RefundReason = (typeof REFUND_REASONS)[number];

function isRefundReason(value: unknown): value is RefundReason {
  return REFUND_REASONS.some((reason) => reason === value);
}

const EXPECTED_NAMES = ["issuer", "resource", "chain", "asset", "amountAtomic", "paymentIdentifier"];
const MAX_SKEW_US = 60_000_000;
/** The last second of the year 9999. */
const MAX_IAT = 253_402_300_799;
const ISO_UTC = /^([0-9]{4}-[0-9]{2}-[0-9]{2})T([0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,6})?(Z|\+00:00)$/;

/** SHA-256 of the exact bytes of the response body. */
export function payloadSha256(body: Uint8Array): string {
  return createHash("sha256").update(body).digest("hex");
}

function formatTime(value: Date): string {
  return `${value.toISOString().slice(0, 19)}Z`;
}

/** What the reader already knows. Every field that is set has to match. */
export interface Expected {
  readonly issuer?: string;
  readonly resource?: string;
  readonly chain?: string;
  readonly asset?: string;
  readonly amountAtomic?: string;
  readonly paymentIdentifier?: string;
}

export interface VerifiedReceipt {
  readonly kid: string;
  readonly issuer: string;
  readonly resource: string;
  readonly orderId: string;
  readonly rail: string;
  readonly chain: string;
  readonly asset: string;
  readonly amountAtomic: string;
  readonly paymentIdentifier: string | null;
  readonly paymentRef: string | null;
  readonly payloadSha256: string;
  readonly issuedAt: Date;
  readonly settledAt: Date | null;
  readonly generatedAt: Date | null;
  readonly maxAgeSeconds: number | null;
  readonly refundReason: RefundReason | null;
}

function badClaim(name: string): X402BuyerError {
  return new X402BuyerError("bad_claim", `claim ${name} is missing or not usable`);
}

function section(claims: JsonObject, name: string): JsonObject {
  const value = claims[name];
  if (!isObject(value)) throw new X402BuyerError("missing_claim", `receipt has no ${name}`);
  return value;
}

function text(part: JsonObject, name: string): string {
  const value = part[name];
  if (typeof value !== "string" || !TEXT.test(value)) throw badClaim(name);
  return value;
}

function optionalText(part: JsonObject, name: string): string | null {
  return part[name] === undefined || part[name] === null ? null : text(part, name);
}

function wholeNumber(value: unknown, name: string): number {
  if (!isWhole(value)) throw badClaim(name);
  return value;
}

interface Moment {
  readonly date: Date;
  /** Microseconds, because a receipt may have them and Date has not. */
  readonly micros: number;
}

function time(value: unknown, name: string): Moment {
  const match = typeof value === "string" ? ISO_UTC.exec(value) : null;
  const date = new Date(match ? `${match[1]}T${match[2]}Z` : Number.NaN);
  // The second comparison refuses days that do not exist, which Date would move to the next month.
  if (!match || Number.isNaN(date.getTime()) || formatTime(date) !== `${match[1]}T${match[2]}Z`) throw badClaim(name);
  if (match[1]?.startsWith("0000")) throw badClaim(name);
  const micros = Number((match[3] ?? ".").slice(1).padEnd(6, "0"));
  return { date: new Date(date.getTime() + Math.floor(micros / 1000)), micros: date.getTime() * 1000 + micros };
}

function optionalTime(part: JsonObject, name: string): Moment | null {
  return part[name] === undefined || part[name] === null ? null : time(part[name], name);
}

function sameText(a: string, b: string): boolean {
  const [left, right] = [Buffer.from(a), Buffer.from(b)];
  return left.length === right.length && timingSafeEqual(left, right);
}

export interface VerifyOptions {
  readonly body: Uint8Array;
  readonly now: Date;
  readonly expected?: Expected;
}

/** Checks signature, body, claims and age, in this order. Returns the claims, or throws with a stable `code`. */
export function verifyReceipt(token: string, keys: PublicKeySet, options: VerifyOptions): VerifiedReceipt {
  onlyNames(options, ["body", "now", "expected"], "options");
  onlyNames(options.expected ?? {}, EXPECTED_NAMES, "expected"); // a misspelled name would not be compared
  const { kid, claims } = verifyClaims(token, keys);
  const data = section(claims, "proof_of_data");
  const digest = data["payload_sha256"];
  if (typeof digest !== "string" || !HEX64.test(digest)) throw badClaim("payload_sha256");
  if (!sameText(digest, payloadSha256(options.body))) {
    throw new X402BuyerError("payload_mismatch", "the body is not the one that was signed");
  }

  const payment = section(claims, "proof_of_payment");
  const sale = section(claims, "proof_of_sale");
  const amount = payment["amount_atomic"];
  if (typeof amount !== "string" || !ATOMIC.test(amount)) throw badClaim("amount_atomic");
  const reason = sale["refund_reason"] ?? null;
  if (reason !== null && !isRefundReason(reason)) throw badClaim("refund_reason");
  const paymentRef = optionalText(payment, "payment_ref");
  const settledAt = optionalTime(sale, "settled_at");
  const charged = amount !== "0";
  if (charged !== (reason === null) || charged !== (paymentRef !== null) || charged !== (settledAt !== null)) {
    throw new X402BuyerError("bad_claim", "amount, reason and settlement contradict each other");
  }
  const iat = wholeNumber(claims["iat"], "iat");
  if (iat > MAX_IAT) throw badClaim("iat");
  const generatedAt = optionalTime(data, "generated_at");
  const maxAge = (data["max_age_seconds"] ?? null) === null ? null : wholeNumber(data["max_age_seconds"], "max_age_seconds");
  const receipt: VerifiedReceipt = {
    kid,
    issuer: text(claims, "iss"),
    resource: text(sale, "resource"),
    orderId: text(sale, "order_id"),
    rail: text(payment, "rail"),
    chain: text(payment, "chain"),
    asset: text(payment, "asset"),
    amountAtomic: amount,
    paymentIdentifier: optionalText(payment, "payment_identifier"),
    paymentRef,
    payloadSha256: digest,
    issuedAt: new Date(iat * 1000),
    settledAt: settledAt?.date ?? null,
    generatedAt: generatedAt?.date ?? null,
    maxAgeSeconds: maxAge,
    refundReason: reason,
  };

  const now = options.now.getTime() * 1000;
  const made = generatedAt?.micros ?? 0;
  // Written so that an invalid date (NaN) is refused too.
  if (!(iat * 1_000_000 <= now + MAX_SKEW_US) || made > now + MAX_SKEW_US) {
    throw new X402BuyerError("from_the_future", "receipt is from the future");
  }
  if (generatedAt !== null && maxAge !== null && now - made > maxAge * 1_000_000 + MAX_SKEW_US) {
    throw new X402BuyerError("expired", "the data is older than the receipt allows");
  }
  for (const name of ["issuer", "resource", "chain", "asset", "amountAtomic", "paymentIdentifier"] as const) {
    const want = options.expected?.[name];
    const have = receipt[name];
    if (want !== undefined && (have === null || !sameText(want, have))) {
      const code = name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);
      throw new X402BuyerError(`${code}_mismatch`, `receipt is for another ${code}`);
    }
  }
  return receipt;
}
