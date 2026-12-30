/**
 * Compact JWS (RFC 7515) with Ed25519 only: the reading half. This package never signs anything.
 *
 * The header is an exact allowlist: alg, kid and typ. So `alg: none`, an embedded jwk, a remote jku or x5u and crit
 * extensions are all refused by the same rule, before any key is looked up.
 */
import { createPublicKey, verify as edVerify, type KeyObject } from "node:crypto";
import { X402BuyerError } from "./errors.ts";
import { isObject, parseObject, type JsonObject } from "./strict-json.ts";

export const RECEIPT_TYP = "x402-receipt+jwt";
const ALG = "EdDSA";
const MAX_TOKEN_CHARS = 8_192;
const MAX_JWKS_BYTES = 65_536;
const MAX_JWKS_KEYS = 16;
const KID = /^[A-Za-z0-9._:-]{1,128}$/;

/** Strict: no padding, no other characters, and only the one canonical spelling. */
export function b64uDecode(segment: string): Buffer {
  const data = Buffer.from(segment, "base64url");
  if (segment === "" || data.toString("base64url") !== segment) {
    throw new X402BuyerError("malformed_input", "not canonical base64url");
  }
  return data;
}

function checkKid(kid: unknown): string {
  if (typeof kid !== "string" || !KID.test(kid)) {
    throw new X402BuyerError("bad_kid", "key id is missing or not usable");
  }
  return kid;
}

export type PublicKeySet = ReadonlyMap<string, KeyObject>;

/** `nbf` and `exp` are seconds, as in a JWT. */
function inTime(entry: JsonObject, nowSeconds: number): boolean {
  for (const name of ["nbf", "exp"]) {
    if (!Object.hasOwn(entry, name)) continue;
    const limit = entry[name];
    if (typeof limit !== "number") throw new X402BuyerError("bad_jwks", "JWKS has a key with a time that is not a number");
    if (name === "nbf" ? nowSeconds < limit : nowSeconds >= limit) return false;
  }
  return true;
}

/** The `x` of a key, as it is in a JWKS document. */
export function publicX(key: KeyObject): string {
  return String(key.export({ format: "jwk" }).x);
}

/**
 * Reads a JWKS document. Other key types are skipped; a private key in it is an error. With `nowSeconds`, a key whose `exp`
 * is over or whose `nbf` has not come is skipped too. Leave it out for old receipts.
 */
export function readJwks(raw: Uint8Array, nowSeconds?: number): PublicKeySet {
  const entries = parseObject(raw, MAX_JWKS_BYTES)["keys"];
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > MAX_JWKS_KEYS) {
    throw new X402BuyerError("bad_jwks", "JWKS needs 1 to 16 keys");
  }
  const keys = new Map<string, KeyObject>();
  for (const entry of entries as unknown[]) {
    if (!isObject(entry)) throw new X402BuyerError("bad_jwks", "JWKS entry is not an object");
    if ("d" in entry || "k" in entry) {
      throw new X402BuyerError("private_key_in_jwks", "JWKS has private key material");
    }
    if (entry["kty"] !== "OKP" || entry["crv"] !== "Ed25519") continue;
    // Only a missing name has the default. A null is another value, and the key is skipped.
    const { alg = ALG, use = "sig" } = entry;
    if (alg !== ALG || use !== "sig") continue;
    if (nowSeconds !== undefined && !inTime(entry, nowSeconds)) continue;
    const kid = checkKid(entry["kid"]);
    if (keys.has(kid)) throw new X402BuyerError("bad_jwks", "JWKS has the same key id twice");
    const x = entry["x"];
    if (typeof x !== "string" || b64uDecode(x).length !== 32) {
      throw new X402BuyerError("bad_jwks", "Ed25519 key has the wrong length");
    }
    keys.set(kid, createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" }));
  }
  if (keys.size === 0) throw new X402BuyerError("bad_jwks", "JWKS has no Ed25519 key");
  return keys;
}

/** Checks the signature and returns the claims. Throws on anything that is not exactly right. */
export function verifyClaims(
  token: string,
  keys: PublicKeySet,
  typ = RECEIPT_TYP,
): { kid: string; claims: JsonObject } {
  const usable = typeof token === "string" && token.length <= MAX_TOKEN_CHARS && /^[\x00-\x7f]*$/.test(token);
  const parts = usable ? token.split(".") : [];
  const [headerPart, claimsPart, signaturePart] = parts;
  if (parts.length !== 3 || headerPart === undefined || claimsPart === undefined || signaturePart === undefined) {
    throw new X402BuyerError("malformed_token", "not a compact JWS");
  }
  const header = parseObject(b64uDecode(headerPart));
  if (header["alg"] !== ALG) throw new X402BuyerError("alg_rejected", "only alg EdDSA is accepted");
  if (Object.keys(header).sort().join() !== "alg,kid,typ") {
    throw new X402BuyerError("header_rejected", "header may only have alg, kid and typ");
  }
  if (header["typ"] !== typ) throw new X402BuyerError("typ_rejected", "token is of another type");
  const kid = checkKid(header["kid"]);
  const key = keys.get(kid);
  if (key === undefined) throw new X402BuyerError("unknown_kid", "key id is not in the JWKS");
  if (key.asymmetricKeyType !== "ed25519") throw new X402BuyerError("wrong_key_type", "not an Ed25519 key");
  const signed = Buffer.from(`${headerPart}.${claimsPart}`, "ascii");
  if (!edVerify(null, signed, key, b64uDecode(signaturePart))) {
    throw new X402BuyerError("bad_signature", "signature does not match");
  }
  return { kid, claims: parseObject(b64uDecode(claimsPart)) };
}
