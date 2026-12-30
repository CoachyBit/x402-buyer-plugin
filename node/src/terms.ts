/**
 * What a seller asks for in a 402, checked against a fixed list of tokens before anything is signed.
 *
 * Only EIP-3009 payments (`exact` on EVM networks) are supported: there the client can read back what was signed.
 */
import { isDeepStrictEqual } from "node:util";
import { PaymentRefusedError, X402BuyerError } from "./errors.ts";
import { isObject, parseObject, withSpelledNumbers, type JsonObject } from "./strict-json.ts";

const USDC_DECIMALS = 6;

/** Native USDC contracts by network (CAIP-2). */
export const USDC: Readonly<Record<string, string>> = Object.freeze({
  "eip155:8453": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
  "eip155:137": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
  "eip155:42161": "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
});

const MAX_PAYMENT_CHARS = 16_384;
const MAX_OPTIONS = 32;
const MAX_EXPECTED = 8;
export const ADDRESS = /^0x(?!0{40}$)[0-9a-fA-F]{40}$/;
const WHOLE = /^(0|[1-9][0-9]{0,14})$/;
const PAYMENT_FIELDS = ["scheme", "network", "asset", "amount", "payTo", "maxTimeoutSeconds", "extra"];

/** US dollars to millionths: text such as "0.05", or a whole number. 0.05 as a number is not exactly five cents. */
export function toMicro(value: unknown): number {
  const text = typeof value === "string" ? value : Number.isSafeInteger(value) ? String(value) : "";
  const match = /^([0-9]{1,9})(?:\.([0-9]{1,6}))?$/.exec(text);
  if (!match) throw new X402BuyerError("malformed_input", 'not an amount in US dollars: write it as text, for example "0.05"');
  return Number(match[1]) * 1_000_000 + Number((match[2] ?? "").padEnd(6, "0"));
}

export function toUsd(micro: number): string {
  return `${Math.floor(micro / 1_000_000)}.${String(micro % 1_000_000).padStart(6, "0")}`;
}

function base64Bytes(text: string): Uint8Array {
  const raw = Buffer.from(text, "base64");
  if (text.length > MAX_PAYMENT_CHARS || text === "" || raw.toString("base64") !== text) {
    throw new X402BuyerError("malformed_input", "payment header is too large or not base64");
  }
  return raw;
}

/** One checked offer. Token and wallet are in lower case; `raw` is the offer as the seller wrote it. */
export interface PaymentTerms {
  readonly network: string;
  readonly asset: string;
  readonly amountMicro: number;
  readonly payTo: string;
  readonly timeoutSeconds: number;
  /** The offer as the seller wrote it, for the payer to echo in `accepted`. */
  readonly raw: JsonObject;
  /**
   * What a router may find in the 402 of this seller: this wallet, and the Solana wallets of the same 402. Another EVM
   * wallet is never among them. It could be the one of a thief, or the real one that a thief replaced here.
   */
  readonly expectedWallets?: readonly string[];
}

/** A copy to give away. What the payer does to it cannot change what its answer is compared with. */
export function forPayer(terms: PaymentTerms): PaymentTerms {
  return structuredClone(terms);
}

export interface TermsPolicy {
  readonly networks: readonly string[];
  readonly payTo: string | undefined;
  readonly maxTimeoutSeconds: number;
}

/** The checked offer, or the reason why it is not acceptable. */
function readOption(option: unknown, policy: TermsPolicy): PaymentTerms | PaymentRefusedError {
  const refuse = (code: string, message: string) => new PaymentRefusedError(code, message);
  if (!isObject(option)) return refuse("bad_terms", "an offer is not an object");
  const { scheme, network, asset, amount, payTo, maxTimeoutSeconds: timeout, extra } = option;
  if (scheme !== "exact" || typeof network !== "string" || !Object.hasOwn(USDC, network)) {
    return refuse("network_not_supported", "scheme or network is not supported");
  }
  if (typeof asset !== "string" || asset.toLowerCase() !== USDC[network]) {
    return refuse("asset_mismatch", "the token is not USDC on this network");
  }
  for (const part of [option, extra]) {
    if (isObject(part) && "decimals" in part && part["decimals"] !== USDC_DECIMALS) {
      return refuse("decimals_mismatch", "the offer names other decimals than the token has");
    }
  }
  if (typeof payTo !== "string" || !ADDRESS.test(payTo)) {
    return refuse("bad_terms", "the receiving wallet is not an address");
  }
  if (typeof amount !== "string" || !WHOLE.test(amount) || amount === "0") {
    return refuse("bad_terms", "the amount is not a whole number above 0");
  }
  if (typeof timeout !== "number" || !Number.isSafeInteger(timeout) || timeout < 1) {
    return refuse("bad_terms", "the offer has no usable deadline");
  }
  if (timeout > policy.maxTimeoutSeconds) {
    return refuse("deadline_too_long", "the signed payment would stay valid for too long");
  }
  if (!policy.networks.includes(network)) {
    return refuse("network_not_allowed", "your policy does not allow this network");
  }
  if (policy.payTo !== undefined && payTo.toLowerCase() !== policy.payTo.toLowerCase()) {
    return refuse("payee_mismatch", "the money would go to another wallet");
  }
  return {
    network,
    asset: asset.toLowerCase(),
    amountMicro: Number(amount),
    payTo: payTo.toLowerCase(),
    timeoutSeconds: timeout,
    raw: option,
  };
}

/** 40 hex characters are an EVM address without its 0x, and some routers read them as one. */
function isSolana(wallet: unknown): wallet is string {
  return typeof wallet === "string" && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(wallet) && !/^[0-9a-fA-F]{40}$/.test(wallet);
}

/** The cheapest acceptable offer of a 402. If there is none, throws the reason of the first offer. */
export function readChallenge(header: string | undefined, body: Uint8Array, policy: TermsPolicy): PaymentTerms {
  let doc: JsonObject;
  try {
    doc = parseObject(header ? base64Bytes(header) : body);
  } catch (cause) {
    throw new PaymentRefusedError("bad_terms", "the 402 cannot be read", { cause });
  }
  const offers = doc["accepts"];
  if (doc["x402Version"] !== 2 || !Array.isArray(offers) || offers.length === 0 || offers.length > MAX_OPTIONS) {
    throw new PaymentRefusedError("bad_terms", "the 402 has no x402 version 2 offers");
  }
  const read = (offers as unknown[]).map((offer) => readOption(offer, policy));
  const good = read.filter((entry): entry is PaymentTerms => !(entry instanceof Error));
  const [best] = good.sort((a, b) => a.amountMicro - b.amountMicro);
  if (best !== undefined) {
    const named = (offers as unknown[]).map((offer) => (isObject(offer) ? offer["payTo"] : undefined));
    const expected = [...new Set([best.payTo, ...named.filter(isSolana)])];
    // A router refuses a longer list without a look at the seller. With one wallet it looks, and finds the others.
    return { ...best, expectedWallets: expected.length <= MAX_EXPECTED ? expected : [best.payTo] };
  }
  throw read.find((entry) => entry instanceof Error) ?? new PaymentRefusedError("bad_terms", "no offer");
}

/** Names the field that the wallet function got wrong. All texts are ours, so none of a seller gets into a log. */
function misfit(where: string, rule: string, cause?: unknown): PaymentRefusedError {
  return new PaymentRefusedError("payer_mismatch", `your wallet function gave a wrong answer: ${where} ${rule}`, { cause });
}

/** `accepted` is the offer. Fields that say nothing about the payment may be left out, as the x402 library does. */
function checkAccepted(accepted: unknown, raw: JsonObject): void {
  if (!isObject(accepted)) throw misfit("accepted", "has to be terms.raw");
  const same = (name: string) => Object.hasOwn(accepted, name) && isDeepStrictEqual(accepted[name], raw[name]);
  for (const name of PAYMENT_FIELDS) {
    if (Object.hasOwn(raw, name) && !same(name)) throw misfit(`accepted.${name}`, "has to be the one in terms.raw");
  }
  if (!Object.keys(accepted).every((name) => Object.hasOwn(raw, name) && same(name))) {
    throw misfit("accepted", "has a field that is not in terms.raw, or has another value there");
  }
}

/** What the ledger keeps of a signed payment. */
export interface Signed {
  readonly nonce: string;
  readonly payer: string;
  readonly expires: number;
}

/**
 * Compares the fields of the signed authorization with the offer. This does not verify the signature. It only makes sure
 * that there is one.
 */
export function checkSigned(header: string, terms: PaymentTerms, nowSeconds: number): Signed {
  let doc: JsonObject;
  let payload: unknown;
  try {
    const raw = base64Bytes(header);
    doc = parseObject(raw);
    payload = withSpelledNumbers(raw)["payload"];
  } catch (cause) {
    throw misfit("the text", "has to be standard base64 of one JSON object", cause);
  }
  if (doc["x402Version"] !== 2) throw misfit("x402Version", "has to be the number 2");
  checkAccepted(doc["accepted"], terms.raw);
  const signed = isObject(payload) ? payload["authorization"] : undefined;
  if (!isObject(payload) || !isObject(signed)) throw misfit("payload.authorization", "has to be an object");
  const signature = payload["signature"];
  if (typeof signature !== "string" || !/^0x(?:[0-9a-fA-F]{2}){64,4096}$/.test(signature)) {
    throw misfit("payload.signature", "has to be 0x and at least 64 bytes in hex");
  }
  const { from, nonce, to, value, validBefore } = signed;
  if (typeof from !== "string" || !ADDRESS.test(from)) {
    throw misfit("payload.authorization.from", "has to be the address of your wallet");
  }
  if (typeof nonce !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(nonce)) {
    throw misfit("payload.authorization.nonce", "has to be 0x and 32 bytes in hex");
  }
  if (typeof to !== "string" || to.toLowerCase() !== terms.payTo) {
    throw misfit("payload.authorization.to", "has to be terms.payTo");
  }
  if (value !== String(terms.amountMicro)) {
    throw misfit("payload.authorization.value", "has to be terms.amountMicro as text");
  }
  const isTime = (typeof validBefore === "string" || typeof validBefore === "number") && WHOLE.test(String(validBefore));
  if (!isTime) throw misfit("payload.authorization.validBefore", "has to be a time in whole seconds");
  const until = Number(validBefore);
  if (!(until > nowSeconds && until <= nowSeconds + terms.timeoutSeconds + 60)) {
    throw misfit("payload.authorization.validBefore", "has to be later than now and within terms.timeoutSeconds");
  }
  return { nonce: nonce.toLowerCase(), payer: from.toLowerCase(), expires: until };
}
