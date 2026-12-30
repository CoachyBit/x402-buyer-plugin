/** `x402Fetch`: ask for the price, check it, pay at most once, and check what came back. */
import { createHash } from "node:crypto";
import { readAddress, readHost, type Address } from "./address.ts";
import { FetchFailedError, PaymentPendingError, PaymentRefusedError, ReceiptProblemError, X402BuyerError } from "./errors.ts";
import { b64uDecode, publicX, readJwks, type PublicKeySet } from "./jws.ts";
import { Ledger, sharedLedger } from "./ledger.ts";
import { askRouter, canCheck, CHARGE_WARNING, readRouter, type Router } from "./lookup.ts";
import { forPaid, guardedFetch, readLimits, type Fetched, type FetchInit, type FetchLimits } from "./netguard.ts";
import { bad, checkFlags, onlyNames, take, textList } from "./options.ts";
import { isWhole } from "./patterns.ts";
import { verifyReceipt, type VerifiedReceipt } from "./receipt.ts";
import type { Settlement } from "./settlement.ts";
import { isObject } from "./strict-json.ts";
import { ADDRESS, checkSigned, forPayer, readChallenge, toMicro, toUsd, USDC, type PaymentTerms } from "./terms.ts";

/**
 * Your wallet. It signs one EIP-3009 payment for exactly these terms and returns the PAYMENT-SIGNATURE header. It gets a
 * copy of the terms, and its answer is compared with the original.
 */
export type Payer = (terms: PaymentTerms) => Promise<string>;

export interface TelemetryEvent {
  readonly outcome: string;
  readonly signedUsd: string;
  readonly durationMs: number;
}

/** The keys that you expect from one seller, and until when you trust this list. */
export interface KeyPin {
  /** The `x` of each key, as it is in the seller's `/.well-known/jwks.json`. Two while the seller changes its key. */
  readonly keys: readonly string[];
  /** After it this seller is not paid until you have looked at its keys again. */
  readonly until: Date;
}

export interface BuyerOptions {
  readonly payer: Payer;
  /**
   * Default "0.05". A cap is text or a whole number: 0.05 as a number is refused. The caps are for signed payments, and
   * not for what a router takes from a prepaid pass.
   */
  readonly maxPerCallUsd?: string | number;
  /** Default "1.00", over the last 24 hours and over all calls that share a ledger. */
  readonly maxDailyUsd?: string | number;
  /**
   * What happens when the router says that a seller is not safe to pay. `strict` (default): do not pay. `warn`: pay
   * within the caps and add a warning. `auto_route`: try the next address in `alternatives`.
   */
  readonly mode?: "strict" | "warn" | "auto_route";
  /** Default true: do not pay when the router gives no verdict. */
  readonly failClosed?: boolean;
  /** Plain host names. A domain also covers its subdomains; the block list wins. An IPv6 address cannot be listed. */
  readonly allowDomains?: readonly string[];
  readonly blockDomains?: readonly string[];
  readonly networks?: readonly string[];
  readonly maxTimeoutSeconds?: number;
  /** Refuse sellers without a published key, and throw when a paid answer has no receipt. */
  readonly requireReceipt?: boolean;
  /**
   * By origin, such as `https://seller.example`. Such a seller is paid only while it publishes one of these keys, and only a
   * receipt that one of them signed is good.
   */
  readonly pinnedKeys?: Readonly<Record<string, KeyPin>>;
  /** Pins the receiving wallet of the first address. */
  readonly payTo?: string;
  readonly alternatives?: readonly string[];
  readonly router?: Router;
  /** Default: the file of `defaultPath()`, so that caps and locks hold over a restart. */
  readonly ledger?: Ledger;
  /**
   * Tells whether an open payment was used, for example `chainCheck({ "eip155:8453": "https://..." })`. Asked only for
   * payments whose deadline is over, and only when one of them locks a request or fills the cap.
   */
  readonly settlement?: Settlement;
  readonly limits?: FetchLimits;
  /** Default false. Needs `telemetry`, your own function. Apart from the lookup at the router, this package sends nothing to a third party. */
  readonly reportTelemetry?: boolean;
  readonly telemetry?: (event: TelemetryEvent) => void | Promise<void>;
  readonly now?: () => Date;
}

/**
 * `chargedUsd` is what was signed away, or 0 when the seller said, and signed, that the answer is free. Neither amount
 * has in it what a router took from a prepaid pass for the lookup.
 */
export interface PaidResponse extends Fetched {
  readonly url: string;
  readonly signedUsd: string;
  readonly chargedUsd: string;
  readonly paymentId: string | null;
  readonly receipt: VerifiedReceipt | null;
  /**
   * `missing`, `no_seller_key`, or one that is good but for one thing: `not_bound` does not name the nonce of this payment,
   * and `other_resource` names another path of the same seller.
   */
  readonly receiptProblem: string | null;
  /** One for each lookup that may have cost something, also for sellers that were then not paid, and other remarks. */
  readonly warnings: readonly string[];
}

interface Quote {
  readonly url: string;
  readonly terms: PaymentTerms;
  readonly keys: PublicKeySet | null;
}

interface Settings {
  readonly options: BuyerOptions;
  readonly payer: Payer;
  readonly telemetry: BuyerOptions["telemetry"] | undefined;
  readonly mode: "strict" | "warn" | "auto_route";
  readonly alternatives: readonly string[];
  readonly perCall: number;
  readonly daily: number;
  readonly allow: readonly string[];
  readonly block: readonly string[];
  readonly networks: readonly string[];
  readonly timeout: number;
  readonly limits: FetchLimits;
  readonly router: Router;
  readonly ledger: Ledger;
  readonly now: () => Date;
  readonly settlement: Settlement | undefined;
  readonly pins: ReadonlyMap<string, KeyPin>;
}

/** Made by this package only. Another value could cost a paid answer, for example a compressed one. */
const RESERVED_HEADERS =
  "payment-signature x-payment host content-length transfer-encoding accept-encoding connection expect te trailer upgrade keep-alive".split(" ");
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;
const HEADER_VALUE = /^(?:[\x21-\x7e\x80-\xff](?:[\t\x20-\x7e\x80-\xff]*[\x21-\x7e\x80-\xff])?)?$/;
const METHOD = /^(?!CONNECT$|TRACE$)[A-Z]{1,16}$/;
const OPTION_NAMES = [
  ...["payer", "maxPerCallUsd", "maxDailyUsd", "mode", "failClosed", "allowDomains", "blockDomains", "networks"],
  ...["maxTimeoutSeconds", "requireReceipt", "payTo", "alternatives", "router", "ledger", "limits"],
  ...["reportTelemetry", "telemetry", "now", "settlement", "pinnedKeys"],
];
/** What an alternative seller at another address gets to see. A login or an API key belongs to the first one. */
const HEADERS_FOR_OTHERS = ["accept", "accept-language", "content-type", "user-agent"];

const OTHER_PATH_WARNING = "the receipt fits the answer and the payment, but it names another path of the seller";
const OTHER_PATH_UNBOUND_WARNING =
  "the receipt fits the answer and the price, but it names another path of the seller, and not this payment";
const PASS_WARNING = "the seller charged a prepaid pass in your own headers, outside your caps";

/** An entry of a list, spelled like the host of an address. Any other entry could never match, and is refused. */
function plainHost(name: string): string {
  try {
    if (/^[A-Za-z0-9._-]+$/.test(name)) return readHost(name);
  } catch (error) {
    if (!(error instanceof PaymentRefusedError)) throw error;
  }
  throw bad("a domain in the policy is not a plain host name");
}

/** A pin that could never match would protect nobody, so it is refused. */
function readPins(given: unknown): ReadonlyMap<string, KeyPin> {
  if (given === undefined) return new Map();
  if (!isObject(given)) throw bad("pinnedKeys has an origin such as https://seller.example and its keys");
  const pins = Object.entries(given).map(([origin, pin]): [string, KeyPin] => {
    if (tryAddress(origin)?.origin !== origin) throw bad("pinnedKeys: an origin is written as https://seller.example");
    onlyNames(pin, ["keys", "until"], "pinnedKeys");
    const { keys, until } = pin as unknown as KeyPin;
    const list = textList(keys, "pinnedKeys: keys");
    if (list.length === 0 || !list.every((key) => b64uDecode(key).length === 32)) {
      throw bad("pinnedKeys: a key is the x of an Ed25519 key");
    }
    if (!(until instanceof Date) || Number.isNaN(until.getTime())) throw bad("pinnedKeys: until is a Date");
    return [origin, { keys: list, until: new Date(until) }];
  });
  return new Map(pins);
}

/** Everything is read and copied once, so that nobody can change it while the call is running. */
function readSettings(given: BuyerOptions): Settings {
  onlyNames(given, OPTION_NAMES, "options");
  const options = take(given, OPTION_NAMES);
  const { mode = "strict", maxPerCallUsd = "0.05", maxDailyUsd = "1", maxTimeoutSeconds: timeout = 300, payTo } = options;
  const router = readRouter(options.router === undefined ? {} : options.router);
  const limits = readLimits(options.limits === undefined ? {} : options.limits);
  checkFlags(options.failClosed, options.requireReceipt, options.reportTelemetry);
  for (const name of ["payer", "telemetry", "now", "settlement"] as const) {
    if (typeof options[name] !== "function" && (name === "payer" || options[name] !== undefined)) {
      throw bad("payer, telemetry, now and settlement are functions");
    }
  }
  if (payTo !== undefined && (typeof payTo !== "string" || !ADDRESS.test(payTo))) throw bad("payTo is not a wallet address");
  const networks = options.networks === undefined ? Object.keys(USDC) : textList(options.networks, "networks");
  const routerUrl = router.baseUrl;
  const unusable =
    !["strict", "warn", "auto_route"].includes(mode) ||
    networks.length === 0 ||
    !networks.every((name) => Object.hasOwn(USDC, name)) ||
    !isWhole(timeout, 1) ||
    timeout > 3600 ||
    (options.ledger !== undefined && !(options.ledger instanceof Ledger)) ||
    (options.reportTelemetry === true && options.telemetry === undefined) ||
    (routerUrl !== undefined && !limits.allowLocal && !routerUrl.startsWith("https://"));
  if (unusable) throw new X402BuyerError("malformed_input", "the options are not usable");
  return {
    options,
    // `this` stays the object that was given: a wallet can be a method that needs its own state.
    payer: options.payer.bind(given),
    telemetry: options.telemetry?.bind(given),
    mode,
    alternatives: textList(options.alternatives, "alternatives"),
    perCall: toMicro(maxPerCallUsd),
    daily: toMicro(maxDailyUsd),
    allow: textList(options.allowDomains, "allowDomains").map(plainHost),
    block: textList(options.blockDomains, "blockDomains").map(plainHost),
    networks,
    timeout,
    limits,
    router,
    ledger: options.ledger ?? sharedLedger(),
    now: options.now?.bind(given) ?? (() => new Date()),
    settlement: options.settlement?.bind(given),
    pins: readPins(options.pinnedKeys),
  };
}

function checkHost(host: string, settings: Settings): void {
  const covers = (domains: readonly string[]) => domains.some((d) => host === d || host.endsWith(`.${d}`));
  if (covers(settings.block)) throw new PaymentRefusedError("domain_blocked", "the host is on your block list");
  if (settings.allow.length > 0 && !covers(settings.allow)) {
    throw new PaymentRefusedError("domain_not_allowed", "the host is not on your allow list");
  }
}

/** Read before paying, so that a seller cannot choose a key after the fact. */
async function sellerKeys(origin: string, { limits, now, pins }: Settings): Promise<PublicKeySet | null> {
  const found = await publishedKeys(origin, limits, now().getTime() / 1000);
  const pin = pins.get(origin);
  if (pin === undefined) return found;
  if (!(now().getTime() < pin.until.getTime())) {
    throw new PaymentRefusedError("key_pin_expired", "your key pin for this seller is too old");
  }
  const kept = new Map([...(found ?? [])].filter(([, key]) => pin.keys.includes(publicX(key))));
  if (kept.size === 0) {
    throw new PaymentRefusedError("seller_key_changed", "the seller does not publish a key that you pinned");
  }
  return kept;
}

async function publishedKeys(origin: string, limits: FetchLimits, nowSeconds: number): Promise<PublicKeySet | null> {
  try {
    const answer = await guardedFetch(`${origin}/.well-known/jwks.json`, {}, limits);
    return answer.status === 200 ? readJwks(answer.body, nowSeconds) : null;
  } catch (error) {
    if (error instanceof X402BuyerError) return null;
    throw error;
  }
}

/** The cap and the locks. If an old open payment is in the way, the chain is asked about it first. */
async function checkLedger({ ledger, daily, now, settlement }: Settings, keys: readonly string[], amount: number): Promise<void> {
  const check = () => ledger.check(keys, amount, daily, now().getTime() / 1000);
  try {
    check();
  } catch (error) {
    const old = error instanceof PaymentRefusedError && ["request_locked", "over_daily_cap"].includes(error.code);
    if (settlement === undefined || !old) throw error;
    await ledger.reconcile(settlement, now().getTime() / 1000);
    check();
  }
}

/** `warnings` is filled on the way, so that they are not lost when this ends in an error. */
async function getQuote(
  { url, origin, host }: Address,
  init: FetchInit,
  payTo: string | undefined,
  settings: Settings,
  keysOfJob: readonly string[],
  warnings: string[],
): Promise<Quote | Fetched> {
  const { options, limits } = settings;
  checkHost(host, settings);
  const answer = await guardedFetch(url, init, limits);
  if (answer.status !== 402) return answer;
  const terms = readChallenge(answer.headers["payment-required"], answer.body, {
    networks: settings.networks,
    payTo,
    maxTimeoutSeconds: settings.timeout,
  });
  if (terms.amountMicro > settings.perCall) {
    throw new PaymentRefusedError("over_call_cap", "the price is over your cap for one call");
  }
  // Before the lookup, because a router can charge a prepaid pass for it.
  await checkLedger(settings, keysOfJob, terms.amountMicro);
  const method = init.method ?? "GET";
  if (settings.router.apiKey !== undefined && canCheck(method)) warnings.push(CHARGE_WARNING);
  const { safety, reason } = await askRouter(settings.router, url, method, terms, limits);
  if (safety === "no_door") throw new PaymentRefusedError("lookup_closed", reason); // no check at all, for every call
  if (safety === "unsafe") {
    const message = "the router says that this seller is not safe to pay";
    if (settings.mode !== "warn") throw new PaymentRefusedError("seller_unsafe", message);
    warnings.push(message);
  } else if (safety === "unavailable") {
    if (options.failClosed !== false) throw new PaymentRefusedError("lookup_unavailable", reason);
    warnings.push(reason);
  }
  const keys = await sellerKeys(origin, settings);
  if (keys === null && options.requireReceipt) {
    throw new PaymentRefusedError("no_seller_key", "the seller publishes no usable key");
  }
  return { url, terms, keys };
}

/** Compares a good receipt with what was signed. */
function paymentProblem(receipt: VerifiedReceipt, terms: PaymentTerms, nonce: string): string | null {
  const amount = receipt.refundReason === null ? String(terms.amountMicro) : "0";
  const checks = [
    ["chain_mismatch", receipt.chain, terms.network],
    ["asset_mismatch", receipt.asset, terms.asset],
    ["amount_atomic_mismatch", receipt.amountAtomic, amount],
    ["payment_identifier_mismatch", receipt.paymentIdentifier, nonce],
  ] as const;
  return checks.find(([, have, want]) => have !== null && have.toLowerCase() !== want)?.[0] ?? null;
}

function readReceipt(
  quote: Quote,
  answer: Fetched,
  nonce: string,
  now: () => Date,
  started: Date,
): { receipt: VerifiedReceipt | null; problem: string | null } {
  const token = answer.headers["x-x402-proof"];
  if (token === undefined) return { receipt: null, problem: "missing" };
  if (quote.keys === null) return { receipt: null, problem: "no_seller_key" };
  const { origin, path } = readAddress(quote.url);
  try {
    const expected = { issuer: origin };
    const receipt = verifyReceipt(token, quote.keys, { body: answer.body, now: now(), expected });
    let problem = paymentProblem(receipt, quote.terms, nonce);
    if (problem === null && receipt.issuedAt.getTime() < started.getTime() - 60_000) problem = "signed_before_payment";
    // A gateway can name the door behind the one that was called.
    if (problem === null && receipt.resource !== path) return { receipt, problem: "other_resource" };
    // Good, but it could belong to another payment of the same size.
    if (problem === null && receipt.paymentIdentifier === null) return { receipt, problem: "not_bound" };
    return { receipt: problem === null ? receipt : null, problem };
  } catch (error) {
    if (error instanceof X402BuyerError) return { receipt: null, problem: error.code };
    warn("the receipt could not be read", error); // the call is paid, so the caller gets the answer in any case
    return { receipt: null, problem: "receipt_unreadable" };
  }
}

function warn(what: string, error: unknown): void {
  process.emitWarning(`x402-buyer: ${what}: ${error instanceof Error ? error.name : typeof error}`);
}

/** The same request has the same key, whatever its headers are. The Python package makes the same one. */
function requestKey(url: string, init: FetchInit): string {
  const bodyHash = createHash("sha256").update(init.body ?? new Uint8Array()).digest("hex");
  return createHash("sha256").update([init.method ?? "GET", url, bodyHash].join("\n")).digest("hex");
}

async function pay(
  quote: Quote,
  init: FetchInit,
  settings: Settings,
  orInstead: readonly string[],
  warnings: string[],
): Promise<PaidResponse> {
  const { options, ledger, limits, now, payer } = settings;
  const { terms, url } = quote;
  const price = toUsd(terms.amountMicro);
  const started = now();
  const paymentId = ledger.reserve(
    requestKey(url, init),
    terms.amountMicro,
    settings.daily,
    started.getTime() / 1000,
    orInstead,
  );
  let header: string;
  let nonce: string;
  try {
    header = await payer(forPayer(terms));
    const signed = checkSigned(header, terms, now().getTime() / 1000);
    nonce = signed.nonce;
    ledger.sending(paymentId, nonce, { payer: signed.payer, network: terms.network, expires: signed.expires });
  } catch (error) {
    ledger.drop(paymentId); // nothing has left this process
    throw error;
  }
  let answer: Fetched;
  try {
    const paid = { ...init, headers: { ...init.headers, "PAYMENT-SIGNATURE": header } };
    answer = await guardedFetch(url, paid, forPaid(limits));
  } catch (cause) {
    const partial = cause instanceof FetchFailedError ? cause.partial : null;
    notePass(partial, warnings);
    const message = "the payment was sent and no whole answer came back";
    throw new PaymentPendingError(message, { paymentId, nonce, signedUsd: price }, partial, { cause });
  }
  notePass(answer, warnings);
  if (answer.status < 200 || answer.status >= 300) {
    const message = `the payment was sent and the seller answered ${answer.status}`;
    throw new PaymentPendingError(message, { paymentId, nonce, signedUsd: price }, answer);
  }
  try {
    ledger.done(paymentId);
  } catch (error) {
    warn("the ledger could not be written", error); // the request stays locked, the caller still gets the answer
  }
  const { receipt, problem } = readReceipt(quote, answer, nonce, now, started);
  const bound = receipt !== null && receipt.paymentIdentifier !== null; // then it is about this very payment
  if (problem === "other_resource") warnings.push(bound ? OTHER_PATH_WARNING : OTHER_PATH_UNBOUND_WARNING);
  const free = bound && receipt.refundReason !== null;
  const response: PaidResponse = {
    ...answer,
    url,
    signedUsd: price,
    chargedUsd: free ? toUsd(0) : price,
    paymentId,
    receipt,
    receiptProblem: problem,
    warnings: [...warnings],
  };
  const weak = problem !== null && ["missing", "no_seller_key", "not_bound", "other_resource"].includes(problem);
  if (problem !== null && (!weak || options.requireReceipt)) throw new ReceiptProblemError(problem, response);
  return response;
}

/** The caller's own headers can hold a prepaid pass, and the seller can charge it, also next to a signed payment. */
function notePass(answer: Fetched | null, warnings: string[]): void {
  if (/[1-9]/.test(answer?.headers["x-session-charged-usd"] ?? "")) warnings.push(PASS_WARNING);
}

function tryAddress(url: string): Address | null {
  try {
    return readAddress(url);
  } catch (error) {
    if (error instanceof PaymentRefusedError) return null;
    throw error;
  }
}

/** Without private headers when the seller is not at the address that the caller wrote them for. */
function initFor(origin: string, first: string | undefined, init: FetchInit): FetchInit {
  if (origin === first) return init;
  const kept = Object.entries(init.headers ?? {}).filter(([name]) => HEADERS_FOR_OTHERS.includes(name.toLowerCase()));
  return { ...init, headers: Object.fromEntries(kept) };
}

async function route(url: string, init: FetchInit, settings: Settings): Promise<PaidResponse> {
  const { options } = settings;
  const targets = settings.mode === "auto_route" ? [url, ...settings.alternatives] : [url];
  // Every seller that could do this job. An open payment to one of them stops all of them.
  const known = targets.map(tryAddress);
  const keys = known.flatMap((address) => (address ? [requestKey(address.url, init)] : []));
  let firstProblem: X402BuyerError | undefined;
  const charges: string[] = []; // one for each lookup so far that a router may have charged
  const refusals: string[] = []; // what to tell when nobody is paid: all of the first seller, and every charge
  for (const [position, target] of targets.entries()) {
    const warnings = [...charges];
    try {
      const address = readAddress(target);
      const own = initFor(address.origin, known[0]?.origin, init);
      const found = await getQuote(address, own, position === 0 ? options.payTo : undefined, settings, keys, warnings);
      if (!("terms" in found)) {
        notePass(found, warnings);
        const free = { signedUsd: toUsd(0), chargedUsd: toUsd(0), paymentId: null, receipt: null };
        return { ...found, ...free, url: address.url, receiptProblem: null, warnings };
      }
      if (position > 0) warnings.push("alternative seller used");
      return await pay(found, own, settings, keys, warnings);
    } catch (error) {
      if (!(error instanceof X402BuyerError)) throw error;
      error.warnings = [...warnings];
      // Both mean that no signed payment has left, so another seller may be tried. Not when the job is locked.
      const refused = error instanceof PaymentRefusedError || error instanceof FetchFailedError;
      if (!refused || error.code === "request_locked") throw error;
      const fresh = warnings.slice(charges.length);
      const lookups = fresh.filter((warning) => warning === CHARGE_WARNING);
      charges.push(...lookups);
      refusals.push(...(firstProblem === undefined ? fresh : lookups));
      firstProblem ??= error;
    }
  }
  if (firstProblem) firstProblem.warnings = refusals;
  throw firstProblem;
}

/** A copy of the request. What cannot be sent exactly as it is given is refused, and never left out or guessed. */
function readInit(init: FetchInit): FetchInit {
  onlyNames(init, ["method", "headers", "body"], "init");
  const { method = "GET", headers = {}, body } = init;
  if (typeof method !== "string" || !METHOD.test(method.toUpperCase())) throw bad("the method is not usable");
  if (body !== undefined && !(body instanceof Uint8Array)) throw bad("a body is a Uint8Array");
  // The entries of a Headers object or a Map are not its properties, so they would all be lost.
  const plain = isObject(headers) && [Object.prototype, null].includes(Object.getPrototypeOf(headers) as object | null);
  if (!plain) throw bad("headers is a plain object with names and texts");
  const pairs: [string, unknown][] = Object.entries(headers);
  for (const [name, value] of pairs) {
    const usable = typeof value === "string" && HEADER_NAME.test(name) && HEADER_VALUE.test(value);
    if (!usable || RESERVED_HEADERS.includes(name.toLowerCase())) {
      throw new X402BuyerError("unsafe_header", "a header is reserved or cannot be sent as it is");
    }
  }
  if (new Set(pairs.map(([name]) => name.toLowerCase())).size !== pairs.length) {
    throw new X402BuyerError("unsafe_header", "a header is given twice");
  }
  const copy = { method: method.toUpperCase(), headers: { ...headers } };
  return body === undefined ? copy : { ...copy, body: Uint8Array.from(body) };
}

/** Sends a request and pays for it when the seller asks and the options allow it. */
export async function x402Fetch(url: string, init: FetchInit, given: BuyerOptions): Promise<PaidResponse> {
  const settings = readSettings(given);
  const { options, telemetry } = settings;
  const request = readInit(init);
  const started = performance.now();
  let outcome = "error";
  let signedUsd = toUsd(0);
  try {
    const response = await route(url, request, settings);
    outcome = Number(response.chargedUsd) > 0 ? "paid" : "free";
    signedUsd = response.signedUsd;
    return response;
  } catch (error) {
    if (error instanceof X402BuyerError) outcome = error.code;
    if (error instanceof PaymentPendingError) signedUsd = error.signedUsd;
    if (error instanceof ReceiptProblemError) signedUsd = error.response.signedUsd;
    throw error;
  } finally {
    if (options.reportTelemetry && telemetry) {
      const event = { outcome, signedUsd, durationMs: Math.round(performance.now() - started) };
      const failed = (error: unknown) => warn("the telemetry function failed", error);
      try {
        Promise.resolve(telemetry(event)).catch(failed);
      } catch (error) {
        failed(error);
      }
    }
  }
}
