/**
 * Asks a router, before paying, whether a seller is safe to pay.
 *
 * This package never signs a payment for the question. A prepaid pass used as key is charged by the router itself.
 */
import { X402BuyerError } from "./errors.ts";
import { guardedFetch, type FetchLimits } from "./netguard.ts";
import { onlyNames, take } from "./options.ts";
import { isObject, parseObject, writeJson, type JsonObject } from "./strict-json.ts";
import type { PaymentTerms } from "./terms.ts";

export const DEFAULT_ROUTER = "https://apix402data.com";
export const CHARGE_WARNING = "the router may charge your prepaid pass for this lookup, outside your caps";

const NO_VERDICT = "the router gave no verdict";
const NO_PRICE_SEEN = "the router saw no price when it asked this address itself, so it gave no verdict";
const DOOR_CLOSED = "the router has closed the door that this client asks, so no seller can be checked";
const NOT_CHECKED = "the router checks only GET and POST, so it gave no verdict";
/**
 * The most that apix402data.com takes. Your caps are checked here, against the price that you were asked. The router asks
 * without your query and body, so it can see another price, and must not call a seller unsafe for that.
 */
const HIGHEST_LIMIT_USD = 1000;
const ABOUT_THE_SELLER = ["bad_actor_clean", "prompt_injection_clean", "wallet_unchanged", "payee_consistent", "siwx_origin_valid"];
/** A seller that needs a query or a body says one of these to a question without them. */
const ASKED_WRONGLY: readonly unknown[] = [400, 415, 422];

/** The router says that this door is closed or not there. */
const CLOSED = [404, 410, 501];

/**
 * `unavailable`: no answer, no verdict, or the router wanted money for it. `no_door`: the door is closed or not there, so the
 * router will never check anybody. Then nothing is paid, also with `failClosed: false`.
 */
export type Safety = "safe" | "unsafe" | "unavailable" | "no_door";

/** What the router said. `reason` is a text of this package, for a missing verdict. */
export interface Verdict {
  readonly safety: Safety;
  readonly reason: string;
}

const verdict = (safety: Safety, reason = NO_VERDICT): Verdict => ({ safety, reason });

/**
 * The seller did not ask the router for money, so "not safe" says nothing about the price that you were asked. What the
 * router found about the seller itself still counts, for example its host in the block list.
 */
function sawNoPrice({ probe, checks }: JsonObject): boolean {
  const status = isObject(probe) ? probe["status"] : undefined;
  if (!ASKED_WRONGLY.includes(status) || !isObject(checks)) return false;
  return !ABOUT_THE_SELLER.some((name) => checks[name] === false);
}

/**
 * False if the router lists the offers that it saw, and none of them pays your wallet on your network. A seller can show the
 * router other offers than you. Then nobody has checked the wallet that you would pay.
 */
function sawWallet({ accepts_summary: seen }: JsonObject, { payTo, network }: PaymentTerms): boolean {
  if (!Array.isArray(seen)) return true;
  return (seen as unknown[]).some(
    (offer) =>
      isObject(offer) && String(offer["payTo"]).toLowerCase() === payTo && (!("network" in offer) || offer["network"] === network),
  );
}

/** Whether there is a question for this method. For all others nothing is asked, so nothing is charged. */
export function canCheck(method: string): boolean {
  return method === "GET" || method === "POST";
}

export interface Router {
  readonly baseUrl?: string;
  /**
   * `x402pilot` (default) asks `POST /api/x402pilot` with the mode `gate`, which works without a key and has a monthly
   * limit of free calls.
   * `v1_route` asks `POST /v1/route` with the capability `preflight_402`, which needs a key for free calls and costs
   * more after them.
   */
  readonly door?: "x402pilot" | "v1_route";
  /**
   * A prepaid pass as key costs money: after the free calls the router charges it, outside the caps and the ledger of
   * this package. A key does not show whether it is one, so every key needs `acceptPassCharges: true`, and every lookup
   * with a key adds a warning to the answer.
   *
   * A key of apix402data.com (`x402s_`, `x402f_` or `x402k_`) is sent as `Authorization: Bearer`. Any other
   * key goes into `X-API-Key`.
   */
  readonly apiKey?: string;
  readonly acceptPassCharges?: boolean;
  /**
   * Ask with the query string of the seller's address. Default false, because it can hold private data. Needed for sellers
   * that name a price only when the query is right.
   */
  readonly sendQuery?: boolean;
}

const ROUTER_NAMES = ["baseUrl", "door", "apiKey", "acceptPassCharges", "sendQuery"];

/** A copy of the router. Refuses one that would be asked in another way than the caller thinks. */
export function readRouter(given: unknown): Router {
  if (isObject(given)) onlyNames(given, ROUTER_NAMES, "router");
  const router: Record<string, unknown> = isObject(given) ? take(given, ROUTER_NAMES) : { baseUrl: null };
  const { baseUrl, door, apiKey, acceptPassCharges, sendQuery } = router;
  if (sendQuery !== undefined && typeof sendQuery !== "boolean") {
    throw new X402BuyerError("bad_router", "sendQuery is true or false");
  }
  if (
    (baseUrl !== undefined && typeof baseUrl !== "string") ||
    !(door === undefined || door === "x402pilot" || door === "v1_route") ||
    !(apiKey === undefined || (typeof apiKey === "string" && /^[\x21-\x7e]{1,512}$/.test(apiKey)))
  ) {
    throw new X402BuyerError("bad_router", "the router needs a known door and a key of printable ASCII without spaces");
  }
  if (apiKey !== undefined && acceptPassCharges !== true) {
    throw new X402BuyerError(
      "pass_charges_not_accepted",
      "a router key can be a prepaid pass, which the router charges outside your caps; " +
        "set acceptPassCharges: true if you want that",
    );
  }
  return router as Router;
}

/** A closed door often answers with a page. */
function orEmpty(raw: Uint8Array): JsonObject {
  try {
    return parseObject(raw);
  } catch {
    return {};
  }
}

function keyHeader(key: string | undefined): Record<string, string> {
  if (key === undefined) return {};
  return /^x402[sfk]_/.test(key) ? { authorization: `Bearer ${key}` } : { "x-api-key": key };
}

export async function askRouter(
  router: Router,
  url: string,
  method: string,
  terms: PaymentTerms,
  limits: FetchLimits,
): Promise<Verdict> {
  if (!canCheck(method)) return verdict("unavailable", NOT_CHECKED);
  const { origin, pathname, search } = new URL(url);
  const params = {
    url: origin + pathname + (router.sendQuery === true ? search : ""),
    method,
    max_acceptable_usd: HIGHEST_LIMIT_USD,
    expected_pay_to: (terms.expectedWallets ?? [terms.payTo]).join(","),
  };
  const pilot = router.door !== "v1_route";
  const question = pilot
    ? { mode: "gate", params: { action: "guard", ...params } }
    : { capability: "preflight_402", params };
  const headers = { "content-type": "application/json", accept: "application/json" };
  try {
    const answer = await guardedFetch(
      (router.baseUrl ?? DEFAULT_ROUTER).replace(/\/+$/, "") + (pilot ? "/api/x402pilot" : "/v1/route"),
      {
        method: "POST",
        headers: { ...headers, ...keyHeader(router.apiKey) },
        body: writeJson(question),
      },
      limits,
    );
    const closed = CLOSED.includes(answer.status);
    const doc = closed ? orEmpty(answer.body) : parseObject(answer.body, limits.maxBytes ?? 1_000_000);
    const data = doc["data"];
    const found = [doc, data].filter(isObject).filter((part) => "safe_to_pay" in part);
    const refusals = found.filter((part) => part["safe_to_pay"] === false);
    if (refusals.length > 0) {
      // Whatever the status is: a router may refuse with 429.
      return refusals.every(sawNoPrice) ? verdict("unavailable", NO_PRICE_SEEN) : verdict("unsafe");
    }
    if (closed) return verdict("no_door", DOOR_CLOSED);
    if (answer.status !== 200 || found[0]?.["safe_to_pay"] !== true) return verdict("unavailable");
    return verdict(found.every((part) => sawWallet(part, terms)) ? "safe" : "unsafe");
  } catch (error) {
    if (error instanceof X402BuyerError) return verdict("unavailable");
    throw error;
  }
}
