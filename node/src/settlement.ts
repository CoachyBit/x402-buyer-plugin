/** Asks the chain whether a signed payment was used, so that an open one does not hold your daily cap for good. */
import type { OpenPayment } from "./ledger.ts";
import { guardedFetch, readLimits, type FetchLimits } from "./netguard.ts";
import { bad } from "./options.ts";
import { isObject, parseObject, writeJson } from "./strict-json.ts";
import { USDC } from "./terms.ts";

/** `authorizationState(address,bytes32)` of the USDC contract. */
const STATE_OF = "0xe94a0102";

/** True: used. False: not used, and too old to be used now. Null: no usable answer. */
export type Settlement = (payment: OpenPayment) => Promise<boolean | null>;

/** A JSON-RPC quantity or word, or null. */
function quantity(value: unknown): bigint | null {
  return typeof value === "string" && /^0x[0-9a-fA-F]{1,64}$/.test(value) ? BigInt(value) : null;
}

/**
 * Your own RPC nodes, by network: `chainCheck({ "eip155:8453": "https://..." })`. The node learns your wallet address and
 * the number of the payment. No node is set by default. A payment that its owner cancelled counts as used, because the
 * chain does not tell the two apart here.
 */
export function chainCheck(rpcUrls: Readonly<Record<string, string>>, given: FetchLimits = {}): Settlement {
  const limits = readLimits(given);
  const urls = new Map(isObject(rpcUrls) ? Object.entries(rpcUrls) : []);
  const usable = [...urls].every(([network, url]) => Object.hasOwn(USDC, network) && typeof url === "string");
  if (urls.size === 0 || !usable) throw bad("rpcUrls names an address for each network, for example eip155:8453");
  if (!limits.allowLocal && ![...urls.values()].every((url) => url.startsWith("https://"))) {
    throw bad("an RPC node needs an https address");
  }
  const ask = async (url: string, method: string, params: unknown[]): Promise<unknown> => {
    const headers = { "content-type": "application/json", accept: "application/json" };
    const body = writeJson({ jsonrpc: "2.0", id: 1, method, params });
    const answer = await guardedFetch(url, { method: "POST", headers, body }, limits);
    const doc = answer.status === 200 ? parseObject(answer.body, limits.maxBytes ?? 1_000_000) : {};
    return (doc["error"] ?? null) === null ? doc["result"] : null;
  };
  return async ({ network, payer, nonce, expires }) => {
    const url = urls.get(network ?? "");
    if (url === undefined || payer === null || nonce === null || expires === null) return null;
    const block = await ask(url, "eth_getBlockByNumber", ["latest", false]);
    const height = isObject(block) ? quantity(block["number"]) : null;
    const time = isObject(block) ? quantity(block["timestamp"]) : null;
    // A node that is behind would call a payment unused that was used since.
    if (height === null || time === null || Number(time) <= expires) return null;
    const data = STATE_OF + payer.slice(2).toLowerCase().padStart(64, "0") + nonce.slice(2).toLowerCase();
    const state = await ask(url, "eth_call", [{ to: USDC[network as keyof typeof USDC], data }, `0x${height.toString(16)}`]);
    const word = typeof state === "string" && state.length === 66 ? quantity(state) : null;
    return word === 0n ? false : word === 1n ? true : null;
  };
}
