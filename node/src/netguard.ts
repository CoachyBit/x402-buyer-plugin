/**
 * Outbound requests to addresses that came from outside: public targets only, no redirects, small answers, short waits.
 *
 * The name is resolved once, every address it gives is checked, and the connection goes to that checked address. So a
 * name that answers differently the second time cannot lead to a private address.
 */
import { lookup as dnsLookup } from "node:dns/promises";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";
import { FetchFailedError, X402BuyerError } from "./errors.ts";
import { bad, checkFlags, onlyNames, take } from "./options.ts";
import { isWhole } from "./patterns.ts";

export interface FetchLimits {
  /** Default 20000, for each request that carries no payment: connecting, headers and body. */
  readonly totalMs?: number;
  /**
   * Default 120000. The same for the one request that carries a payment, when it is longer than `totalMs`: an answer that
   * is given up there is paid and lost.
   */
  readonly paidMs?: number;
  readonly maxBytes?: number;
  /** For tests only: allows http and private addresses. */
  readonly allowLocal?: boolean;
}

/** Headers and trailers of one answer together. The same limit as in the Python package. */
const MAX_HEADER_BYTES = 65_536;
const MAX_TOTAL_MS = 3_600_000;

const DEFAULT_TOTAL_MS = 20_000;
const DEFAULT_PAID_MS = 120_000;

const LIMIT_NAMES = ["totalMs", "paidMs", "maxBytes", "allowLocal"];

/** A copy of the limits. Refuses those that would limit nothing: `size > NaN` is never true. */
export function readLimits(given: FetchLimits): FetchLimits {
  onlyNames(given, LIMIT_NAMES, "limits");
  const limits = take(given, LIMIT_NAMES);
  const { totalMs = 1, paidMs = 1, maxBytes = 1, allowLocal } = limits;
  checkFlags(allowLocal);
  if (![totalMs, paidMs].every((ms) => isWhole(ms, 1) && ms <= MAX_TOTAL_MS) || !isWhole(maxBytes, 1)) {
    throw bad("totalMs and paidMs are whole numbers from 1 to 3600000, and maxBytes is one above 0");
  }
  return limits;
}

/** The limits of the request that carries a payment. Never shorter than those of the others. */
export function forPaid(limits: FetchLimits): FetchLimits {
  return { ...limits, totalMs: Math.max(limits.totalMs ?? DEFAULT_TOTAL_MS, limits.paidMs ?? DEFAULT_PAID_MS) };
}

/** An answer. Header names are in lower case. */
export interface Fetched {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}

export type Resolver = (host: string) => Promise<readonly string[]>;

export interface FetchInit {
  readonly method?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: Uint8Array | undefined;
}

const blocked = new BlockList();
const RANGES_V4 =
  "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 " +
  "192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4";
for (const range of RANGES_V4.split(" ")) {
  const [net = "", bits] = range.split("/");
  blocked.addSubnet(net, Number(bits), "ipv4");
}
// Public IPv6 is 2000::/3 without documentation, Teredo, 6to4 and other special blocks.
const publicV6 = new BlockList();
publicV6.addSubnet("2000::", 3, "ipv6");
const specialV6 = new BlockList();
for (const [net, bits] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]] as const) {
  specialV6.addSubnet(net, bits, "ipv6");
}

/** False for loopback, private, link-local, reserved, tunnelled and multicast addresses. */
export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !blocked.check(address, "ipv4");
  return family === 6 && publicV6.check(address, "ipv6") && !specialV6.check(address, "ipv6");
}

const systemResolver: Resolver = async (host) => (await dnsLookup(host, { all: true })).map((entry) => entry.address);

/** Returns the parsed address and the one IP address to connect to, or throws. */
export async function checkTarget(
  url: string,
  limits: FetchLimits,
  resolve: Resolver = systemResolver,
): Promise<{ readonly url: URL; readonly address: string }> {
  const unsafe = (message: string): X402BuyerError => new FetchFailedError("unsafe_target", message);
  // The raw text is checked, because URL quietly repairs backslashes, spaces and line breaks.
  if (!URL.canParse(url) || /[\x00-\x20\\\x7f]/.test(url)) throw unsafe("the address cannot be read");
  const parsed = new URL(url);
  if (parsed.username || parsed.password) throw unsafe("the address has a user name in it");
  if (parsed.protocol !== "https:" && !(limits.allowLocal && parsed.protocol === "http:")) {
    throw unsafe("only https is allowed");
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, "");
  let addresses: readonly string[];
  try {
    addresses = isIP(host) ? [host] : await resolve(host);
  } catch (cause) {
    throw new FetchFailedError("dns_failed", "the host name does not resolve", { cause });
  }
  const [address] = addresses;
  if (address === undefined) throw new FetchFailedError("dns_failed", "the host name does not resolve");
  if (!limits.allowLocal && !addresses.every(isPublicAddress)) throw unsafe("the host is not on the public internet");
  return { url: parsed, address };
}

/** The whole answer. When it breaks off, the error has what arrived, because it may have been paid for. */
async function readAll(message: IncomingMessage, maxBytes: number, signal: AbortSignal): Promise<Fetched> {
  const headers = Object.fromEntries(
    Object.entries(message.headers).map(([name, value]) => [name, Array.isArray(value) ? value.join(", ") : (value ?? "")]),
  );
  const chunks: Buffer[] = [];
  const soFar = (): Fetched => ({ status: message.statusCode ?? 0, headers, body: Buffer.concat(chunks) });
  if (!["", "identity"].includes((headers["content-encoding"] ?? "").trim().toLowerCase())) {
    message.destroy();
    throw new FetchFailedError("compressed", "the answer is compressed although that was not asked for", {}, soFar());
  }
  let size = 0;
  try {
    for await (const chunk of message as AsyncIterable<Buffer>) {
      chunks.push(chunk.subarray(0, maxBytes + 1 - size));
      size += chunk.length;
      if (size > maxBytes) throw new FetchFailedError("too_large", "the answer is larger than allowed", {}, soFar());
    }
  } catch (cause) {
    if (cause instanceof FetchFailedError) throw cause;
    const code = signal.aborted ? "timeout" : "fetch_failed";
    throw new FetchFailedError(code, "the answer broke off", { cause }, soFar());
  }
  return soFar();
}

/** Sends one request. A redirect is an answer like any other: it is returned, never followed. */
export async function guardedFetch(
  target: string,
  init: FetchInit = {},
  givenLimits: FetchLimits = {},
  resolve?: Resolver,
): Promise<Fetched> {
  const limits = readLimits(givenLimits);
  const { url, address } = await checkTarget(target, limits, resolve);
  const send = url.protocol === "https:" ? httpsRequest : httpRequest;
  const signal = AbortSignal.timeout(limits.totalMs ?? DEFAULT_TOTAL_MS);
  const own = ["host", "accept-encoding", "connection", "content-length"];
  const given = Object.entries(init.headers ?? {}).filter(([name]) => !own.includes(name.toLowerCase()));
  const headers = {
    ...Object.fromEntries(given),
    "accept-encoding": "identity",
    ...(init.body === undefined ? {} : { "content-length": String(init.body.byteLength) }),
  };
  try {
    const message = await new Promise<IncomingMessage>((ready, fail) => {
      const request = send(
        url,
        {
          method: init.method ?? "GET",
          path: target.replace(/^[^:]*:\/\/[^/?#]*/, "").replace(/#.*$/s, "").replace(/^(?!\/)/, "/"), // as given
          headers,
          maxHeaderSize: MAX_HEADER_BYTES,
          agent: false,
          signal,
          lookup: (_host, options, done) => {
            const family = isIP(address);
            if (options.all) done(null, [{ address, family }]);
            else done(null, address, family);
          },
        },
        ready,
      );
      // One of these always comes, whatever the server does. Without a listener an upgrade would end in silence.
      const stop = (why: string) => {
        fail(new Error(why));
        request.destroy();
      };
      request.on("error", fail);
      request.on("close", () => fail(new Error("closed without an answer")));
      request.on("upgrade", (_answer, socket) => {
        socket.destroy();
        stop("the server wants another protocol");
      });
      signal.addEventListener("abort", () => stop("timeout"), { once: true });
      request.end(init.body);
    });
    return await readAll(message, limits.maxBytes ?? 1_000_000, signal);
  } catch (cause) {
    if (cause instanceof X402BuyerError) throw cause;
    if (signal.aborted) throw new FetchFailedError("timeout", "no usable answer", { cause });
    const large = cause instanceof Error && "code" in cause && cause.code === "HPE_HEADER_OVERFLOW";
    throw new FetchFailedError(large ? "too_large" : "fetch_failed", "no usable answer", { cause });
  }
}
