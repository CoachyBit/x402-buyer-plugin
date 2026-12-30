/** A pretend seller, router and wallet on a free local port. No real money, key or address. */
import { generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TestContext } from "node:test";
import * as x from "../src/index.ts";
import type { JsonObject } from "../src/strict-json.ts";

// No test may touch the ledger in the home folder of whoever runs it.
const own = realpathSync(mkdtempSync(join(tmpdir(), "x402-buyer-")));
process.env["X402_BUYER_LEDGER"] = join(own, "shared-ledger.db");
process.on("exit", () => {
  rmSync(own, { recursive: true, force: true });
});

export const BASE = "eip155:8453";
export const WALLET = `0x${"Cd".repeat(20)}`;
export const BODY = '{"results":[1]}';
export const b64u = (data: string | Uint8Array) => Buffer.from(data).toString("base64url");
export const code = (wanted: string) => (error: unknown) => error instanceof x.X402BuyerError && error.code === wanted;

export const offer = (more: JsonObject = {}): JsonObject => ({
  scheme: "exact",
  network: BASE,
  asset: x.USDC[BASE],
  amount: "10000",
  payTo: WALLET,
  maxTimeoutSeconds: 60,
  extra: { name: "USD Coin", version: "2" },
  ...more,
});

/** One server that plays the router (/api/x402pilot, /v1/route) and a seller (every other path). */
export class Net {
  base = "";
  offers: unknown = [offer()];
  routerStatus = 200;
  /** An answer, or a function that makes one from the parameters of the question. */
  routerAnswer: unknown = { data: { safe_to_pay: true } };
  /** For a seller whose price depends on the query and the body. Null: it answers 422 and names no price. */
  offersFor: ((query: string, body: string) => JsonObject[] | null) | null = null;
  unsafePaths: string[] = [];
  questions: JsonObject[] = [];
  keys: (string | undefined)[] = [];
  logins: (string | undefined)[] = [];
  paid = 0;
  iatShift = 0;
  seen: [string, string | undefined][] = [];
  status = 200;
  delayMs = 0;
  sentBody = BODY;
  extraHeaders: Record<string, string> = {};
  paidHeaders: Record<string, string> = {};
  refundReason: string | null = null;
  receipt = true;
  jwksStatus = 200;
  claims: (claims: Record<string, JsonObject>) => void = () => undefined;
  readonly #key: KeyObject = generateKeyPairSync("ed25519").privateKey;
  readonly #public: string;

  constructor() {
    this.#public = String(this.#key.export({ format: "jwk" })["x"]);
  }

  #sign(path: string, payment: { accepted: JsonObject; payload: { authorization: JsonObject } }): string {
    const { network, asset, amount } = payment.accepted;
    const free = this.refundReason !== null;
    const claims = {
      proof_of_payment: {
        rail: "x402_exact",
        chain: network,
        asset,
        amount_atomic: free ? "0" : amount,
        payment_identifier: payment.payload.authorization["nonce"],
        ...(free ? {} : { payment_ref: `0x${"11".repeat(32)}` }),
      },
      proof_of_sale: {
        order_id: "ord_1",
        resource: path,
        ...(free ? { refund_reason: this.refundReason } : { settled_at: "2026-01-02T03:04:05Z" }),
      },
      proof_of_data: { payload_sha256: x.payloadSha256(Buffer.from(BODY)) },
    };
    this.claims(claims);
    const iat = Math.floor(Date.now() / 1000) + this.iatShift;
    const parts = [{ alg: "EdDSA", kid: "k1", typ: "x402-receipt+jwt" }, { iss: this.base, iat, ...claims }];
    const input = parts.map((part) => b64u(JSON.stringify(part))).join(".");
    return `${input}.${b64u(sign(null, Buffer.from(input), this.#key))}`;
  }

  async start(t: TestContext): Promise<this> {
    const server = createServer((request, response) => {
      void (async () => {
        const chunks: Buffer[] = [];
        for await (const chunk of request as AsyncIterable<Buffer>) chunks.push(chunk);
        const path = (request.url ?? "").split("?")[0] ?? "";
        const send = (status: number, body: string, headers = {}) => response.writeHead(status, headers).end(body);
        if (path === "/api/x402pilot" || path === "/v1/route") {
          const question = JSON.parse(Buffer.concat(chunks).toString()) as { params: { url: string } };
          this.questions.push(question as unknown as JsonObject);
          this.keys.push(request.headers["x-api-key"]?.toString());
          this.logins.push(request.headers.authorization);
          const unsafe = this.unsafePaths.includes(new URL(question.params.url).pathname);
          const given = this.routerAnswer;
          const answer = typeof given === "function" ? await (given as typeof likeTheGateway)(question.params as unknown as Question) : given;
          return send(this.routerStatus, JSON.stringify(unsafe ? { data: { safe_to_pay: false } } : answer));
        }
        if (path === "/.well-known/jwks.json") {
          return send(this.jwksStatus, JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519", kid: "k1", x: this.#public }] }));
        }
        if (path === "/free") return send(200, "free", this.extraHeaders);
        this.seen.push([path, request.headers.authorization]);
        const header = request.headers["payment-signature"]?.toString();
        if (header === undefined) {
          const query = (request.url ?? "").split("?")[1] ?? "";
          const offers = this.offersFor ? this.offersFor(query, Buffer.concat(chunks).toString()) : this.offers;
          if (this.offersFor && offers === null) return send(422, "{}");
          const challenge = JSON.stringify({ x402Version: 2, accepts: offers });
          return send(402, challenge, { "PAYMENT-REQUIRED": Buffer.from(challenge).toString("base64") });
        }
        this.paid++;
        await new Promise((ready) => setTimeout(ready, this.delayMs));
        const proof = this.receipt ? { "X-x402-Proof": this.#sign(path, JSON.parse(Buffer.from(header, "base64").toString())) } : {};
        const moved = this.status === 302 ? { Location: "http://127.0.0.1:1/" } : {};
        return send(this.status, this.sentBody, { ...proof, ...moved, ...this.paidHeaders });
      })();
    });
    await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
    t.after(() => server.close());
    this.base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    return this;
  }
}

interface Question {
  readonly url: string;
  readonly method: string;
  readonly max_acceptable_usd: number;
  readonly expected_pay_to: string;
}

/**
 * The guard of apix402data.com, cut down to its rules about price and wallets. It asks the seller itself. As there: a POST
 * has an empty JSON object as body, every offer has to be under the limit and pay a named wallet, whatever is not a 402 is
 * "not safe", and a list of wallets that it cannot read is an error without a verdict.
 */
export async function likeTheGateway(params: Question): Promise<JsonObject> {
  const norm = (wallet: string) => {
    const full = /^[0-9a-f]{40}$/i.test(wallet) ? `0x${wallet}` : wallet;
    return full.startsWith("0x") ? full.toLowerCase() : full;
  };
  const named = params.expected_pay_to.split(",").map(norm);
  const readable = /^(0x[0-9a-f]{40}|[1-9A-HJ-NP-Za-km-z]{32,44})$/;
  if (params.expected_pay_to.length > 400 || !named.every((w) => readable.test(w))) return { error: "expected_pay_to" };
  const answer = await fetch(params.url, params.method === "POST" ? { method: "POST", body: "{}" } : {});
  const text = await answer.text();
  const offers = answer.status === 402 ? (JSON.parse(text) as { accepts: { amount: string; payTo: string; network: string }[] }).accepts : [];
  const checks = {
    returns_402: answer.status === 402,
    spend_cap_safe: offers.length > 0 && offers.every((o) => Number(o.amount) <= params.max_acceptable_usd * 1e6),
    payee_consistent: offers.every((o) => named.includes(norm(o.payTo))),
    bad_actor_clean: true,
    prompt_injection_clean: true,
    wallet_unchanged: true,
    siwx_origin_valid: true,
  };
  const safe = Object.values(checks).every(Boolean);
  const accepts_summary = offers.map(({ network, payTo }) => ({ network, payTo }));
  return { ok: true, data: { safe_to_pay: safe, checks, probe: { status: answer.status }, accepts_summary } };
}

/** Signs nothing real. `change` edits the authorization, to play a wrong or hostile wallet. */
export function wallet(change: JsonObject = {}, accepted?: JsonObject, signature: unknown = `0x${"5a".repeat(65)}`): x.Payer {
  return (terms) => {
    const authorization = {
      from: `0x${"ee".repeat(20)}`,
      to: terms.payTo,
      value: String(terms.amountMicro),
      validAfter: "0",
      validBefore: String(Math.floor(Date.now() / 1000) + terms.timeoutSeconds),
      nonce: `0x${randomBytes(32).toString("hex")}`,
      ...change,
    };
    const doc = { x402Version: 2, accepted: accepted ?? terms.raw, payload: { signature, authorization } };
    return Promise.resolve(Buffer.from(JSON.stringify(doc)).toString("base64"));
  };
}

export function options(net: Net, more: Partial<x.BuyerOptions> = {}): x.BuyerOptions {
  return { payer: wallet(), router: { baseUrl: net.base }, ledger: new x.Ledger(":memory:"), limits: { allowLocal: true, totalMs: 400, paidMs: 400 }, ...more };
}
export const get = (net: Net, more: Partial<x.BuyerOptions> = {}, path = "/data") => x.x402Fetch(net.base + path, {}, options(net, more));
