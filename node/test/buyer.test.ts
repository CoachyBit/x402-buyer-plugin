import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createServer as createTcp, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { inspect } from "node:util";
import * as x from "../src/index.ts";
import { readAddress } from "../src/address.ts";
import { CHARGE_WARNING } from "../src/lookup.ts";
import { checkTarget, guardedFetch, isPublicAddress, type FetchInit } from "../src/netguard.ts";
import type { JsonObject } from "../src/strict-json.ts";
import { b64u, BASE, BODY, code, get, Net, offer, options, wallet, WALLET } from "./helpers.ts";

test("a good call is looked up, paid once and proven", async (t) => {
  const net = await new Net().start(t);
  const got = await get(net, {}, "/data?token=private");
  assert.deepEqual([got.status, got.body.toString(), got.signedUsd, got.chargedUsd], [200, BODY, "0.010000", "0.010000"]);
  assert.ok(got.receipt !== null && got.receiptProblem === null);
  const params = { action: "guard", url: `${net.base}/data`, method: "GET", max_acceptable_usd: 1000, expected_pay_to: WALLET.toLowerCase() };
  assert.deepEqual([net.questions, net.paid], [[{ mode: "gate", params }], 1]);
  assert.equal((await get(net, {}, "/free")).signedUsd, "0.000000");
  await get(net, { router: { baseUrl: net.base, door: "v1_route", apiKey: "k", acceptPassCharges: true } });
  assert.deepEqual([net.questions.at(-1)?.["capability"], net.keys.at(-1), net.logins.at(-1)], ["preflight_402", "k", undefined]);
  for (const apiKey of ["x402s_0123", "x402f_0123", "x402k_0123"]) {
    await get(net, { router: { baseUrl: net.base, apiKey, acceptPassCharges: true } });
    assert.deepEqual([net.keys.at(-1), net.logins.at(-1)], [undefined, `Bearer ${apiKey}`], "a sub-key works in no other header");
  }
  assert.ok(net.seen.every(([, login]) => login === undefined), "the seller never sees the key of the router");
});

test("a router key needs an explicit yes to charges outside the caps, and then every lookup warns", async (t) => {
  const net = await new Net().start(t);
  const ask = (router: unknown) => get(net, { payer: () => assert.fail("the wallet was asked"), router: router as x.Router });
  for (const acceptPassCharges of [undefined, false, null, 1, "yes"]) {
    await assert.rejects(ask({ baseUrl: net.base, apiKey: "k", acceptPassCharges }), code("pass_charges_not_accepted"));
  }
  for (const apiKey of ["", " ", "a b", "a\r\nX-Evil: 1", "k\n", "caf\u00e9", "k".repeat(513), 5, null]) {
    await assert.rejects(ask({ baseUrl: net.base, apiKey, acceptPassCharges: true }), code("bad_router"));
  }
  for (const door of ["v2", "", "GATE402", null]) await assert.rejects(ask({ baseUrl: net.base, door }), code("bad_router"));
  for (const router of ["x", { baseUrl: 5 }]) await assert.rejects(ask(router), code("bad_router"));
  assert.deepEqual([net.questions.length, net.paid], [0, 0]);
  for (const mode of ["strict", "warn", "auto_route"] as const) {
    const router = { baseUrl: net.base, apiKey: "k", acceptPassCharges: true };
    const { warnings } = await get(net, { mode, router });
    assert.ok(warnings.length === 1 && /prepaid pass.*outside your caps/.test(warnings[0] ?? ""));
    assert.deepEqual((await get(net, { mode, router }, "/free")).warnings, []);
    assert.deepEqual((await get(net, { mode })).warnings, []);
  }
});

test("refund reasons: the shared schema and refused values give the same result as in Python", () => {
  const read = (name: string) => JSON.parse(readFileSync(new URL(`../../docs/schemas/${name}`, import.meta.url), "utf8")) as JsonObject;
  const values = read("refund-reason.schema.json")["enum"] as string[];
  const refused = read("refund-reason.refused.json")["refused"] as unknown[];
  assert.deepEqual([...x.REFUND_REASONS], values);
  assert.ok(values.length === 6 && refused.length >= 20);
  const { privateKey } = generateKeyPairSync("ed25519");
  const jwk = { kty: "OKP", crv: "Ed25519", kid: "k1", x: String(privateKey.export({ format: "jwk" })["x"]) };
  const keys = x.readJwks(Buffer.from(JSON.stringify({ keys: [jwk] })));
  const now = new Date("2026-01-02T03:04:05Z");
  const check = (refund_reason: unknown) => {
    const claims = {
      iss: "https://seller.example",
      iat: now.getTime() / 1000,
      proof_of_payment: { rail: "x402_exact", chain: BASE, asset: "0xab", amount_atomic: "0" },
      proof_of_sale: { order_id: "ord_1", resource: "/data", refund_reason },
      proof_of_data: { payload_sha256: x.payloadSha256(Buffer.from("{}")) },
    };
    const input = [{ alg: "EdDSA", kid: "k1", typ: "x402-receipt+jwt" }, claims].map((p) => b64u(JSON.stringify(p))).join(".");
    const token = `${input}.${b64u(sign(null, Buffer.from(input), privateKey))}`;
    return x.verifyReceipt(token, keys, { body: Buffer.from("{}"), now }).refundReason;
  };
  for (const value of values) assert.equal(check(value), value);
  for (const value of [...refused, null]) assert.throws(() => check(value), code("bad_claim"), JSON.stringify(value));
});

test("bad offers are never signed", async (t) => {
  const net = await new Net().start(t);
  const never: x.Payer = () => assert.fail("the wallet was asked");
  const cases: [JsonObject, string][] = [
    [{ asset: `0x${"ab".repeat(20)}` }, "asset_mismatch"],
    [{ asset: x.USDC["eip155:137"] }, "asset_mismatch"],
    [{ network: "eip155:1" }, "network_not_supported"],
    [{ network: "toString" }, "network_not_supported"],
    [{ network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" }, "network_not_supported"],
    [{ scheme: "upto" }, "network_not_supported"],
    [{ extra: { decimals: 18 } }, "decimals_mismatch"],
    [{ decimals: "6" }, "decimals_mismatch"],
    [{ payTo: "0x123" }, "bad_terms"],
    [{ payTo: `0x${"0".repeat(40)}` }, "bad_terms"],
    [{ amount: "50001" }, "over_call_cap"],
    ...["0", "-1", "1e4", 10000].map((amount): [JsonObject, string] => [{ amount }, "bad_terms"]),
    [{ maxTimeoutSeconds: 301 }, "deadline_too_long"],
    [{ maxTimeoutSeconds: null }, "bad_terms"],
  ];
  for (const [change, wanted] of cases) {
    net.offers = [offer(change)];
    await assert.rejects(get(net, { payer: never }), code(wanted), JSON.stringify(change));
  }
  for (const offers of [[], Array(33).fill({}), "x", [1], null]) {
    net.offers = offers;
    await assert.rejects(get(net, { payer: never }), code("bad_terms"));
  }
  net.offers = [offer()];
  await assert.rejects(get(net, { payer: never, payTo: `0x${"ee".repeat(20)}` }), code("payee_mismatch"));
  await assert.rejects(get(net, { payer: never, networks: ["eip155:137"] }), code("network_not_allowed"));
  await assert.rejects(get(net, { payer: never, blockDomains: ["127.0.0.1"], allowDomains: ["127.0.0.1"] }), code("domain_blocked"));
  await assert.rejects(get(net, { payer: never, allowDomains: ["example"] }), code("domain_not_allowed"));
  net.offers = [offer({ asset: "0x00", amount: "1" }), offer({ amount: "30000" }), offer({ amount: "20000" })];
  assert.equal((await get(net)).signedUsd, "0.020000");
});

test("the router decides, and no answer means no", async (t) => {
  const net = await new Net().start(t);
  net.unsafePaths = ["/data", "/two"];
  await assert.rejects(get(net), code("seller_unsafe"));
  assert.equal((await get(net, { mode: "warn" })).warnings.length, 1);
  const alternatives = [`${net.base}/two`, `${net.base}/three`];
  net.paid = 0;
  const got = await get(net, { mode: "auto_route", alternatives });
  assert.deepEqual([got.url, got.warnings, net.paid], [alternatives[1], ["alternative seller used"], 1]);
  await assert.rejects(get(net, { mode: "auto_route" }), code("seller_unsafe"));
  net.unsafePaths = [];
  for (const [status, answer] of [[402, {}], [500, {}], [302, {}], [200, []], [200, {}], [200, { data: { safe_to_pay: "true" } }], [429, { safe_to_pay: true }], [200, { safe_to_pay: null, data: { safe_to_pay: true } }]]) {
    [net.routerStatus, net.routerAnswer] = [status as number, answer];
    await assert.rejects(get(net, { mode: "warn" }), code("lookup_unavailable"));
  }
  assert.equal((await get(net, { failClosed: false })).warnings.length, 1);
  assert.equal(net.paid, 2);
  for (const status of [200, 402, 429, 500]) {
    for (const answer of [{ safe_to_pay: false }, { data: { safe_to_pay: false } }, { safe_to_pay: true, data: { safe_to_pay: false } }]) {
      [net.routerStatus, net.routerAnswer] = [status, answer];
      await assert.rejects(get(net, { failClosed: false }), code("seller_unsafe"));
    }
  }
  assert.equal(net.paid, 2);
});

test("a retry never pays a second seller for the same job", async (t) => {
  const net = await new Net().start(t);
  const ledger = new x.Ledger(":memory:");
  const url = (path: string) => net.base + path;
  const call = (path: string, others: string[]) => get(net, { ledger, mode: "auto_route", alternatives: others.map(url) }, path);
  net.status = 500;
  await assert.rejects(call("/a", ["/b", "/c"]), code("pending_verification"));
  net.status = 200;
  for (const [first, others] of [["/a", ["/b", "/c"]], ["/b", ["/a"]], ["/d", ["/a"]], ["/c", ["/a#x"]]] as [string, string[]][]) {
    await assert.rejects(call(first, others), code("request_locked"));
  }
  net.unsafePaths = ["/a"];
  await assert.rejects(call("/a", ["/b", "/c"]), code("request_locked"));
  assert.equal(net.paid, 1);
  ledger.resolve(ledger.pending()[0]?.id ?? "", false);
  assert.equal((await call("/a", ["/b", "/c"])).url, url("/b"));
});

test("parallel copies of one job pay one seller", async (t) => {
  const net = await new Net().start(t);
  net.delayMs = 100;
  const more = { ledger: new x.Ledger(":memory:"), mode: "auto_route" as const, alternatives: [`${net.base}/b`] };
  const all = await Promise.allSettled([get(net, more), get(net, more), get(net, more)]);
  assert.deepEqual([all.filter((r) => r.status === "fulfilled").length, net.paid], [1, 1]);
  for (const r of all) if (r.status === "rejected") assert.ok(code("request_locked")(r.reason));
  assert.ok(net.seen.every(([path]) => path !== "/b"));
});

test("another spelling is the same request, and private headers stay with the first seller", async (t) => {
  const net = await new Net().start(t);
  const other = await new Net().start(t);
  const ledger = new x.Ledger(":memory:");
  net.status = 500;
  for (const url of [`${net.base}/data`, `${net.base}/data#x`, `${net.base}/data?`, `${net.base}/d%61ta`, `HTTP${net.base.slice(4)}/data`]) {
    await assert.rejects(x.x402Fetch(url, {}, options(net, { ledger })));
  }
  assert.equal(net.paid, 1);
  Object.assign(net, { status: 200, unsafePaths: ["/a"] });
  const headers = { Authorization: "Bearer for-a", Accept: "text/plain" };
  const send = (alternative: string) =>
    x.x402Fetch(`${net.base}/a`, { headers }, options(net, { mode: "auto_route", alternatives: [alternative] }));
  assert.equal((await send(`${other.base}/b`)).chargedUsd, "0.010000");
  assert.ok(other.seen.length > 0 && other.seen.every(([, login]) => login === undefined));
  await send(`${net.base}/b`);
  assert.ok(net.seen.some(([path, login]) => path === "/b" && login === "Bearer for-a"));
});

interface Shared {
  readonly same: [string, string | null][];
  readonly hosts: [string, string | null][];
  readonly amounts: [unknown, number | null][];
}
const SHARED = JSON.parse(readFileSync(new URL("../../docs/examples/addresses.json", import.meta.url), "utf8")) as Shared;

test("a cap is an amount or refused, the same as in Python", async (t) => {
  const net = await new Net().start(t);
  assert.ok(SHARED.amounts.length > 35);
  for (const [given, micro] of SHARED.amounts) {
    for (const name of ["maxPerCallUsd", "maxDailyUsd"]) {
      const more = { payer: wallet(), [name]: given } as Partial<x.BuyerOptions>;
      const enough = name === "maxPerCallUsd" ? "over_call_cap" : "over_daily_cap";
      if (micro !== null && micro >= 10_000) assert.equal((await get(net, more)).signedUsd, "0.010000");
      else await assert.rejects(get(net, more), code(micro === null ? "malformed_input" : enough), JSON.stringify(given));
    }
  }
});

test("an entry of a domain list can match or is refused, the same as in Python", async () => {
  assert.ok(SHARED.hosts.length > 40);
  // Port 1 and a private address: nothing is sent, only the code of the refusal is read.
  const ask = (host: string, more: Partial<x.BuyerOptions>) =>
    x.x402Fetch(`https://${host}/x`, {}, { payer: never, ledger: new x.Ledger(":memory:"), ...more });
  for (const [entry, host] of SHARED.hosts) {
    if (host === null) {
      for (const name of ["blockDomains", "allowDomains"]) {
        await assert.rejects(ask("10.1.2.3", { [name]: [entry] }), code("malformed_input"), JSON.stringify(entry));
      }
      continue;
    }
    for (const blocked of [host, `a.${host}`]) {
      if (blocked === "a.10.1.2.3") continue; // not an address at all
      await assert.rejects(ask(blocked, { blockDomains: [entry] }), code("domain_blocked"), entry);
    }
    await assert.rejects(ask("10.9.9.9", { allowDomains: [entry] }), code("domain_not_allowed"), entry);
    if (host === "10.1.2.3") await assert.rejects(ask(host, { allowDomains: [entry] }), code("unsafe_target"), entry);
  }
});

test("addresses have one spelling, the same as in Python", () => {
  const { same } = SHARED;
  assert.ok(same.length > 50);
  for (const [given, wanted] of same) {
    if (wanted === null) assert.throws(() => readAddress(given), code("bad_url"), given);
    else assert.deepEqual([readAddress(given).url, readAddress(wanted).url], [wanted, wanted]);
  }
});

test("the ledger refuses what would lose track of money", async (t) => {
  const net = await new Net().start(t);
  const ledger = new x.Ledger(":memory:");
  const slow: x.Payer = (terms) => {
    ledger.resolve(ledger.pending()[0]?.id ?? "", false); // somebody frees the entry while the wallet still asks
    return wallet()(terms);
  };
  await assert.rejects(get(net, { ledger, payer: slow }), code("reservation_lost"));
  assert.equal(net.paid, 0);
  const { paymentId } = await get(net, { ledger });
  for (const moved of [true, false]) assert.throws(() => ledger.resolve(paymentId ?? "", moved), code("unknown_payment"));
  net.status = 500;
  await assert.rejects(get(net, { ledger }, "/open"));
  assert.equal(ledger.spentMicro(Date.now() / 1000 + 86_400 + 30), 10_000, "it could move money for 60 seconds");
  assert.equal(ledger.spentMicro(Date.now() / 1000 + 86_400 + 90), 0);
  assert.equal(ledger.pending().length, 1, "nobody has said yet what became of it");
  for (const amount of [0, -1, 1.5, Number.NaN, true, "1", null] as number[]) {
    assert.throws(() => ledger.reserve("r", amount, 10, 0), code("malformed_input"));
    assert.throws(() => ledger.check(["r"], amount, 10, 0), code("malformed_input"));
  }
  for (const now of [Number.NaN, Infinity, -Infinity]) {
    assert.throws(() => new x.Ledger(":memory:").reserve("r", 1, 10, now), code("over_daily_cap"));
  }
});

test("the answer of an open payment is kept", async (t) => {
  const net = await new Net().start(t);
  const events: x.TelemetryEvent[] = [];
  Object.assign(net, { status: 502, sentBody: "tx 0x11" });
  const pending = async (more: Partial<x.BuyerOptions>, path: string) => {
    const error: unknown = await get(net, more, path).then(() => null, (reason: unknown) => reason);
    assert.ok(error instanceof x.PaymentPendingError);
    return error.answer;
  };
  const answer = await pending({ reportTelemetry: true, telemetry: (event) => void events.push(event) }, "/data");
  assert.deepEqual([answer?.status, answer?.body.toString()], [502, "tx 0x11"]);
  assert.deepEqual([events[0]?.outcome, events[0]?.signedUsd], ["pending_verification", "0.010000"]);
  Object.assign(net, { status: 200, sentBody: "x".repeat(3000) });
  const large = await pending({ limits: { allowLocal: true, maxBytes: 2000 } }, "/large");
  assert.deepEqual([large?.status, large?.body.length, "x-x402-proof" in (large?.headers ?? {})], [200, 2001, true]);
});

test("receipts must belong to this payment and to this moment", async (t) => {
  const net = await new Net().start(t);
  net.claims = (claims) => void delete (claims["proof_of_payment"] as Record<string, unknown>)["payment_identifier"];
  const got = await get(net);
  assert.deepEqual([got.receiptProblem, got.receipt !== null, got.chargedUsd], ["not_bound", true, "0.010000"]);
  await assert.rejects(get(net, { requireReceipt: true }), code("not_bound"));
  net.refundReason = "empty_result";
  assert.equal((await get(net)).chargedUsd, "0.010000", "a loose $0 proves nothing");
  Object.assign(net, { claims: () => undefined, refundReason: null });
  for (const [shift, wanted] of [[-3600, "signed_before_payment"], [3600, "from_the_future"]] as const) {
    net.iatShift = shift;
    await assert.rejects(get(net), code(wanted));
  }
});

test("a wallet that signs something else is not used", async (t) => {
  const net = await new Net().start(t);
  const changes: JsonObject[] = [
    { to: `0x${"ee".repeat(20)}` },
    { value: "10001" },
    { value: 10000 },
    { nonce: "0x12" },
    { validBefore: "0" },
    { validBefore: String(2 ** 40) },
    { validBefore: String(Math.floor(Date.now() / 1000) + 180) },
    { from: null },
    { from: "0x12" },
    { validBefore: "soon" },
  ];
  const ledger = new x.Ledger(":memory:");
  const wallets = [...changes.map((change) => wallet(change)), ...[null, "", "0x", "0x00", 5].map((s) => wallet({}, undefined, s)), wallet({}, offer({ amount: "9" })), () => Promise.resolve("%%%")];
  for (const payer of wallets) await assert.rejects(get(net, { payer, ledger }), code("payer_mismatch"));
  await assert.rejects(get(net, { ledger, payer: () => Promise.reject(new Error("locked")) }), /locked/);
  assert.deepEqual([net.paid, ledger.pending(), ledger.spentMicro(0)], [0, [], 0]);
  const payer = wallet({ nonce: `0x${"aa".repeat(32)}` });
  await get(net, { payer, ledger }, "/one");
  await assert.rejects(get(net, { payer, ledger }, "/two"), code("nonce_reused"));
});

test("the daily cap holds for parallel calls and ends after a day", async (t) => {
  const net = await new Net().start(t);
  const ledger = new x.Ledger(":memory:");
  const all = await Promise.allSettled(Array.from({ length: 8 }, (_, n) => get(net, { ledger, maxDailyUsd: "0.03" }, `/${n}`)));
  assert.deepEqual([all.filter((r) => r.status === "fulfilled").length, net.paid], [3, 3]);
  assert.equal(ledger.spentMicro(Date.now() / 1000), 30_000);
  assert.equal(ledger.spentMicro(Date.now() / 1000 + 86_401), 0);
});

test("a payment without an answer locks the request until it is resolved", async (t) => {
  const net = await new Net().start(t);
  for (const status of [302, 400, 402, 409, 500]) {
    const ledger = new x.Ledger(":memory:");
    Object.assign(net, { status, paid: 0 });
    let pending: x.PaymentPendingError | undefined;
    await assert.rejects(get(net, { ledger }), (error) => (pending = error as x.PaymentPendingError) instanceof x.PaymentPendingError);
    assert.deepEqual(ledger.pending(), [{ id: pending?.paymentId, nonce: pending?.nonce }]);
    net.status = 200;
    await assert.rejects(get(net, { ledger }), code("request_locked"));
    assert.equal(net.paid, 1);
    ledger.resolve(pending?.paymentId ?? "", false);
    await get(net, { ledger });
    assert.throws(() => ledger.resolve("nothing", true), code("unknown_payment"));
  }
});

test("a timeout stays locked over a restart, and auto_route does not pay twice", async (t) => {
  const net = await new Net().start(t);
  const folder = mkdtempSync(join(tmpdir(), "x402-buyer-"));
  t.after(() => rmSync(folder, { recursive: true }));
  const first = new x.Ledger(join(folder, "ledger.db"));
  net.delayMs = 700;
  await assert.rejects(get(net, { ledger: first, mode: "auto_route", alternatives: [`${net.base}/b`] }), code("pending_verification"));
  first.close();
  net.delayMs = 0;
  const second = new x.Ledger(join(folder, "ledger.db"));
  await assert.rejects(get(net, { ledger: second }), code("request_locked"));
  assert.equal(net.paid, 1);
  second.close();
});

test("receipts: $0 skips, wrong claims, changed bodies and missing keys", async (t) => {
  const net = await new Net().start(t);
  for (const reason of x.REFUND_REASONS) {
    net.refundReason = reason;
    const ledger = new x.Ledger(":memory:");
    const got = await get(net, { ledger });
    assert.deepEqual([got.receipt?.refundReason, got.chargedUsd, got.signedUsd], [reason, "0.000000", "0.010000"]);
    assert.equal(ledger.spentMicro(Date.now() / 1000), 10_000);
  }
  net.refundReason = null;
  const wrong: [string, JsonObject, string][] = [
    ["proof_of_payment", { amount_atomic: "9999" }, "amount_atomic_mismatch"],
    ["proof_of_payment", { chain: "eip155:1" }, "chain_mismatch"],
    ["proof_of_payment", { asset: "0x00" }, "asset_mismatch"],
    ["proof_of_payment", { payment_identifier: "0x00" }, "payment_identifier_mismatch"],
    ["proof_of_sale", { refund_reason: "because" }, "bad_claim"],
    ["proof_of_data", { payload_sha256: "00".repeat(32) }, "payload_mismatch"],
  ];
  for (const [part, change, wanted] of wrong) {
    net.claims = (claims) => Object.assign(claims[part] ?? {}, change);
    await assert.rejects(get(net), (error) => error instanceof x.ReceiptProblemError && error.code === wanted && error.response.body.toString() === BODY);
  }
  net.claims = () => undefined;
  net.sentBody = '{"results":[2]}';
  await assert.rejects(get(net), code("payload_mismatch"));
  Object.assign(net, { sentBody: BODY, receipt: false });
  assert.equal((await get(net)).receiptProblem, "missing");
  await assert.rejects(get(net, { requireReceipt: true }), code("missing"));
  Object.assign(net, { receipt: true, jwksStatus: 404, paid: 0 });
  await assert.rejects(get(net, { requireReceipt: true }), code("no_seller_key"));
  assert.equal(net.paid, 0);
});

test("telemetry is off by default, says little, and cannot cost an answer", async (t) => {
  const net = await new Net().start(t);
  const seen: x.TelemetryEvent[] = [];
  const telemetry = (event: x.TelemetryEvent) => void seen.push(event);
  await get(net, { telemetry });
  assert.equal(seen.length, 0);
  await get(net, { telemetry, reportTelemetry: true });
  assert.deepEqual(Object.keys(seen[0] ?? {}), ["outcome", "signedUsd", "durationMs"]);
  await assert.rejects(get(net, { reportTelemetry: true }), code("malformed_input"));
  const warned = new Promise((ready) => process.once("warning", ready));
  await get(net, { reportTelemetry: true, telemetry: () => { throw new Error("disk full"); } });
  assert.match(String(await warned), /telemetry function failed: Error/);
  const again = new Promise((ready) => process.once("warning", ready));
  await get(net, { reportTelemetry: true, telemetry: () => Promise.reject(new Error("net down")) });
  assert.match(String(await again), /telemetry function failed: Error/);
});

test("options and headers that make no sense are refused", async (t) => {
  const net = await new Net().start(t);
  const bad: Partial<x.BuyerOptions>[] = [
    { maxPerCallUsd: -1 },
    { maxPerCallUsd: Number.NaN },
    { maxDailyUsd: "0.0000001" },
    { networks: ["eip155:1"] },
    { networks: [] },
    { maxTimeoutSeconds: 0 },
    { allowDomains: ["https://a.example"] },
    { mode: "yolo" as "warn" },
    { limits: {}, router: { baseUrl: "http://router.example" } },
  ];
  for (const more of bad) await assert.rejects(get(net, more), code("malformed_input"));
  for (const name of ["PAYMENT-SIGNATURE", "x-payment", "Host", "X-A\r\nX-B"]) {
    await assert.rejects(x.x402Fetch(net.base, { headers: { [name]: "x" } }, options(net)), code("unsafe_header"));
  }
});

test("network guard: private addresses in every spelling", async () => {
  const privates =
    "127.0.0.1 127.8.9.1 0.0.0.0 10.0.0.1 172.16.0.1 172.31.255.255 192.168.0.1 169.254.169.254 100.64.0.1 224.0.0.1 " +
    "255.255.255.255 ::1 :: ::127.0.0.1 fec0::1 5f00::1 4000::1 fe80::1 fc00::1 fd12::1 ff02::1 ::ffff:127.0.0.1 ::ffff:10.0.0.1 64:ff9b::7f00:1 2002:7f00:1:: " +
    "2001:0:4136:e378:8000:63bf:3fff:fdd2 2001:db8::1 nonsense";
  for (const address of privates.split(" ")) {
    assert.equal(isPublicAddress(address), false, address);
    await assert.rejects(checkTarget("https://seller.example/", {}, () => Promise.resolve(["1.1.1.1", address])), code("unsafe_target"));
  }
  for (const address of ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"]) assert.equal(isPublicAddress(address), true);
  const urls = ["https://127.0.0.1/", "https://2130706433/", "https://0x7f.1/", "https://0177.0.0.1/", "https://127.1/", "https://[::1]/", "https://[::ffff:7f00:1]/", "https://localhost/"];
  for (const url of urls) await assert.rejects(checkTarget(url, {}), code("unsafe_target"), url);
  const never = () => assert.fail("a lookup was made");
  for (const url of ["http://a.example/", "file:///etc/passwd", "https://u:p@a.example/", "https://a.example\\@127.0.0.1/", "https://a.example/\r\nX: 1", "//a.example", ""]) {
    await assert.rejects(checkTarget(url, {}, never), code("unsafe_target"), url);
  }
});

test("network guard: pinned address, no redirects, limits and no compression", async (t) => {
  const net = await new Net().start(t);
  const port = new URL(net.base).port;
  let lookups = 0;
  const got = await guardedFetch(`http://name.example:${port}/free`, {}, { allowLocal: true }, () => Promise.resolve((lookups++, ["127.0.0.1"])));
  assert.deepEqual([got.status, lookups], [200, 1]);
  await assert.rejects(guardedFetch(`${net.base}/free`, {}, { allowLocal: true, maxBytes: 3 }), code("too_large"));
  net.extraHeaders = { "Content-Encoding": "gzip" };
  await assert.rejects(guardedFetch(`${net.base}/free`, {}, { allowLocal: true }), code("compressed"));
  await assert.rejects(guardedFetch("http://127.0.0.1:1/", {}, { allowLocal: true }), code("fetch_failed"));
});

interface Vector {
  readonly expect: "accept" | "reject";
  readonly code: string | null;
  readonly now: string;
  readonly body: string;
  readonly receipt: string;
  readonly amount_atomic: string;
  readonly refund_reason: string | null;
}

test("vectors: the frozen x402QA v1 set", () => {
  const folder = new URL("../../docs/examples/", import.meta.url);
  const keys = x.readJwks(readFileSync(new URL("jwks.json", folder)));
  const names = readdirSync(folder).filter((name) => name.endsWith(".vector.json"));
  assert.equal(names.length, 24);
  for (const name of names) {
    const v = JSON.parse(readFileSync(new URL(name, folder), "utf8")) as Vector;
    const run = () => x.verifyReceipt(v.receipt, keys, { body: Buffer.from(v.body), now: new Date(v.now) });
    if (v.expect === "reject") assert.throws(run, code(v.code ?? ""), name);
    else assert.deepEqual([run().amountAtomic, run().refundReason], [v.amount_atomic, v.refund_reason], name);
  }
});

test("vectors: the second set, for rules that the first one does not notice", () => {
  const folder = new URL("../../docs/examples/strict/", import.meta.url);
  const keys = x.readJwks(readFileSync(new URL("jwks.json", folder)));
  const names = readdirSync(folder).filter((name) => name.endsWith(".vector.json"));
  assert.equal(names.length, 12);
  for (const name of names) {
    const v = JSON.parse(readFileSync(new URL(name, folder), "utf8")) as Vector;
    assert.equal(v.expect, "reject");
    const run = () => x.verifyReceipt(v.receipt, keys, { body: Buffer.from(v.body), now: new Date(v.now) });
    assert.throws(run, code(v.code ?? ""), name);
  }
});

const never: x.Payer = () => assert.fail("the wallet was asked");

test("hardening: a payer cannot change what its answer is compared with", async (t) => {
  const net = await new Net().start(t);
  const edits: ((terms: Record<string, unknown>) => void)[] = [
    (terms) => void (terms["amountMicro"] = 900_000_000),
    (terms) => void (terms["payTo"] = `0x${"99".repeat(20)}`),
    (terms) => void (terms["timeoutSeconds"] = 10 ** 8),
    (terms) => void ((terms["raw"] as JsonObject)["network"] = "eip155:1"),
    (terms) => void ((terms["raw"] as JsonObject)["amount"] = "900000000"),
    (terms) => void (((terms["raw"] as JsonObject)["extra"] as JsonObject)["name"] = "Other"),
  ];
  for (const edit of edits) {
    const ledger = new x.Ledger(":memory:");
    const payer: x.Payer = (terms) => {
      edit(terms as unknown as Record<string, unknown>);
      return wallet()(terms);
    };
    await assert.rejects(get(net, { ledger, payer }), code("payer_mismatch"));
    assert.deepEqual([net.paid, ledger.pending()], [0, []]);
  }
});

test("hardening: a retry with another list of alternatives pays nobody", async (t) => {
  const net = await new Net().start(t);
  const folder = mkdtempSync(join(tmpdir(), "x402-buyer-"));
  t.after(() => rmSync(folder, { recursive: true }));
  const retries: [string, string[], "strict" | "auto_route"][] = [
    ["/a", [], "strict"],
    ["/b", [], "strict"],
    ["/a", [], "auto_route"],
    ["/a", ["/c"], "auto_route"],
    ["/c", ["/a"], "auto_route"],
    ["/c", ["/b"], "auto_route"],
  ];
  for (const [n, [path, others, mode]] of retries.entries()) {
    const file = join(folder, `${n}.db`);
    const list = (paths: string[]) => paths.map((other) => net.base + other);
    Object.assign(net, { unsafePaths: ["/a"], status: 500, paid: 0 });
    const first = new x.Ledger(file);
    const lost: unknown = await get(net, { ledger: first, mode: "auto_route", alternatives: list(["/b"]) }, "/a").catch((e: unknown) => e);
    assert.ok(lost instanceof x.PaymentPendingError);
    first.close();
    Object.assign(net, { unsafePaths: [], status: 200 });
    const ledger = new x.Ledger(file);
    const again = () => get(net, { ledger, mode, alternatives: list(others) }, path);
    await assert.rejects(again(), code("request_locked"));
    assert.equal(net.paid, 1);
    ledger.resolve(lost.paymentId, false);
    assert.equal((await again()).chargedUsd, "0.010000");
    ledger.close();
  }
});

test("hardening: only true and false resolve a payment, also in the shared ledger", async (t) => {
  const net = await new Net().start(t);
  net.status = 500;
  const { ledger: _own, ...shared } = options(net);
  const lost: unknown = await x.x402Fetch(`${net.base}/shared`, {}, shared).catch((e: unknown) => e);
  assert.ok(lost instanceof x.PaymentPendingError);
  const ledger = x.sharedLedger();
  for (const moved of [undefined, null, 0, 1, "false", ""]) {
    assert.throws(() => ledger.resolve(lost.paymentId, moved as unknown as boolean), code("malformed_input"));
  }
  assert.equal(ledger.pending().length, 1);
  ledger.resolve(lost.paymentId, false);
  assert.equal(ledger.pending().length, 0);
});

test("hardening: a call that cannot be paid costs no lookup", async (t) => {
  const net = await new Net().start(t);
  const ledger = new x.Ledger(":memory:");
  await get(net, { ledger, maxDailyUsd: "0.01" }, "/one");
  const asked = net.questions.length;
  for (let i = 0; i < 3; i++) await assert.rejects(get(net, { ledger, maxDailyUsd: "0.01" }, "/two"), code("over_daily_cap"));
  assert.equal(net.questions.length, asked);
});

test("hardening: an answer that wants another protocol ends, before and after the payment", async (t) => {
  for (const after of [false, true]) {
    const net = await new Net().start(t);
    const raw = createTcp((socket) => {
      socket.on("error", () => undefined);
      socket.once("data", (data) => {
        const paid = data.toString("latin1").toLowerCase().includes("payment-signature:");
        const challenge = Buffer.from(JSON.stringify({ x402Version: 2, accepts: [offer()] })).toString("base64");
        if (paid || !after) socket.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n");
        else socket.end(`HTTP/1.1 402 X\r\nPAYMENT-REQUIRED: ${challenge}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
      });
    });
    await new Promise<void>((ready) => raw.listen(0, "127.0.0.1", ready));
    t.after(() => raw.close());
    const url = `http://127.0.0.1:${(raw.address() as AddressInfo).port}/x`;
    const ledger = new x.Ledger(":memory:");
    const started = performance.now();
    const call = x.x402Fetch(url, {}, options(net, { ledger }));
    await assert.rejects(call, code(after ? "pending_verification" : "fetch_failed"));
    assert.ok(performance.now() - started < 2000);
    assert.equal(ledger.pending().length, after ? 1 : 0);
  }
});

test("hardening: a misspelled or mistyped option stops the call", async (t) => {
  const net = await new Net().start(t);
  const wrong: JsonObject[] = [
    { payto: WALLET },
    { maxPerCallUSD: "0.001" },
    { blockDomain: ["127.0.0.1"] },
    ...["allowDomains", "blockDomains", "networks", "alternatives"].flatMap((name) => [null, "x", [1]].map((v) => ({ [name]: v }))),
    ...["failClosed", "requireReceipt", "reportTelemetry"].flatMap((name) => [null, 0, "no"].map((v) => ({ [name]: v }))),
    ...["", "0x12", null, 5].map((payTo) => ({ payTo })),
    ...[60.5, Number.NaN, null, "60"].map((maxTimeoutSeconds) => ({ maxTimeoutSeconds })),
    ...[{ maxBytes: Number.NaN }, { maxBytes: 0 }, { totalMs: Number.NaN }, { totalMs: 0 }, { totalMs: 2 ** 40 }, { paidMs: 0 }, { paidMs: 2 ** 40 }, { allowLocal: 1 }, { maxbytes: 5 }].map((limits) => ({ limits })),
    ...[{ payer: null }, { now: 5 }, { telemetry: "x" }, { ledger: null }, { limits: null }],
    { router: { baseUrl: net.base, acceptPassCharge: true } },
    ...["", "Strict", null, 1].map((mode) => ({ mode })),
  ];
  for (const more of wrong) {
    const given = { ...options(net, { payer: never }), ...more } as unknown as x.BuyerOptions;
    await assert.rejects(x.x402Fetch(`${net.base}/data`, {}, given), code("malformed_input"), JSON.stringify(more));
  }
  assert.deepEqual(net.seen, []);
  const expected = { amount_atomic: "9" } as x.Expected;
  const check = () => x.verifyReceipt("a.b.c", new Map(), { body: new Uint8Array(), now: new Date(), expected });
  assert.throws(check, code("malformed_input"));
});

test("hardening: a request that cannot be sent as it is given is not sent", async (t) => {
  const net = await new Net().start(t);
  const send = (init: unknown) => x.x402Fetch(`${net.base}/data`, init as FetchInit, options(net, { payer: never }));
  const wrong: unknown[] = [
    null,
    { header: {} },
    ...["text", 5, null, new ArrayBuffer(2)].map((body) => ({ method: "POST", body })),
    ...["CONNECT", "trace", "GET /", "", 5].map((method) => ({ method })),
    ...[new Headers({ authorization: "x" }), new Map([["a", "b"]]), [["a", "b"]], "a: b", null].map((headers) => ({ headers })),
  ];
  for (const init of wrong) await assert.rejects(send(init), code("malformed_input"));
  for (const name of ["Accept-Encoding", "connection", "Expect", "TE", "Upgrade", "a b", "caf\u00e9"]) {
    await assert.rejects(send({ headers: { [name]: "x" } }), code("unsafe_header"));
  }
  for (const value of ["a ", " a", "a\nb", "a\0", "\u20ac", "a\u001b[2J", 5, null]) {
    await assert.rejects(send({ headers: { "X-A": value } }), code("unsafe_header"));
  }
  await assert.rejects(send({ headers: { Accept: "a", accept: "b" } }), code("unsafe_header"));
  assert.deepEqual(net.seen, []);
});

test("hardening: the request is copied, so a change while the call runs is not sent", async (t) => {
  const net = await new Net().start(t);
  const headers: Record<string, string> = { Authorization: "Bearer first" };
  const payer: x.Payer = (terms) => {
    headers["Authorization"] = "Bearer second";
    return wallet()(terms);
  };
  await x.x402Fetch(`${net.base}/data`, { headers }, options(net, { payer }));
  assert.deepEqual(net.seen.map(([, login]) => login), ["Bearer first", "Bearer first"]);
});

test("hardening: an unreadable receipt never costs the paid answer", async (t) => {
  const net = await new Net().start(t);
  const broken = () => {
    if (net.paid > 0) throw new Error("clock");
    return new Date();
  };
  const ledger = new x.Ledger(":memory:");
  const lost: unknown = await get(net, { now: broken, ledger }).catch((e: unknown) => e);
  assert.ok(lost instanceof x.ReceiptProblemError);
  assert.deepEqual([lost.code, lost.response.body.toString()], ["receipt_unreadable", BODY]);
  assert.deepEqual(ledger.pending(), []);
});

test("hardening: errors do not carry what a seller or a wallet wrote", async (t) => {
  const net = await new Net().start(t);
  const payer: x.Payer = () => Promise.resolve(Buffer.from("PRIVATE").toString("base64"));
  const error: unknown = await get(net, { payer }).catch((e: unknown) => e);
  assert.ok(error instanceof x.PaymentRefusedError && !inspect(error, { depth: 9 }).includes("PRIVATE"));
});

test("hardening: 20,000 bytes of headers are fine and 70,000 are not", async (t) => {
  const net = await new Net().start(t);
  net.extraHeaders = { "X-Large": "a".repeat(20_000) };
  assert.equal((await get(net, {}, "/free")).body.toString(), "free");
  net.extraHeaders = { "X-Large": "a".repeat(70_000) };
  await assert.rejects(get(net, {}, "/free"), code("too_large"), "the same code as in Python");
});

test("hardening: every charged lookup is told, also when nobody is paid", async (t) => {
  const net = await new Net().start(t);
  net.unsafePaths = ["/a", "/b"];
  const router = { baseUrl: net.base, apiKey: "k", acceptPassCharges: true };
  const told = async (more: Partial<x.BuyerOptions>, path: string) => {
    const error: unknown = await get(net, { router, ...more }, path).then(() => null, (reason: unknown) => reason);
    assert.ok(error instanceof x.X402BuyerError);
    return [error.code, ...error.warnings];
  };
  const alternatives = [`${net.base}/b`, `${net.base}/c`];
  const got = await get(net, { mode: "auto_route", alternatives, router }, "/a");
  assert.deepEqual([got.warnings, net.questions.length], [[CHARGE_WARNING, CHARGE_WARNING, CHARGE_WARNING, "alternative seller used"], 3]);
  assert.deepEqual(await told({ mode: "auto_route", alternatives: alternatives.slice(0, 1) }, "/a"), ["seller_unsafe", CHARGE_WARNING, CHARGE_WARNING]);
  assert.deepEqual(await told({}, "/a"), ["seller_unsafe", CHARGE_WARNING]);
  net.status = 500;
  const ledger = new x.Ledger(":memory:");
  assert.deepEqual(await told({ ledger }, "/d"), ["pending_verification", CHARGE_WARNING]);
  assert.deepEqual(await told({ ledger }, "/d"), ["request_locked"], "no lookup, no charge");
  assert.deepEqual(await told({ router: { baseUrl: net.base } }, "/a"), ["seller_unsafe"]);
});

test("hardening: a pass in the caller's own headers is told when the seller charges it", async (t) => {
  const net = await new Net().start(t);
  for (const [charged, told] of [["0.003000", true], ["0.000000", false], ["", false], [undefined, false]] as const) {
    net.extraHeaders = charged === undefined ? {} : { "X-Session-Charged-Usd": charged };
    const { warnings, chargedUsd } = await get(net, {}, "/free");
    assert.equal(chargedUsd, "0.000000");
    assert.deepEqual(warnings, told ? ["the seller charged a prepaid pass in your own headers, outside your caps"] : []);
  }
});

test("hardening: a pass that is charged next to a signed payment is told, and so is every remark about a refused seller", async (t) => {
  const net = await new Net().start(t);
  const router = { baseUrl: net.base, apiKey: "k", acceptPassCharges: true };
  const both = [CHARGE_WARNING, "the seller charged a prepaid pass in your own headers, outside your caps"];
  net.paidHeaders = { "X-Session-Charged-Usd": "0.02" };
  assert.deepEqual((await get(net, { router })).warnings, both);
  const told = async (more: Partial<x.BuyerOptions>, path: string) => {
    const error: unknown = await get(net, { router, ...more }, path).then(() => null, (reason: unknown) => reason);
    assert.ok(error instanceof x.X402BuyerError);
    return [error.code, ...error.warnings];
  };
  net.receipt = false;
  assert.deepEqual(await told({ requireReceipt: true }, "/data"), ["missing", ...both]);
  net.status = 500;
  assert.deepEqual(await told({}, "/data"), ["pending_verification", ...both]);
  [net.jwksStatus, net.unsafePaths] = [404, ["/a"]];
  const remark = "the router says that this seller is not safe to pay";
  assert.deepEqual(await told({ mode: "warn", requireReceipt: true }, "/a"), ["no_seller_key", CHARGE_WARNING, remark]);
});

test("hardening: a wallet, a clock and a report can be methods with their own state", async (t) => {
  const net = await new Net().start(t);
  const events: x.TelemetryEvent[] = [];
  class Mine {
    readonly #sign = wallet();
    readonly #events = events;
    readonly router = { baseUrl: net.base };
    readonly ledger = new x.Ledger(":memory:");
    readonly limits = { allowLocal: true };
    readonly reportTelemetry = true;
    payer(terms: x.PaymentTerms): Promise<string> {
      return this.#sign(terms);
    }
    now(): Date {
      return new Date(Date.now() + this.#events.length);
    }
    telemetry(event: x.TelemetryEvent): void {
      this.#events.push(event);
    }
  }
  const got = await x.x402Fetch(`${net.base}/data`, {}, new Mine());
  assert.deepEqual([got.chargedUsd, events.length], ["0.010000", 1]);
});

test("hardening: a ledger that is none stops the call before anything is sent", async (t) => {
  const net = await new Net().start(t);
  for (const ledger of ["x402-ledger.db", null, {}, 5]) {
    await assert.rejects(get(net, { ledger: ledger as unknown as x.Ledger }), code("malformed_input"));
  }
  assert.deepEqual([net.seen.length, net.questions.length], [0, 0]);
});

test("hardening: options that an object inherits or computes count like its own", async () => {
  class Mine {
    payer = never;
    ledger = new x.Ledger(":memory:");
    get blockDomains(): string[] {
      return ["10.1.2.3"];
    }
  }
  const base: x.BuyerOptions = { payer: never, ledger: new x.Ledger(":memory:"), blockDomains: ["10.1.2.3"] };
  for (const given of [base, Object.create(base) as x.BuyerOptions, new Mine()]) {
    await assert.rejects(x.x402Fetch("https://10.1.2.3/x", {}, given), code("domain_blocked"));
  }
  const router = Object.create({ baseUrl: "http://10.1.2.3" }) as x.Router; // not https, so it must be refused
  await assert.rejects(x.x402Fetch("https://10.1.2.3/x", {}, { ...base, router }), code("malformed_input"));
  const limits = Object.create({ totalMs: 0 }) as { totalMs: number };
  await assert.rejects(x.x402Fetch("https://10.1.2.3/x", {}, { ...base, limits }), code("malformed_input"));
});

test("hardening: a signed deadline is a whole number or its text, as in Python", async (t) => {
  const net = await new Net().start(t);
  const until = Math.floor(Date.now() / 1000) + 50;
  for (const [written, fits] of [[`"${until}"`, true], [String(until), true], [`${until}.0`, false], [`${until / 10}e1`, false]] as const) {
    const payer: x.Payer = async (terms) => {
      const raw = Buffer.from(await wallet({ validBefore: "HERE" })(terms), "base64").toString();
      return Buffer.from(raw.replace('"HERE"', written)).toString("base64");
    };
    if (fits) assert.equal((await get(net, { payer })).chargedUsd, "0.010000");
    else await assert.rejects(get(net, { payer }), code("payer_mismatch"), written);
  }
});

test("hardening: a ledger that cannot be written never costs the paid answer", async (t) => {
  const net = await new Net().start(t);
  const ledger = new x.Ledger(":memory:");
  ledger.done = () => {
    throw new Error("disk is full");
  };
  const got = await get(net, { ledger });
  assert.deepEqual([got.body.toString(), got.receipt !== null, ledger.pending().length], [BODY, true, 1]);
  await assert.rejects(get(net, { ledger }), code("request_locked"));
});

test("hardening: a key set with a private key is refused", () => {
  for (const name of ["d", "k"]) {
    const keys = [{ kty: "OKP", crv: "Ed25519", kid: "k1", x: "A".repeat(43), [name]: "A".repeat(43) }];
    assert.throws(() => x.readJwks(Buffer.from(JSON.stringify({ keys }))), code("private_key_in_jwks"));
  }
});
