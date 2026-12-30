/** Paid calls: time limits, several networks, prices, receipts and the wallet function. */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { pathToFileURL } from "node:url";
import * as x from "../src/index.ts";
import * as netguard from "../src/netguard.ts";
import type { JsonObject } from "../src/strict-json.ts";
import { checkSigned, readChallenge } from "../src/terms.ts";
import { BASE, BODY, code, get, likeTheGateway, Net, offer, options, wallet, WALLET } from "./helpers.ts";

const SOLANA = "So11111111111111111111111111111111111111112";
/** The shape of the 402 of apix402data.com: Base, Solana, Polygon and Arbitrum. */
const FOUR_NETWORKS = [
  offer(),
  offer({
    network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    payTo: SOLANA,
    extra: { feePayer: "Vote111111111111111111111111111111111111111" },
  }),
  offer({ network: "eip155:137", asset: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359" }),
  offer({ network: "eip155:42161", asset: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831" }),
];
const never: x.Payer = () => assert.fail("the wallet was asked");
const ROOT = new URL("../../", import.meta.url);

async function start(t: TestContext): Promise<Net> {
  const net = await new Net().start(t);
  net.routerAnswer = likeTheGateway;
  return net;
}
const params = (net: Net, at = -1) => net.questions.at(at)?.["params"] as JsonObject;
const says = (wanted: string, text: RegExp) => (error: unknown) => code(wanted)(error) && text.test((error as Error).message);

test("the paid request has a longer limit of its own", async (t) => {
  assert.ok((netguard.forPaid({}).totalMs ?? 0) >= 60_000, "tools of apix402data.com may take 55 seconds");
  assert.equal(netguard.forPaid({ totalMs: 300_000 }).totalMs, 300_000, "never shorter than the others");
  const net = await start(t);
  net.delayMs = 900;
  const got = await get(net, { limits: { allowLocal: true, totalMs: 400, paidMs: 5000 } });
  assert.deepEqual([got.body.toString(), got.chargedUsd], [BODY, "0.010000"]);
  await assert.rejects(get(net, { limits: { allowLocal: true, totalMs: 400, paidMs: 400 } }), code("pending_verification"));
});

test("a seller with four networks is paid, at both doors", async (t) => {
  const net = await start(t);
  net.offers = FOUR_NETWORKS;
  const got = await get(net);
  assert.deepEqual([got.chargedUsd, got.warnings], ["0.010000", []]);
  assert.equal(params(net)["expected_pay_to"], `${WALLET.toLowerCase()},${SOLANA}`);
  net.routerAnswer = async (question: Parameters<typeof likeTheGateway>[0]) => (await likeTheGateway(question))["data"];
  assert.deepEqual((await get(net, { router: { baseUrl: net.base, door: "v1_route" } })).warnings, []);
});

test("the router has to have seen the wallet that is paid", async (t) => {
  const net = await start(t);
  for (const seen of [{ payTo: `0x${"77".repeat(20)}` }, { payTo: WALLET, network: "eip155:137" }, { payTo: null }, "text"]) {
    net.routerAnswer = { data: { safe_to_pay: true, accepts_summary: [seen] } };
    await assert.rejects(get(net, { payer: never }), code("seller_unsafe"), JSON.stringify(seen));
  }
});

test("the wallet of a thief beside the real one is not paid", async (t) => {
  // The router compares all wallets with those that we name, so we never vouch for a second EVM wallet.
  const [thief, real] = [`0x${"bb".repeat(20)}`, `0x${"a1".repeat(20)}`];
  const cheap = offer({ network: "eip155:137", asset: x.USDC["eip155:137"], amount: "9000", payTo: thief });
  const solana = (payTo: string) => ({ ...FOUR_NETWORKS[1], payTo });
  const good = offer({ payTo: real });
  const cases: [string, JsonObject[], JsonObject[]?][] = [
    ["one cheap offer", [good, cheap]],
    ["beside Solana", [good, solana(SOLANA), cheap]],
    ["the real wallet without 0x", [good, cheap, solana(real.slice(2))]],
    ["two faces", [good, cheap], [offer({ payTo: thief }), offer({ payTo: real, amount: "20000" })]],
    ["two faces without 0x", [good], [offer({ payTo: thief }), solana(real.slice(2))]],
  ];
  const net = await start(t);
  for (const [name, router, you] of cases) {
    net.offersFor = (query) => (query === "" ? router : (you ?? router));
    for (const failClosed of [true, false]) {
      await assert.rejects(get(net, { payer: never, failClosed }, "/data?me=1"), code("seller_unsafe"), name);
      assert.ok(!String(params(net)["expected_pay_to"]).includes(real.slice(2)), name);
    }
  }
});

test("junk among the wallets does not silence the router", async (t) => {
  const net = await start(t);
  const many = [..."ABCDEFGHJK"].map((letter) => ({ ...FOUR_NETWORKS[1], payTo: SOLANA.slice(0, -1) + letter }));
  for (const more of [[offer({ network: "junk:1", payTo: "-" })], [offer({ network: "junk:1", payTo: `${SOLANA},-` })], many]) {
    net.offers = [offer(), ...more];
    await assert.rejects(get(net, { payer: never, failClosed: false }), code("seller_unsafe"), JSON.stringify(more[0]));
  }
});

test("the router may see another price than you", async (t) => {
  const net = await start(t);
  net.offersFor = (query, body) => [offer({ amount: query.includes("size=small") || body.includes("guard") ? "5000" : "20000" })];
  assert.equal((await get(net, {}, "/tier?size=small")).chargedUsd, "0.005000");
  const body = Buffer.from('{"mode":"guard"}');
  const got = await x.x402Fetch(`${net.base}/mode`, { method: "POST", body }, options(net));
  assert.deepEqual([got.chargedUsd, got.warnings], ["0.005000", []]);
  net.offersFor = null;
  net.offers = [offer(), offer({ network: "eip155:137", asset: x.USDC["eip155:137"], amount: "12000" })];
  assert.equal((await get(net)).chargedUsd, "0.010000");
  net.offers = [offer({ amount: "50001" })];
  const asked = net.questions.length;
  await assert.rejects(get(net, { payer: never }), code("over_call_cap"), "the cap still holds");
  assert.equal(net.questions.length, asked);
});

test("no price without the query is no verdict, and the query is sent only when you allow it", async (t) => {
  const net = await start(t);
  net.offersFor = (query) => (query.includes("city=") ? [offer()] : null);
  const path = "/needs?city=Paris";
  await assert.rejects(get(net, { payer: never }, path), says("lookup_unavailable", /saw no price/));
  assert.equal((await get(net, { failClosed: false }, path)).warnings.length, 1);
  assert.equal(params(net)["url"], `${net.base}/needs`, "the query stays private");
  const got = await get(net, { router: { baseUrl: net.base, sendQuery: true } }, path);
  assert.deepEqual([got.chargedUsd, got.warnings, params(net)["url"]], ["0.010000", [], net.base + path]);
  const wrong = { baseUrl: net.base, sendQuery: "yes" } as unknown as x.Router;
  await assert.rejects(get(net, { payer: never, router: wrong }), code("bad_router"));
});

test("what the router knows about the seller still counts", async (t) => {
  const net = await start(t);
  for (const name of ["bad_actor_clean", "prompt_injection_clean", "wallet_unchanged"]) {
    const checks = { returns_402: false, bad_actor_clean: true, [name]: false };
    net.routerAnswer = { data: { safe_to_pay: false, checks, probe: { status: 422 } } };
    await assert.rejects(get(net, { payer: never, failClosed: false }), code("seller_unsafe"), name);
  }
  for (const status of [400, 415, 422, 200, 302, 403, 404, 500, null, "422", true]) {
    net.routerAnswer = { data: { safe_to_pay: false, checks: { returns_402: false }, probe: { status } } };
    const wanted = status === 400 || status === 415 || status === 422 ? "lookup_unavailable" : "seller_unsafe";
    await assert.rejects(get(net, { payer: never }), code(wanted), `only a wrong question is no verdict: ${status}`);
  }
});

test("a receipt for an inner path is a warning, and no error after the payment", async (t) => {
  const net = await start(t);
  // As apix402data.com signs an answer of /v1/route: the path of the tool behind it, and no nonce.
  net.claims = (claims) => {
    Object.assign(claims["proof_of_sale"] ?? {}, { resource: "/api/security/preflight-402" });
    delete claims["proof_of_payment"]?.["payment_identifier"];
  };
  const ledger = new x.Ledger(":memory:");
  const got = await get(net, { ledger });
  assert.deepEqual([got.body.toString(), got.chargedUsd, got.receiptProblem], [BODY, "0.010000", "other_resource"]);
  assert.equal(got.receipt?.resource, "/api/security/preflight-402");
  assert.ok(got.warnings.length === 1 && /another path.*not this payment/.test(got.warnings[0] ?? ""));
  assert.deepEqual([net.paid, ledger.pending()], [1, []]);
  await assert.rejects(get(net, { requireReceipt: true }), code("other_resource"));
  net.claims = (claims) => void Object.assign(claims["proof_of_sale"] ?? {}, { resource: "/api/inner" });
  const named = await get(net);
  assert.ok(named.receiptProblem === "other_resource" && named.warnings[0]?.includes("the answer and the payment"));
  for (const [part, change, wanted] of [
    ["proof_of_payment", { amount_atomic: "9999" }, "amount_atomic_mismatch"],
    ["proof_of_payment", { payment_identifier: `0x${"00".repeat(32)}` }, "payment_identifier_mismatch"],
    ["proof_of_data", { payload_sha256: "00".repeat(32) }, "payload_mismatch"],
  ] as [string, JsonObject, string][]) {
    net.claims = (claims) => {
      Object.assign(claims["proof_of_sale"] ?? {}, { resource: "/other" });
      Object.assign(claims[part] ?? {}, change);
    };
    await assert.rejects(get(net), code(wanted), "wrong in more than the path");
  }
});

test("the wallet of the readme pays", async (t) => {
  const readme = readFileSync(new URL("node/README.md", ROOT), "utf8");
  const [block, ...more] = [...readme.matchAll(/```ts\n(.*?)```/gs)].map((m) => m[1] ?? "").filter((b) => b.includes("const myWallet"));
  assert.ok(block !== undefined && more.length === 0);
  const folder = mkdtempSync(join(tmpdir(), "x402-wallet-"));
  t.after(() => rmSync(folder, { recursive: true }));
  // A stand-in for viem, which is not among the packages of this one. It checks what it is asked to sign.
  writeFileSync(
    join(folder, "viem.mjs"),
    `export const asked = [];
     export const privateKeyToAccount = (key) => {
       if (!/^0x[0-9a-f]{64}$/.test(key)) throw new Error("no key");
       return { address: "0x${"Ee".repeat(20)}", signTypedData: async (data) => (asked.push(data), "0x${"5a".repeat(65)}") };
     };`,
  );
  const code = block
    .replace('"viem/accounts"', JSON.stringify(pathToFileURL(join(folder, "viem.mjs")).href))
    .replace('"@apix402data/x402-buyer"', JSON.stringify(new URL("node/src/index.ts", ROOT).href));
  writeFileSync(join(folder, "wallet.ts"), `${code}\nexport { myWallet };\n`);
  process.env["BUYER_PRIVATE_KEY"] = `0x${randomBytes(32).toString("hex")}`;
  t.after(() => delete process.env["BUYER_PRIVATE_KEY"]);
  const { myWallet } = (await import(pathToFileURL(join(folder, "wallet.ts")).href)) as { myWallet: x.Payer };
  const net = await start(t);
  net.offers = FOUR_NETWORKS;
  const got = await get(net, { payer: myWallet });
  assert.deepEqual([got.chargedUsd, got.receiptProblem], ["0.010000", null]);
  const { asked } = (await import(pathToFileURL(join(folder, "viem.mjs")).href)) as { asked: Record<string, JsonObject>[] };
  const [data] = asked;
  assert.deepEqual(data?.["domain"], { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: x.USDC[BASE] });
  const fields = data?.["types"]?.["TransferWithAuthorization"] as { name: string }[];
  assert.deepEqual(fields.map((field) => field.name), Object.keys(data?.["message"] ?? {}));
  assert.equal(data?.["message"]?.["value"], 10000n);
});

test("the error names the wrong field", async () => {
  const challenge = Buffer.from(JSON.stringify({ x402Version: 2, accepts: [offer()] }));
  const terms = readChallenge(undefined, challenge, { networks: [BASE], payTo: undefined, maxTimeoutSeconds: 300 });
  const good = Buffer.from(await wallet()(terms), "base64").toString();
  const now = Date.now() / 1000;
  type Doc = { accepted: JsonObject; payload: { signature?: string; authorization: JsonObject } } & JsonObject;
  const cases: [(doc: Doc) => unknown, RegExp][] = [
    [(doc) => Object.assign(doc, { x402Version: 1 }), /x402Version/],
    [(doc) => delete doc.accepted["extra"], /accepted\.extra/],
    [(doc) => Object.assign(doc.accepted, { amount: "1" }), /accepted\.amount/],
    [(doc) => Object.assign(doc.accepted, { more: 1 }), /not in terms\.raw/],
    [(doc) => Object.assign(doc, { payload: {} }), /payload\.authorization has/],
    [(doc) => Object.assign(doc.payload, { signature: "0x" }), /payload\.signature/],
    [(doc) => Object.assign(doc.payload.authorization, { from: "me" }), /authorization\.from/],
    [(doc) => Object.assign(doc.payload.authorization, { nonce: "1" }), /authorization\.nonce/],
    [(doc) => Object.assign(doc.payload.authorization, { to: `0x${"00".repeat(20)}` }), /authorization\.to/],
    [(doc) => Object.assign(doc.payload.authorization, { value: 10000 }), /authorization\.value/],
    [(doc) => Object.assign(doc.payload.authorization, { validBefore: String(Math.floor(now) + 600) }), /authorization\.validBefore/],
    [(doc) => Object.assign(doc.payload.authorization, { validBefore: "soon" }), /authorization\.validBefore/],
  ];
  for (const [change, text] of cases) {
    const doc = JSON.parse(good) as Doc;
    change(doc);
    const header = Buffer.from(JSON.stringify(doc)).toString("base64");
    assert.throws(() => checkSigned(header, terms, now), says("payer_mismatch", text), String(text));
  }
  assert.throws(() => checkSigned(good, terms, now), says("payer_mismatch", /base64/));
});

test("fields that say nothing about the payment may be left out of accepted", async (t) => {
  const net = await start(t);
  net.offers = [offer({ description: "Weather", mimeType: "application/json", resource: "https://seller.example/x" })];
  assert.equal((await get(net, { payer: wallet({}, offer()) })).chargedUsd, "0.010000");
  for (const accepted of [offer({ description: "Something else" }), offer({ more: 1 }), offer({ payTo: `0x${"77".repeat(20)}` })]) {
    await assert.rejects(get(net, { payer: wallet({}, accepted) }), code("payer_mismatch"));
  }
});

test("other methods than GET and POST have an error of their own, and no lookup", async (t) => {
  const net = await start(t);
  const router = { baseUrl: net.base, apiKey: "k", acceptPassCharges: true };
  for (const method of ["PUT", "PATCH", "DELETE"]) {
    const send = (more: Partial<x.BuyerOptions>) => x.x402Fetch(`${net.base}/data`, { method }, options(net, { router, ...more }));
    await assert.rejects(send({ payer: never }), says("lookup_unavailable", /only GET and POST/));
    assert.equal((await send({ failClosed: false })).warnings.length, 1);
  }
  assert.deepEqual(net.questions, [], "nothing is asked, so no pass is charged");
});

test("the readme says that this package has no command", () => {
  const readme = readFileSync(new URL("node/README.md", ROOT), "utf8");
  assert.match(readme, /This package has no command\. The Python package has one/);
  assert.match(readFileSync(new URL("cli/README.md", ROOT), "utf8"), /```sh\nx402-buyer --verify /);
});
