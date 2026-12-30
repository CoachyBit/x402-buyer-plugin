/** What the red-team audit of 2026-12-30 found in this package, attacked again. */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { chmodSync, existsSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import * as x from "../src/index.ts";
import { BASE, code, get, Net, options, wallet } from "./helpers.ts";

const DAY = 86_400;

const outcome = (call: Promise<unknown>) => call.then(() => "paid", (error: unknown) => (error instanceof x.X402BuyerError ? error.code : String(error)));

function folder(t: TestContext): string {
  const made = realpathSync(mkdtempSync(join(tmpdir(), "x402-red-")));
  t.after(() => {
    rmSync(made, { recursive: true, force: true });
  });
  return made;
}

// --- 3: the check of the seller ---

test("a closed door is no check, and nobody is paid", async (t) => {
  for (const status of [410, 404, 501]) {
    for (const mode of ["strict", "warn", "auto_route"] as const) {
      const net = await new Net().start(t);
      net.routerStatus = status;
      net.routerAnswer = { status: "retired", cost_usd: 0 };
      const more = mode === "auto_route" ? { alternatives: [`${net.base}/other`] } : {};
      assert.notEqual(await outcome(get(net, { failClosed: false, mode, ...more })), "paid", `${status} ${mode}`);
      assert.equal(net.paid, 0);
      assert.equal(await outcome(get(net, { failClosed: false, mode, ...more })), "lookup_closed");
    }
  }
});

test("a door that is open but down is still your choice", async (t) => {
  const net = await new Net().start(t);
  net.routerStatus = 503;
  net.routerAnswer = { error: "busy" };
  assert.equal(await outcome(get(net)), "lookup_unavailable");
  assert.deepEqual((await get(net, { failClosed: false })).warnings, ["the router gave no verdict"]);
});

test("the default door is one that is open", async (t) => {
  const asked: (string | undefined)[] = [];
  const router = createServer((req, res) => {
    asked.push(req.url);
    res.end(JSON.stringify({ ok: true, data: { safe_to_pay: true } }));
  }).listen(0, "127.0.0.1");
  t.after(() => router.close());
  await new Promise((done) => router.once("listening", done));
  const net = await new Net().start(t);
  await get(net, { router: { baseUrl: `http://127.0.0.1:${(router.address() as AddressInfo).port}` } });
  assert.deepEqual(asked, ["/api/x402pilot"]);
});

// --- 5: open payments and the daily cap ---

/** A pretend node: `used` nonces, the time of its last block, and what it answers instead if it is broken. */
async function rpc(t: TestContext) {
  const node = { used: new Set<string>(), at: Date.now() / 1000, broken: undefined as object | undefined, asked: 0, check: null as unknown as x.Settlement };
  const server = createServer((req, res) => {
    let text = "";
    req.on("data", (part: Buffer) => (text += part.toString()));
    req.on("end", () => {
      node.asked += 1;
      const { method, params } = JSON.parse(text) as { method: string; params: [{ to: string; data: string }, string] };
      let result: unknown = { number: "0x10", timestamp: `0x${Math.floor(node.at).toString(16)}` };
      if (method === "eth_call") {
        assert.deepEqual([params[0].to, params[0].data.slice(0, 10), params[1]], [x.USDC[BASE], "0xe94a0102", "0x10"]);
        result = `0x${(node.used.has(`0x${params[0].data.slice(74)}`) ? "1" : "0").padStart(64, "0")}`;
      }
      res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, ...(node.broken ?? { result }) }));
    });
  }).listen(0, "127.0.0.1");
  t.after(() => server.close());
  await new Promise((done) => server.once("listening", done));
  node.check = x.chainCheck({ [BASE]: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }, { allowLocal: true });
  return node;
}

function clocked() {
  const clock = { ahead: 0, now: () => new Date(Date.now() + clock.ahead * 1000), seconds: () => Date.now() / 1000 + clock.ahead };
  return clock;
}

async function openPayment(net: Net, more: Partial<x.BuyerOptions>, path = "/data"): Promise<x.PaymentPendingError> {
  net.status = 500;
  const lost: unknown = await get(net, more, path).catch((error: unknown) => error);
  net.status = 200;
  assert.ok(lost instanceof x.PaymentPendingError);
  return lost;
}

test("a broken seller does not hold the cap for good", async (t) => {
  const net = await new Net().start(t);
  const clock = clocked();
  const ledger = new x.Ledger(":memory:");
  const more = { ledger, maxDailyUsd: "0.05", now: clock.now };
  for (let n = 0; n < 5; n++) await openPayment(net, more, `/broken${n}`);
  assert.equal(await outcome(get(net, more)), "over_daily_cap");
  clock.ahead = DAY + 30;
  assert.equal(await outcome(get(net, more)), "over_daily_cap", "the last seconds of the signatures");
  clock.ahead = DAY + 120;
  assert.equal(ledger.spentMicro(clock.seconds()), 0);
});

test("the chain decides what an old open payment was", async (t) => {
  const net = await new Net().start(t);
  const node = await rpc(t);
  const clock = clocked();
  const ledger = new x.Ledger(":memory:");
  const more = { ledger, maxDailyUsd: "0.01", now: clock.now, settlement: node.check };
  await openPayment(net, more);
  assert.equal(await outcome(get(net, more)), "request_locked");
  assert.equal(await outcome(get(net, more, "/other")), "over_daily_cap");
  assert.equal(node.asked, 0, "its deadline is not over, so the chain cannot say yet that it stays unused");
  clock.ahead = 900;
  for (const broken of [{ result: null }, { result: "0x" }, { error: { code: -1 } }, { result: { number: "0x10", timestamp: "0x1" } }]) {
    node.broken = broken;
    assert.deepEqual(await ledger.reconcile(node.check, clock.seconds()), { settled: 0, freed: 0, left: 1 }, JSON.stringify(broken));
  }
  node.broken = undefined;
  node.at = clock.seconds();
  const until = { validBefore: String(Math.floor(clock.seconds()) + 60) };
  net.receipt = false;
  assert.equal((await get(net, { ...more, payer: wallet(until) })).signedUsd, "0.010000", "the call in the way asked by itself");
  assert.deepEqual(ledger.pending(), []);

  const second = new x.Ledger(":memory:");
  clock.ahead = 0;
  node.used.add((await openPayment(net, { ...more, ledger: second })).nonce);
  clock.ahead = 900;
  node.at = clock.seconds();
  assert.deepEqual(await second.reconcile(node.check, clock.seconds()), { settled: 1, freed: 0, left: 0 });
  assert.equal(second.spentMicro(clock.seconds()), 10_000, "money that moved still counts");
});

test("only true and false are answers about a payment", async (t) => {
  const net = await new Net().start(t);
  const clock = clocked();
  const answers = [async () => 0, async () => null, () => "", async () => Promise.reject(new Error("no route")), () => { throw new Error("x"); }];
  for (const answer of answers as unknown as x.Settlement[]) {
    const ledger = new x.Ledger(":memory:");
    clock.ahead = 0;
    await openPayment(net, { ledger, now: clock.now });
    clock.ahead = 900;
    assert.equal((await ledger.reconcile(answer, clock.seconds())).left, 1);
  }
});

test("a crash before sending locks nothing for good", () => {
  const ledger = new x.Ledger(":memory:");
  const now = Date.now() / 1000;
  const lost = ledger.reserve("job", 10_000, 10_000, now, ["same job elsewhere"]);
  assert.throws(() => ledger.check(["same job elsewhere"], 1, 10_000, now + 3590), code("request_locked"));
  ledger.check(["same job elsewhere"], 10_000, 10_000, now + 3601);
  ledger.reserve("job", 10_000, 10_000, now + 3601);
  assert.throws(() => ledger.sending(lost, "0x1"), code("reservation_lost"));
});

// --- 15: the ledger file and pinned keys ---

const RESTART = `
import { sharedLedger } from ${JSON.stringify(new URL("../src/index.ts", import.meta.url).href)};
const ledger = sharedLedger();
const now = Date.now() / 1000;
if (process.env.WHAT === "spend") ledger.sending(ledger.reserve("job", 900000, 1000000, now), "0x" + "ab".repeat(32));
console.log(ledger.spentMicro(now), ledger.pending().length);
`;

function restarted(home: string, what: string, more: Record<string, string> = {}): string {
  const env = { PATH: process.env["PATH"] ?? "", HOME: home, WHAT: what, ...more };
  return execFileSync(process.execPath, ["--input-type=module", "-e", RESTART], { env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

test("a restart forgets nothing, and the file is for you alone", (t) => {
  const home = folder(t);
  assert.equal(restarted(home, "spend"), "900000 1");
  assert.equal(restarted(home, "look"), "900000 1");
  const file = join(home, ".x402-buyer", "ledger.db");
  assert.deepEqual([file, join(home, ".x402-buyer")].map((path) => statSync(path).mode & 0o777), [0o600, 0o700]);
  const named = join(home, "mine.db");
  assert.equal(restarted(home, "look", { X402_BUYER_LEDGER: named }), "0 0");
  assert.ok(existsSync(named));
});

test("a ledger that others can swap is refused", (t) => {
  const here = folder(t);
  const real = join(here, "real.db");
  new x.Ledger(real).close();
  symlinkSync(real, join(here, "link.db"));
  symlinkSync(join(here, "nowhere.db"), join(here, "dangling.db"));
  symlinkSync(here, join(here, "folder"));
  mkdirSync(join(here, "open"));
  chmodSync(join(here, "open"), 0o777);
  const bad = ["link.db", "dangling.db", "folder/real.db", "open/l.db", "no/l.db", "x/../real.db", "a\0b"].map((name) => `${here}/${name}`);
  for (const path of [...bad, here, `${here}/`, "../l.db", ""]) assert.throws(() => new x.Ledger(path), code("ledger_unusable"), path);
  assert.ok(!existsSync(join(here, "nowhere.db")));
  linkSync(real, join(here, "hard.db"));
  assert.throws(() => new x.Ledger(real), code("ledger_unusable"));

  const home = folder(t);
  mkdirSync(join(home, "elsewhere"));
  symlinkSync(join(home, "elsewhere"), join(home, ".x402-buyer"));
  assert.throws(() => restarted(home, "spend"), /ledger_unusable/);
  assert.deepEqual(readdirSync(join(home, "elsewhere")), []);
});

test("a damaged ledger stops the call and is not replaced, and one of before still counts", (t) => {
  const here = folder(t);
  const damaged = join(here, "damaged.db");
  writeFileSync(damaged, "not a database, but it may have been one".repeat(50));
  assert.throws(() => new x.Ledger(damaged), code("ledger_unusable"));
  assert.match(readFileSync(damaged, "utf8"), /^not a database/);
  const now = Date.now() / 1000;
  const old = new DatabaseSync(join(here, "old.db"));
  old.exec("CREATE TABLE payments (id TEXT PRIMARY KEY, request TEXT NOT NULL, nonce TEXT UNIQUE, amount_micro INTEGER NOT NULL, state TEXT NOT NULL, created REAL NOT NULL)");
  old.prepare("INSERT INTO payments VALUES ('a', 'job', '0x1', 700, 'pending_verification', ?)").run(now);
  old.prepare("INSERT INTO payments VALUES ('b', 'other', '0x2', 50, 'done', ?)").run(now);
  old.close();
  for (let i = 0; i < 2; i++) {
    const ledger = new x.Ledger(join(here, "old.db"));
    assert.deepEqual([ledger.spentMicro(now + 9), ledger.pending()], [750, [{ id: "a", nonce: "0x1" }]]);
    ledger.close();
  }
});

const newX = () => String(generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" })["x"]);

test("a seller with another key than the pinned one is not paid", async (t) => {
  const net = await new Net().start(t);
  const { keys } = JSON.parse(await (await fetch(`${net.base}/.well-known/jwks.json`)).text()) as { keys: { x: string }[] };
  const good = keys[0]?.x ?? "";
  const until = new Date(Date.now() + 1e9);
  const pin = (list: string[], end = until) => ({ pinnedKeys: { [net.base]: { keys: list, until: end } } });
  assert.ok((await get(net, pin([newX(), good]))).receipt !== null);
  assert.equal(net.paid, 1);
  assert.equal(await outcome(get(net, pin([newX()]), "/2")), "seller_key_changed");
  assert.equal(await outcome(get(net, pin([good], new Date(Date.now() - 1)), "/3")), "key_pin_expired");
  net.jwksStatus = 500;
  assert.equal(await outcome(get(net, pin([good]), "/4")), "seller_key_changed", "and not one without keys");
  assert.equal(net.paid, 1);
  const wrong = [pin([]), pin(["short"]), pin([good], new Date(Number.NaN)), { pinnedKeys: { "seller.example": { keys: [good], until } } }, { pinnedKeys: { [net.base]: good } }, { pinnedKeys: { [`${net.base}/`]: { keys: [good], until } } }, { pinnedKeys: null }];
  for (const more of wrong) assert.notEqual(await outcome(x.x402Fetch(`${net.base}/free`, {}, options(net, more as never))), "paid", JSON.stringify(more));
});

test("a published key has its own times", () => {
  const jwks = (times: object) => Buffer.from(JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519", kid: "k1", x: newX(), ...times }] }));
  for (const [times, usable] of [[{}, true], [{ exp: 50 }, false], [{ nbf: 150 }, false], [{ nbf: 50, exp: 150 }, true]] as const) {
    assert.equal(x.readJwks(jwks(times)).size, 1, "an old receipt can still be checked");
    if (usable) assert.equal(x.readJwks(jwks(times), 100).size, 1);
    else assert.throws(() => x.readJwks(jwks(times), 100), code("bad_jwks"));
  }
  for (const exp of [null, true, "50"]) assert.throws(() => x.readJwks(jwks({ exp }), 100), code("bad_jwks"));
});
