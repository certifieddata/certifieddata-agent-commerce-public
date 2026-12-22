import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Challenge } from "mppx";
import { checkBuyerReceiptFields, checkChallenge, parseStripeChallenge, payTestMode, skipRows, testTokenFactory, STRIPE_STEPS, purchasePath } from "../lib/stripe.mjs";
import { publishRun, readLog, verifyChain, toCsv, RAIL_STRIPE, RAIL_X402 } from "../lib/publish.mjs";

const challengeHeader = (amount = "4900", livemode = false) => Challenge.serialize(Challenge.from({
  id: "rig-test-challenge", realm: "api.certifieddata.io", method: "stripe", intent: "charge",
  request: { amount, currency: "usd", decimals: 2, methodDetails: { networkId: "profile_test_rig", livemode } },
  expires: new Date(Date.now() + 300000).toISOString(),
}));
const res402 = (h = challengeHeader()) => new Response("{}", { status: 402, headers: { "www-authenticate": h } });

test("off mode skips the challenge without a request", async () => {
  let called = false;
  const c = await checkChallenge("synthetic-call-leads-dataset-v1", "off", 4900, async () => { called = true; });
  assert.equal(called, false);
  assert.deepEqual(c.rows.map((r) => r.status), ["skip", "skip"]);
  assert.match(c.rows[0].detail, /switched off/);
});

test("a Stripe challenge for the listing price passes; a different amount fails", async () => {
  const ok = await checkChallenge("synthetic-call-leads-dataset-v1", "sandbox", 4900, async () => res402());
  assert.deepEqual(ok.rows.map((r) => r.status), ["pass", "pass"]);
  const bad = await checkChallenge("synthetic-call-leads-dataset-v1", "sandbox", 1900, async () => res402());
  assert.equal(bad.rows[1].status, "fail");
  const none = await checkChallenge("synthetic-call-leads-dataset-v1", "sandbox", 4900, async () => new Response("{}", { status: 503 }));
  assert.deepEqual(none.rows.map((r) => r.status), ["fail", "skip"]);
  assert.equal(parseStripeChallenge(new Response("{}", { status: 402 })), null);
});

test("the token factory only takes a test key", () => {
  assert.throws(() => testTokenFactory("sk_live_abc"), /sk_test_/);
  assert.throws(() => testTokenFactory(""), /sk_test_/);
  assert.equal(typeof testTokenFactory("sk_test_abc"), "function");
});

test("test-mode payment: pays once, replay returns the stored body, recover works, cross-route refused", async () => {
  const calls = [];
  let paid = 0;
  const body = { ok: true, sandbox: true, delivered: null, buyer_receipt: { sandbox: true, stored: false, rail: "stripe_mpp" }, order: { order_id: "mpo_test", status: "fulfilled" } };
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    const auth = new Headers(init.headers).get("authorization");
    calls.push([init.method ?? "GET", u.replace(/^https:\/\/[^/]+/, ""), !!auth]);
    if (u.endsWith("/orders/recover")) return Response.json({ order: body.order });
    if (u.includes("synthetic-sports")) return Response.json({ error: "credential_already_used" }, { status: 409 });
    if (paid++ === 0) return Response.json(body, { headers: { "payment-receipt": "x" } });
    return Response.json({ ...body, order: { ...body.order, replayed: true } }, { headers: { "x-cd-order-replayed": "true" } });
  };
  const init = { method: "POST", headers: { "content-type": "application/json" }, body: "{}" };
  const p = await payTestMode({ slug: "synthetic-call-leads-dataset-v1", otherSlug: "synthetic-sports-predictions-dataset-v1", challengeRes: res402(), init, fetchImpl, tokenFactory: async () => "spt_test_rig" });
  assert.deepEqual(p.rows.map((r) => [r.id, r.status]), [
    ["stripe.payment", "pass"], ["stripe.receipt_signature", "skip"], ["stripe.replay", "pass"], ["stripe.recover", "pass"], ["stripe.cross_route", "pass"], ["stripe.buyer_receipt", "pass"],
  ]);
  assert.ok(calls.every(([, , auth]) => auth), "every paid call carries the credential");
  assert.equal(calls.filter(([, path]) => path === purchasePath("synthetic-call-leads-dataset-v1")).length, 2);
});

test("every step id is unique and skipRows covers the requested ones", () => {
  const ids = STRIPE_STEPS.map(([id]) => id);
  assert.equal(new Set(ids).size, ids.length);
  assert.deepEqual(skipRows(["stripe.replay", "stripe.recover"], "why").map((r) => r.status), ["skip", "skip"]);
});

test("log rows carry a rail; old rows default to x402 in the CSV", () => {
  const dir = mkdtempSync(join(tmpdir(), "rig-rail-"));
  const base = (id, rail) => ({ run_id: id, rail, started_at: "2026-12-13T00:00:00.000Z", finished_at: "2026-12-13T00:00:01.000Z", mode: "dry_run",
    summary: { overall: "dry_run_pass", passed: 1, failed: 0, skipped: 1, rail, product: null, dataset: null, amount_usd: null, network: null, tx_hash: null, receipt_id: null, cdr_record_id: null, cdr_record_sha256: null, verification: "x", replay: "y" } });
  publishRun(dir, base("2026-12-13T00-00-00Z", RAIL_X402));
  publishRun(dir, base("2026-12-13T00-00-05Z-stripe", RAIL_STRIPE));
  const log = readLog(dir);
  assert.deepEqual(log.runs.map((r) => r.rail), [RAIL_STRIPE, RAIL_X402]);
  assert.ok(verifyChain(log.runs).ok);
  const legacy = { ...log.runs[1] }; delete legacy.rail;
  assert.match(toCsv([legacy]).split("\n")[1], /,x402_base,,unfunded$/);
});

test("buyer receipt fields: a sandbox response is marked and has no public receipt; a live one has a stored receipt and badge", () => {
  const id = "x402-rcpt-" + "a".repeat(32);
  assert.equal(checkBuyerReceiptFields({ sandbox: true, buyer_receipt: { sandbox: true, stored: false } }).ok, true);
  assert.equal(checkBuyerReceiptFields({ sandbox: true }).ok, false, "unmarked sandbox response");
  assert.equal(checkBuyerReceiptFields({ sandbox: true, buyer_receipt: { sandbox: true, stored: false }, public_receipt: { receipt_id: id } }).ok, false, "sandbox must not carry a receipt");
  assert.equal(checkBuyerReceiptFields({ sandbox: true, buyer_receipt: { sandbox: true, stored: false }, note: id }).ok, false);
  const live = { public_receipt: { receipt_id: id, rail: "stripe_mpp", signature_alg: "Ed25519", stored: true },
    receipt_badge: { badge_url: "https://certifieddata.io/x402-receipt/" + id + "/badge.svg", verify_url: "https://certifieddata.io/x402-receipt/" + id + "?ref=receipt-badge" } };
  assert.equal(checkBuyerReceiptFields(live).ok, true);
  assert.equal(checkBuyerReceiptFields({ ...live, public_receipt: { ...live.public_receipt, stored: false } }).ok, false);
  assert.equal(checkBuyerReceiptFields({ ...live, public_receipt: { ...live.public_receipt, ref: "pi_3Qabcdefgh" } }).ok, false, "a Stripe id must never show");
  assert.equal(checkBuyerReceiptFields({ ...live, receipt_badge: undefined }).ok, false);
  assert.equal(checkBuyerReceiptFields(null).ok, false);
});
