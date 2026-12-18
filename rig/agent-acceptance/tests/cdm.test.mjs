import { test } from "node:test";
import assert from "node:assert/strict";
import { CDM_RAILS, cdmRailsForExpectedPrice, checkCdmCatalog, validateCdmChallenge, checkCdmDelivery, cdmArtifactDigest, makeCdmClient } from "../lib/cdm.mjs";

const payTo = "0x" + "11".repeat(20);
const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const challenge = (amount, to = payTo) => ({ status: 402, body: {}, paymentRequired: { x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", amount, asset: usdc, payTo: to }] } });

test("CDM prices are fixed: $0.01 direct, $0.02 Stripe", () => {
  assert.equal(CDM_RAILS.direct.amountAtomic, "10000");
  assert.equal(CDM_RAILS.stripe.amountAtomic, "20000");
});

test("a paused rail is a skip, not a failure, and yields nothing to sign", () => {
  const v = validateCdmChallenge({ status: 503, body: { error: "cdm_not_payable" }, paymentRequired: null }, "direct", payTo);
  assert.equal(v.paused, true);
  assert.equal(v.requirement, null);
  assert.ok(v.rows.every((r) => r.status !== "fail"));
});

test("the challenge must match the rail price and the expected recipient", () => {
  assert.ok(validateCdmChallenge(challenge("10000"), "direct", payTo).requirement);
  assert.equal(validateCdmChallenge(challenge("20000"), "direct", payTo).requirement, null);
  assert.ok(validateCdmChallenge(challenge("20000"), "stripe", payTo).requirement);
  assert.equal(validateCdmChallenge(challenge("10000"), "stripe", payTo).requirement, null);
  assert.equal(validateCdmChallenge(challenge("10000", "0x" + "22".repeat(20)), "direct", payTo).requirement, null);
});

test("catalog check reads the rail price and payable flag", () => {
  const cat = { status: 200, json: { cdm: { products: [{ id: "cdm_micro_notarization_v1", price_usd: "0.01", stripe_price_usd: "0.02", payable: false, stripe_payable: false }] } } };
  const d = checkCdmCatalog(cat, "direct");
  assert.equal(d.rows[0].status, "pass");
  assert.equal(d.payable, false);
  assert.equal(checkCdmCatalog(cat, "stripe").rows[0].status, "pass");
});

test("delivery must be the notarization of the locally hashed artifact", () => {
  const good = { product: "cdm_micro_notarization_v1", evidence: { payload: { subject_sha256: cdmArtifactDigest() } }, receipt: {}, payment: { amount_usd: "0.01" } };
  assert.equal(checkCdmDelivery(good, "direct").status, "pass");
  assert.equal(checkCdmDelivery({ ...good, evidence: { payload: { subject_sha256: "0".repeat(64) } } }, "direct").status, "fail");
  assert.equal(checkCdmDelivery(good, "stripe").status, "fail");
});

test("a paying client refuses to exist without the expected recipient", () => {
  assert.throws(() => makeCdmClient({}, "direct", null));
});

test("one-cent Stripe cutover requires an explicit operator choice; spend cap matches", () => {
  const one = cdmRailsForExpectedPrice("1");
  assert.equal(one.stripe.amountAtomic, "10000");
  assert.equal(one.stripe.amountUsd, "0.01");
  assert.equal(one.stripe.maxPerPayment, "$0.01");
  assert.equal(one.direct.amountAtomic,"10000");
  assert.throws(()=>cdmRailsForExpectedPrice("3"));
});
