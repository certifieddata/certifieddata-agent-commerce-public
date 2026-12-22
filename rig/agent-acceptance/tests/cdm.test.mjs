import { test } from "node:test";
import assert from "node:assert/strict";
import { CDM_RAILS, cdmRailsForExpectedPrice, checkCdmCatalog, validateCdmChallenge, checkCdmDelivery, cdmArtifactDigest, makeCdmClient, CDM_PRODUCT_ORDER, CDM_PRODUCTS, cdmProduct, cdmProductPath, CDM_DATASET_BYTES, cdmDatasetDigest } from "../lib/cdm.mjs";

const payTo = "0x" + "11".repeat(20);
const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const challenge = (amount, to = payTo) => ({ status: 402, body: {}, paymentRequired: { x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", amount, asset: usdc, payTo: to }] } });

test("CDM prices default to $0.01 on both rails", () => {
  assert.equal(CDM_RAILS.direct.amountAtomic, "10000");
  assert.equal(CDM_RAILS.stripe.amountAtomic, "10000");
  assert.equal(CDM_RAILS.stripe.amountUsd, "0.01");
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
  assert.ok(validateCdmChallenge(challenge("10000"), "stripe", payTo).requirement);
  assert.equal(validateCdmChallenge(challenge("20000"), "stripe", payTo).requirement, null);
  assert.equal(validateCdmChallenge(challenge("10000", "0x" + "22".repeat(20)), "direct", payTo).requirement, null);
});

test("catalog check reads the rail price and payable flag", () => {
  const cat = { status: 200, json: { cdm: { products: [{ id: "cdm_micro_notarization_v1", price_usd: "0.01", stripe_price_usd: "0.01", payable: false, stripe_payable: false }] } } };
  const d = checkCdmCatalog(cat, "direct");
  assert.equal(d.rows[0].status, "pass");
  assert.equal(d.payable, false);
  assert.equal(checkCdmCatalog(cat, "stripe").rows[0].status, "pass");
});

test("delivery must be the notarization of the locally hashed artifact", () => {
  const good = { product: "cdm_micro_notarization_v1", evidence: { payload: { subject_sha256: cdmArtifactDigest(), kind: "delivered_document" } }, receipt: {}, payment: { amount_usd: "0.01" } };
  assert.equal(checkCdmDelivery(good, "direct").status, "pass");
  assert.equal(checkCdmDelivery({ ...good, evidence: { payload: { subject_sha256: "0".repeat(64) } } }, "direct").status, "fail");
  assert.equal(checkCdmDelivery(good, "stripe").status, "pass");
  assert.equal(checkCdmDelivery({ ...good, payment: { amount_usd: "0.02" } }, "stripe").status, "fail");
});

test("a paying client refuses to exist without the expected recipient", () => {
  assert.throws(() => makeCdmClient({}, "direct", null));
});

test("Stripe CDM expected price supports explicit 1 or 2 cents; spend cap matches", () => {
  const one = cdmRailsForExpectedPrice("1");
  assert.equal(one.stripe.amountAtomic, "10000");
  assert.equal(one.stripe.amountUsd, "0.01");
  assert.equal(one.stripe.maxPerPayment, "$0.01");
  assert.equal(one.direct.amountAtomic, "10000");
  const two = cdmRailsForExpectedPrice("2");
  assert.equal(two.stripe.amountAtomic, "20000");
  assert.equal(two.stripe.amountUsd, "0.02");
  assert.equal(two.stripe.maxPerPayment, "$0.02");
  assert.throws(() => cdmRailsForExpectedPrice("3"));
});

test("all three micro products map to their paths on both rails", () => {
  assert.deepEqual([...CDM_PRODUCT_ORDER], ["notarize", "attest", "dataset"]);
  assert.equal(cdmProductPath("direct", "attest"), "/api/cdm/attest-action");
  assert.equal(cdmProductPath("stripe", "attest"), "/api/cdm/stripe/attest-action");
  assert.equal(cdmProductPath("direct", "dataset"), "/api/cdm/dataset");
  assert.equal(cdmProductPath("stripe", "dataset"), "/api/cdm/stripe/dataset");
  assert.equal(CDM_PRODUCTS.dataset.method, "GET");
  assert.throws(() => cdmProduct("preview"));
});

test("a delivery for one product does not pass as another product", () => {
  const attest = { product: "cdm_action_attestation_v1", evidence: { payload: { subject_sha256: cdmArtifactDigest(), kind: "executed_task" } }, receipt: {}, payment: { amount_usd: "0.01" } };
  assert.equal(checkCdmDelivery(attest, "direct", "attest").status, "pass");
  assert.equal(checkCdmDelivery(attest, "direct", "notarize").status, "fail");
  assert.equal(checkCdmDelivery({ ...attest, evidence: { payload: { subject_sha256: cdmArtifactDigest(), kind: "delivered_document" } } }, "direct", "attest").status, "fail");
  const notarize = { product: "cdm_micro_notarization_v1", evidence: { payload: { subject_sha256: cdmArtifactDigest(), kind: "delivered_document" } }, receipt: {}, payment: { amount_usd: "0.01" } };
  assert.equal(checkCdmDelivery(notarize, "direct", "attest").status, "fail");
});

test("dataset delivery must carry the locally rebuilt dataset bytes and their digest", () => {
  const d = cdmDatasetDigest();
  const good = { product: "cdm_micro_dataset_v1", evidence: { payload: { subject_sha256: d, kind: "generated_dataset" } }, receipt: {}, payment: { amount_usd: "0.01" },
    dataset: { filename: "micro-usage.csv", encoding: "base64", content: CDM_DATASET_BYTES.toString("base64"), sha256: d } };
  assert.equal(CDM_DATASET_BYTES.toString("utf8").split("\n").length, 22);
  assert.equal(checkCdmDelivery(good, "direct", "dataset").status, "pass");
  const tampered = Buffer.from(CDM_DATASET_BYTES); tampered[tampered.length - 2] = 0x39;
  assert.equal(checkCdmDelivery({ ...good, dataset: { ...good.dataset, content: tampered.toString("base64") } }, "direct", "dataset").status, "fail");
  assert.equal(checkCdmDelivery({ ...good, dataset: undefined }, "direct", "dataset").status, "fail");
  assert.equal(checkCdmDelivery(good, "direct", "notarize").status, "fail");
});

test("catalog check reads each product separately", () => {
  const cat = { status: 200, json: { cdm: { products: [
    { id: "cdm_micro_notarization_v1", price_usd: "0.01", stripe_price_usd: "0.01", payable: true, stripe_payable: true },
    { id: "cdm_action_attestation_v1", price_usd: "0.01", stripe_price_usd: "0.01", payable: true, stripe_payable: true },
  ] } } };
  assert.equal(checkCdmCatalog(cat, "direct", "attest").rows[0].status, "pass");
  assert.equal(checkCdmCatalog(cat, "stripe", "attest").payable, true);
  assert.equal(checkCdmCatalog(cat, "direct", "dataset").rows[0].status, "fail");
});

import { checkCdmUnauthorizedReplay, checkCdmReplay } from "../lib/cdm.mjs";

test("#685 CDM replay: unauthorized replay rejected with 403 no-store; authorized replay with token succeeds", () => {
  const tx = "0x" + "ab".repeat(32);
  const first = { status: 200, body: { evidence: { record_sha256: "rec123" }, payment: { transaction: tx } } };
  const unauth = {
    status: 403,
    body: { ok: false, error: "redelivery_authorization_required", payment_already_settled: true },
    cacheControl: "private, no-store",
    hasPaymentRequired: false,
  };
  assert.equal(checkCdmUnauthorizedReplay(unauth, unauth).status, "pass");
  assert.equal(checkCdmUnauthorizedReplay({ ...unauth, status: 200, body: { evidence: { record_sha256: "rec123" } } }, unauth).status, "fail");

  const authReplay = {
    status: 200,
    body: { evidence: { record_sha256: "rec123" }, payment: { replayed: true, transaction: tx } },
    settlement: { transaction: tx },
    cacheControl: "private, no-store",
  };
  assert.equal(checkCdmReplay(first, authReplay, tx).status, "pass");
  assert.equal(checkCdmReplay(first, { ...authReplay, cacheControl: "" }, tx).status, "fail");
});
