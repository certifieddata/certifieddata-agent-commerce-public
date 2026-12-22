// CDM leg of the acceptance rig: the $0.01 direct x402 micro notarization, and, as a separate
// check, the $0.02 Stripe stablecoin micro path. Both are CertifiedData Micro (CDM) products.
//
// Internal self-test only. It signs nothing unless CDM is payable, the challenge matches the
// fixed terms below, the expected recipient secret is set, and the payer wallet is configured.
import { x402Client } from "@x402/core/client";
import { encodePaymentSignatureHeader, decodePaymentResponseHeader } from "@x402/core/http";
import { registerExactEvmScheme } from "@x402/evm/exact/client";
import { EXPECT, isAddress, sameAddress } from "./config.mjs";
import { b64json, check, fetchWithTimeout, sha256Hex } from "./util.mjs";

export const CDM_ORIGIN = process.env.RIG_CDM_ORIGIN || "https://certifieddata.io";
export const CDM_CATALOG_PATH = "/api/machine/catalog";
export const CDM_KEYS_URL = "https://certifieddata.io/.well-known/signing-keys.json";
import { CDM_VERIFIER_SHA256, verifyCdmInChild, readCdmKeys } from "./cdm-verify-child.mjs";
export const CDM_VERIFIER_SOURCE = "vendored public evidence verifier sha256:" + CDM_VERIFIER_SHA256;

// A price change must be chosen by the funded test operator, not learned from
// an untrusted challenge. Keep the default at the previously approved price
// until the production one-cent cutover has been approved.
export function cdmRailsForExpectedPrice(stripeCents = "1") {
  if (stripeCents !== "1" && stripeCents !== "2") throw new Error("invalid expected Stripe CDM price");
  const price = stripeCents === "1" ? "0.01" : "0.02";
  return Object.freeze({
    direct: Object.freeze({ rail: "cdm_direct_x402", path: "/api/cdm/notarize", amountAtomic: "10000", amountUsd: "0.01", maxPerPayment: "$0.01", label: "$0.01 direct x402" }),
    stripe: Object.freeze({ rail: "cdm_stripe_stablecoin", path: "/api/cdm/stripe/notarize", amountAtomic: stripeCents === "1" ? "10000" : "20000", amountUsd: price, maxPerPayment: "$" + price, label: "$" + price + " Stripe stablecoin" }),
  });
}
export const CDM_RAILS = cdmRailsForExpectedPrice(process.env.RIG_CDM_STRIPE_PRICE_CENTS ?? "1");


/** A fixed, public test artifact. The rig hashes it locally and submits only the digest. */
export const CDM_ARTIFACT = Buffer.from("CertifiedData acceptance rig CDM internal self-test artifact v1\n", "utf8");
export const cdmArtifactDigest = () => sha256Hex(CDM_ARTIFACT);

// The three one-cent CDM micro products, on each rail. Notarization and attestation take a
// POST body with only the locally computed sha256; the dataset is a GET with no body.
export const CDM_PRODUCT_ORDER = Object.freeze(["notarize", "attest", "dataset"]);
export const CDM_PRODUCTS = Object.freeze({
  notarize: Object.freeze({ key: "notarize", id: "cdm_micro_notarization_v1", title: "Signed Micro Notarization", method: "POST", direct: "/api/cdm/notarize", stripe: "/api/cdm/stripe/notarize", kind: "delivered_document" }),
  attest: Object.freeze({ key: "attest", id: "cdm_action_attestation_v1", title: "Signed Action Attestation", method: "POST", direct: "/api/cdm/attest-action", stripe: "/api/cdm/stripe/attest-action", kind: "executed_task" }),
  dataset: Object.freeze({ key: "dataset", id: "cdm_micro_dataset_v1", title: "Micro Certified Dataset", method: "GET", direct: "/api/cdm/dataset", stripe: "/api/cdm/stripe/dataset", kind: "generated_dataset" }),
  // Portable Consequential Evidence: the attestation SKU issued through the generic evidence route.
  // It shares product id cdm_action_attestation_v1 and takes { kind, sha256 }. Not in the default order.
  evidence: Object.freeze({ key: "evidence", id: "cdm_action_attestation_v1", title: "Portable Consequential Evidence", method: "POST", direct: "/api/cdm/evidence", stripe: "/api/cdm/stripe/evidence", kind: "research_report", portable: true }),
});
export const CDM_SELECTABLE_PRODUCTS = Object.freeze([...CDM_PRODUCT_ORDER, "evidence"]);
/** Request body for a product: digest only, or the portable descriptor { kind, sha256 }. */
export const cdmRequestBody = (productKey = "notarize") => cdmProduct(productKey).portable
  ? { kind: cdmProduct(productKey).kind, sha256: cdmArtifactDigest() }
  : { sha256: cdmArtifactDigest() };
export function cdmProduct(productKey = "notarize") {
  const p = CDM_PRODUCTS[productKey];
  if (!p) throw new Error("unknown CDM product " + productKey);
  return p;
}
export const cdmProductPath = (railKey, productKey = "notarize") => cdmProduct(productKey)[railKey];

// The deterministic synthetic micro dataset the server delivers, rebuilt locally so the
// delivered bytes and the evidence subject can be checked without trusting the response.
export const CDM_DATASET_BYTES = Buffer.from(
  "event_id,usage_units,category\n" +
  Array.from({ length: 20 }, (_, i) => "micro-" + (i + 1) + "," + ((i * 7 % 19) + 1) + "," + ["verify", "sign", "read"][i % 3] + "\n").join(""), "utf8");
export const cdmDatasetDigest = () => sha256Hex(CDM_DATASET_BYTES);
/** Digest the delivered evidence must be about: the submitted artifact digest, or the dataset bytes. */
export const cdmExpectedSubject = (productKey = "notarize") => productKey === "dataset" ? cdmDatasetDigest() : cdmArtifactDigest();

async function post(path, body, headers = {}, method = "POST") {
  const init = method === "GET"
    ? { method: "GET", headers: { ...headers } }
    : { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) };
  const res = await fetchWithTimeout(new URL(path, CDM_ORIGIN), init, 60000);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* reported by caller */ }
  return { res, status: res.status, json, text };
}

export async function fetchCdmCatalog() {
  const res = await fetchWithTimeout(new URL(CDM_CATALOG_PATH, CDM_ORIGIN));
  try { return { status: res.status, json: await res.json() }; } catch { return { status: res.status, json: null }; }
}

/** Catalog check: the product is listed at the rail price, and says whether it is payable. */
export function checkCdmCatalog(cat, railKey, productKey = "notarize") {
  const rail = CDM_RAILS[railKey];
  const product = cdmProduct(productKey);
  const products = cat.json?.cdm?.products ?? [];
  let p = products.find((x) => x.id === product.id);
  let price = railKey === "stripe" ? p?.stripe_price_usd : p?.price_usd;
  let payable = railKey === "stripe" ? p?.stripe_payable === true : p?.payable === true;
  if (product.portable) {
    // Listed under cdm.consequential_evidence with its own price and payable fields.
    const ce = cat.json?.cdm?.consequential_evidence;
    p = ce && ce.product_id === product.id ? ce : undefined;
    price = railKey === "stripe" ? ce?.stripe_price_usd : ce?.direct_price_usd;
    payable = railKey === "stripe" ? ce?.stripe_payable === true : ce?.direct_payable === true;
  }
  const rows = [];
  rows.push(check("cdm.catalog", "Machine catalog lists " + product.title + " at " + rail.label, cat.status === 200 && p && price === rail.amountUsd ? "pass" : "fail",
    p ? "price " + price : "HTTP " + cat.status + ", product missing"));
  return { rows, payable, listed: !!p };
}

/** Unpaid POST with a valid digest. Returns paused (503), a challenge (402), or something else. */
export async function fetchCdmChallenge(railKey, productKey = "notarize") {
  const r = await post(cdmProductPath(railKey, productKey), cdmRequestBody(productKey), {}, cdmProduct(productKey).method);
  const header = r.res.headers.get("payment-required");
  let fromHeader = null;
  try { fromHeader = header ? b64json(header) : null; } catch { /* malformed */ }
  return { status: r.status, body: r.json, paymentRequired: fromHeader ?? r.json?.x402 ?? null, quote: r.res.headers.get("x-cdm-quote") };
}

export function validateCdmChallenge(ch, railKey, expectedPayTo) {
  const rail = CDM_RAILS[railKey];
  const rows = [];
  if (ch.status === 503 && ch.body?.error === "cdm_not_payable") {
    rows.push(check("cdm.challenge", "Unpaid request gets the x402 challenge", "skip", "CDM is paused on this rail (HTTP 503 cdm_not_payable); nothing to buy yet"));
    return { rows, requirement: null, paused: true };
  }
  rows.push(check("cdm.challenge", "Unpaid request gets HTTP 402", ch.status === 402 ? "pass" : "fail", "HTTP " + ch.status + (ch.body?.error ? " " + ch.body.error : "")));
  const pr = ch.paymentRequired;
  if (ch.status !== 402 || !pr) return { rows, requirement: null, paused: false };
  const accepts = Array.isArray(pr.accepts) ? pr.accepts : [];
  const a = accepts[0] ?? {};
  rows.push(check("cdm.challenge.version", "x402 version 2, one way to pay", pr.x402Version === 2 && accepts.length === 1 ? "pass" : "fail", "x402Version " + pr.x402Version + ", " + accepts.length + " option(s)"));
  rows.push(check("cdm.challenge.network", "Scheme exact on Base mainnet", a.scheme === "exact" && a.network === EXPECT.network ? "pass" : "fail", a.scheme + " " + a.network));
  rows.push(check("cdm.challenge.amount", "Price is exactly " + rail.amountAtomic + " atomic USDC (" + rail.label + ")", String(a.amount) === rail.amountAtomic ? "pass" : "fail", "amount " + a.amount));
  rows.push(check("cdm.challenge.asset", "Asset is native USDC on Base", sameAddress(a.asset, EXPECT.asset) ? "pass" : "fail", isAddress(a.asset) ? "checked" : "missing"));
  if (!isAddress(a.payTo)) rows.push(check("cdm.challenge.payto", "payTo is the expected recipient for this rail", "fail", "payTo missing or malformed"));
  else if (!expectedPayTo) rows.push(check("cdm.challenge.payto", "payTo is the expected recipient for this rail", "skip", "expected recipient secret not configured; format checked only"));
  else rows.push(check("cdm.challenge.payto", "payTo is the expected recipient for this rail", sameAddress(a.payTo, expectedPayTo) ? "pass" : "fail", sameAddress(a.payTo, expectedPayTo) ? "matches the configured recipient" : "DOES NOT match the configured recipient"));
  return { rows, requirement: rows.every((r) => r.status !== "fail") ? a : null, paused: false };
}

/** Client that will sign only the exact rail terms, to the configured recipient, once. */
export function makeCdmClient(signer, railKey, expectedPayTo) {
  const rail = CDM_RAILS[railKey];
  if (!expectedPayTo) throw new Error("refusing to build a paying client without the expected recipient");
  let created = 0;
  const client = new x402Client();
  registerExactEvmScheme(client, {
    signer,
    networks: [EXPECT.network],
    policies: [(_v, reqs) => reqs.filter((r) => r.scheme === "exact" && r.network === EXPECT.network && String(r.amount) === rail.amountAtomic && sameAddress(r.asset, EXPECT.asset) && sameAddress(r.payTo, expectedPayTo))],
  });
  client.setSpendControls({ maxAmountPerPayment: rail.maxPerPayment });
  client.onBeforePaymentCreation(async () => {
    if (created >= 1) return { abort: true, reason: "one authorization per CDM leg" };
    created += 1;
  });
  return { client, authorizationsCreated: () => created };
}

export async function signCdmHeader(client, paymentRequired) {
  const payload = await client.createPaymentPayload(paymentRequired);
  return encodePaymentSignatureHeader(payload);
}

export async function paidCdmPost(railKey, header, body = null, productKey = "notarize", extraHeaders = {}) {
  body = body ?? cdmRequestBody(productKey);
  const r = await post(cdmProductPath(railKey, productKey), body, { "PAYMENT-SIGNATURE": header, ...extraHeaders }, cdmProduct(productKey).method);
  let settlement = null;
  try { const h = r.res.headers.get("payment-response"); settlement = h ? decodePaymentResponseHeader(h) : null; } catch { /* reported */ }
  const hdrToken = r.res.headers.get("x-cdm-redelivery-token");
  const redeliveryToken = (typeof hdrToken === "string" && hdrToken.trim()) || r.json?.payment?.redelivery_token || null;
  return {
    status: r.status,
    body: r.json,
    settlement,
    redeliveryToken,
    cacheControl: r.res.headers.get("cache-control") || "",
    hasPaymentRequired: !!r.res.headers.get("payment-required"),
  };
}

export function checkCdmSettled(first, productKey = "notarize") {
  const tx = first.settlement?.transaction ?? first.body?.payment?.transaction ?? null;
  const ok = first.status === 200 && first.body?.ok === true && /^0x[0-9a-fA-F]{64}$/.test(tx ?? "") && first.body?.payment?.replayed !== true;
  return { tx: ok ? tx : null, row: check("cdm.payment.settled", "Payment settled and the " + cdmProduct(productKey).title + " was delivered", ok ? "pass" : "fail",
    ok ? "HTTP 200 with a settlement transaction" : "HTTP " + first.status + " " + (first.body?.error ?? "")) };
}

export function checkCdmDelivery(body, railKey, productKey = "notarize") {
  const rail = CDM_RAILS[railKey];
  const product = cdmProduct(productKey);
  const digest = cdmExpectedSubject(productKey);
  const subject = body?.evidence?.payload?.subject_sha256;
  const kind = body?.evidence?.payload?.kind;
  let datasetOk = true;
  let datasetDetail = "";
  if (productKey === "dataset") {
    let bytes = null;
    try { bytes = body?.dataset?.encoding === "base64" && typeof body?.dataset?.content === "string" ? Buffer.from(body.dataset.content, "base64") : null; } catch { bytes = null; }
    const bytesMatch = !!bytes && bytes.equals(CDM_DATASET_BYTES);
    const hashMatch = !!bytes && sha256Hex(bytes) === digest && body?.dataset?.sha256 === digest;
    datasetOk = bytesMatch && hashMatch;
    datasetDetail = ", dataset bytes match " + bytesMatch + ", dataset sha256 matches " + hashMatch;
  }
  const ok = body?.product === product.id && subject === digest && kind === product.kind && !!body?.receipt && body?.payment?.amount_usd === rail.amountUsd && datasetOk;
  return check("cdm.delivery", "Delivery is the " + product.title + " for the expected digest, at " + rail.label,
    ok ? "pass" : "fail", "product " + (body?.product ?? "missing") + ", kind " + (kind ?? "missing") + ", subject matches " + (subject === digest) + ", amount " + (body?.payment?.amount_usd ?? "missing") + datasetDetail);
}

/** Offline verification using a committed verifier in a credential-free child. */
export async function verifyCdmEvidenceOffline(evidence, productKey = "notarize") {
  const name = "Delivered evidence verifies OFFLINE with pinned public verify.mjs";
  try {
    const keys = await readCdmKeys(CDM_KEYS_URL);
    const out = verifyCdmInChild(evidence, keys, cdmExpectedSubject(productKey));
    return check("cdm.evidence.offline", name, out?.verified === true ? "pass" : "fail",
      out?.verified === true ? "verified true, key " + out.key_id : "verification failed");
  } catch {
    return check("cdm.evidence.offline", name, "fail", "key registry or offline verification unavailable");
  }
}

export function checkCdmUnauthorizedReplay(missingTokenRes, invalidTokenRes = null) {
  const verifyOne = (r) => {
    if (!r) return false;
    const ccOk = r.cacheControl === undefined ? true : /\bno-store\b/i.test(r.cacheControl);
    const noPayload = !r.body?.evidence && !r.body?.dataset;
    return r.status === 403 &&
      r.body?.ok === false &&
      r.body?.error === "redelivery_authorization_required" &&
      r.body?.payment_already_settled === true &&
      !r.hasPaymentRequired &&
      noPayload &&
      ccOk;
  };
  const ok = verifyOne(missingTokenRes) && (invalidTokenRes ? verifyOne(invalidTokenRes) : true);
  const fmt = (label, r) => label + "=HTTP " + r.status + " " + (r.body?.error ?? "none") +
    " (settled=" + r.body?.payment_already_settled + ", no-store=" + /\bno-store\b/i.test(r.cacheControl || "") + ")";
  const detail = invalidTokenRes ? fmt("missing", missingTokenRes) + "; " + fmt("invalid", invalidTokenRes) : fmt("missing", missingTokenRes);
  return check("cdm.payment.replay_unauthorized", "Unauthorized CDM replay (missing or invalid redelivery token) is rejected with 403 no-store", ok ? "pass" : "fail", detail);
}

export function checkCdmReplay(first, replay, tx) {
  const same = replay.body?.evidence?.record_sha256 && replay.body.evidence.record_sha256 === first.body?.evidence?.record_sha256;
  const rtx = replay.settlement?.transaction ?? replay.body?.payment?.transaction;
  const ccOk = replay.cacheControl === undefined ? true : /\bno-store\b/i.test(replay.cacheControl);
  const ok = replay.status === 200 && replay.body?.payment?.replayed === true && rtx === tx && !!same && ccOk;
  return check("cdm.payment.replay", "Authorized CDM redelivery with X-CDM-Redelivery-Token returns the same evidence with no second charge", ok ? "pass" : "fail",
    "HTTP " + replay.status + ", replayed=" + replay.body?.payment?.replayed + ", same evidence=" + !!same + ", no-store=" + ccOk);
}
