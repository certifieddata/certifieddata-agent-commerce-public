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
export const CDM_VERIFIER_URL = "https://certifieddata.io/spec/evidence/v1/verify.mjs";

// A price change must be chosen by the funded test operator, not learned from
// an untrusted challenge. Keep the default at the previously approved price
// until the production one-cent cutover has been approved.
export function cdmRailsForExpectedPrice(stripeCents = "2") {
  if (stripeCents !== "1" && stripeCents !== "2") throw new Error("invalid expected Stripe CDM price");
  const price = stripeCents === "1" ? "0.01" : "0.02";
  return Object.freeze({
    direct: Object.freeze({ rail: "cdm_direct_x402", path: "/api/cdm/notarize", amountAtomic: "10000", amountUsd: "0.01", maxPerPayment: "$0.01", label: "$0.01 direct x402" }),
    stripe: Object.freeze({ rail: "cdm_stripe_stablecoin", path: "/api/cdm/stripe/notarize", amountAtomic: stripeCents === "1" ? "10000" : "20000", amountUsd: price, maxPerPayment: "$" + price, label: "$" + price + " Stripe stablecoin" }),
  });
}
export const CDM_RAILS = cdmRailsForExpectedPrice(process.env.RIG_CDM_STRIPE_PRICE_CENTS ?? "2");


/** A fixed, public test artifact. The rig hashes it locally and submits only the digest. */
export const CDM_ARTIFACT = Buffer.from("CertifiedData acceptance rig CDM internal self-test artifact v1\n", "utf8");
export const cdmArtifactDigest = () => sha256Hex(CDM_ARTIFACT);

async function post(path, body, headers = {}) {
  const res = await fetchWithTimeout(new URL(path, CDM_ORIGIN), {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  }, 60000);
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
export function checkCdmCatalog(cat, railKey) {
  const rail = CDM_RAILS[railKey];
  const products = cat.json?.cdm?.products ?? [];
  const p = products.find((x) => x.id === "cdm_micro_notarization_v1");
  const price = railKey === "stripe" ? p?.stripe_price_usd : p?.price_usd;
  const payable = railKey === "stripe" ? p?.stripe_payable === true : p?.payable === true;
  const rows = [];
  rows.push(check("cdm.catalog", "Machine catalog lists Signed Micro Notarization at " + rail.label, cat.status === 200 && p && price === rail.amountUsd ? "pass" : "fail",
    p ? "price " + price : "HTTP " + cat.status + ", product missing"));
  return { rows, payable, listed: !!p };
}

/** Unpaid POST with a valid digest. Returns paused (503), a challenge (402), or something else. */
export async function fetchCdmChallenge(railKey) {
  const rail = CDM_RAILS[railKey];
  const r = await post(rail.path, { sha256: cdmArtifactDigest() });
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

export async function paidCdmPost(railKey, header, body = { sha256: cdmArtifactDigest() }) {
  const r = await post(CDM_RAILS[railKey].path, body, { "PAYMENT-SIGNATURE": header });
  let settlement = null;
  try { const h = r.res.headers.get("payment-response"); settlement = h ? decodePaymentResponseHeader(h) : null; } catch { /* reported */ }
  return { status: r.status, body: r.json, settlement };
}

export function checkCdmSettled(first) {
  const tx = first.settlement?.transaction ?? first.body?.payment?.transaction ?? null;
  const ok = first.status === 200 && first.body?.ok === true && /^0x[0-9a-fA-F]{64}$/.test(tx ?? "") && first.body?.payment?.replayed !== true;
  return { tx: ok ? tx : null, row: check("cdm.payment.settled", "Payment settled and the notarization was delivered", ok ? "pass" : "fail",
    ok ? "HTTP 200 with a settlement transaction" : "HTTP " + first.status + " " + (first.body?.error ?? "")) };
}

export function checkCdmDelivery(body, railKey) {
  const rail = CDM_RAILS[railKey];
  const digest = cdmArtifactDigest();
  const subject = body?.evidence?.payload?.subject_sha256;
  const ok = body?.product === "cdm_micro_notarization_v1" && subject === digest && !!body?.receipt && body?.payment?.amount_usd === rail.amountUsd;
  return check("cdm.delivery", "Delivery is the micro notarization of the digest the rig submitted, at " + rail.label,
    ok ? "pass" : "fail", "product " + (body?.product ?? "missing") + ", subject matches " + (subject === digest) + ", amount " + (body?.payment?.amount_usd ?? "missing"));
}

/**
 * Offline verification with the public reference verifier, fetched from certifieddata.io.
 * The artifact bytes never left the rig; only their digest was submitted.
 */
export async function verifyCdmEvidenceOffline(evidence) {
  const name = "Delivered evidence verifies OFFLINE with the public verify.mjs";
  try {
    const [v, k] = await Promise.all([fetchWithTimeout(CDM_VERIFIER_URL), fetchWithTimeout(CDM_KEYS_URL)]);
    if (v.status !== 200 || k.status !== 200) return check("cdm.evidence.offline", name, "fail", "verifier HTTP " + v.status + ", keys HTTP " + k.status);
    const src = await v.text();
    const keys = await k.json();
    const mod = await import("data:text/javascript;base64," + Buffer.from(src, "utf8").toString("base64"));
    try {
      const out = mod.verifyPassport(evidence, keys, cdmArtifactDigest());
      return check("cdm.evidence.offline", name, out?.verified === true ? "pass" : "fail", "verified " + out?.verified + ", key " + out?.key_id + (out?.key_retired ? " (retired)" : ""));
    } catch (e) {
      return check("cdm.evidence.offline", name, "fail", e.message);
    }
  } catch (e) {
    return check("cdm.evidence.offline", name, "fail", "error " + e.message);
  }
}

export function checkCdmReplay(first, replay, tx) {
  const same = replay.body?.evidence?.record_sha256 && replay.body.evidence.record_sha256 === first.body?.evidence?.record_sha256;
  const rtx = replay.settlement?.transaction ?? replay.body?.payment?.transaction;
  const ok = replay.status === 200 && replay.body?.payment?.replayed === true && rtx === tx && !!same;
  return check("cdm.payment.replay", "Replaying the identical payment redelivers the same evidence with no second charge", ok ? "pass" : "fail",
    "HTTP " + replay.status + ", replayed=" + replay.body?.payment?.replayed + ", same evidence=" + !!same);
}
