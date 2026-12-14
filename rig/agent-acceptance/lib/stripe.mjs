// Stripe leg of the acceptance rig: the Machine Payments Protocol (MPP) path, cards through Stripe.
//
// CertifiedData sells full datasets to agents at the listing price with
// POST /api/machine/datasets/<slug>/purchase (docs/commerce/machine-payments.md in certifieddata-platform).
// This leg checks that path with the same evidence standard as the x402 leg: challenge, payment,
// signed receipt, replay protection and a log row.
//
// It never spends money. It pays only in Stripe test mode, only when the server is in its sandbox and
// RIG_STRIPE_TEST_SECRET_KEY (an sk_test_ key from the same Stripe sandbox) is set. A live challenge is
// checked and then left unpaid. Every step it cannot run is recorded as a skip with the reason.
import { Challenge } from "mppx";
import { Mppx, stripe } from "mppx/client";
import { ORIGIN, PRODUCTION_KEYS_URL } from "./config.mjs";
import { check, fetchWithTimeout, sha256Hex } from "./util.mjs";

export const STRIPE_RAIL = "stripe_mpp";
export const SITE = "https://certifieddata.io";
export const CATALOG_PATH = "/api/machine/catalog";
export const RECOVER_PATH = "/api/machine/orders/recover";
export const CATALOG_SCHEMA = "certifieddata.machine_catalog.v1";
export const OPENAPI_PURCHASE_PATH = "/api/machine/datasets/{slug}/purchase";
export const purchasePath = (slug) => "/api/machine/datasets/" + encodeURIComponent(slug) + "/purchase";
// Stripe's own test card. Only valid with a test-mode key.
export const TEST_PAYMENT_METHOD = "pm_card_visa";

const json = async (res) => { try { return JSON.parse(await res.text()); } catch { return null; } };

/** The checks this leg reports, in order, so a skipped run lists every one of them. */
export const STRIPE_STEPS = [
  ["stripe.catalog", "Machine catalog names Stripe (MPP) and the dataset purchase route"],
  ["stripe.openapi", "OpenAPI document carries x-payment-info on the dataset purchase route"],
  ["stripe.listing", "Tonight's dataset is listed at a card-payable price (0.50 USD or more)"],
  ["stripe.challenge", "Unpaid purchase gets HTTP 402 with a WWW-Authenticate: Payment challenge for Stripe"],
  ["stripe.challenge_amount", "The challenge asks for the listing price, in USD"],
  ["stripe.payment", "A Stripe test-mode payment is accepted (Shared Payment Token, test card)"],
  ["stripe.receipt_signature", "The delivery's signed order receipt verifies against the production keys"],
  ["stripe.replay", "Replaying the same credential returns the stored response, with no second charge"],
  ["stripe.recover", "Order recovery with the same credential returns the order"],
  ["stripe.cross_route", "The same credential is refused for a different dataset"],
  ["stripe.buyer_receipt", "The buyer receipt fields are right: a sandbox purchase is marked and gets no public receipt (a live one gets a signed receipt and badge)"],
];

export const skipRows = (ids, why) => STRIPE_STEPS.filter(([id]) => ids.includes(id)).map(([id, name]) => check(id, name, "skip", why));
const nameOf = (id) => STRIPE_STEPS.find(([x]) => x === id)[1];
const row = (id, ok, detail) => check(id, nameOf(id), ok ? "pass" : "fail", detail);

/** Check 1-3: discovery, with no request that could be charged. */
export async function checkDiscovery(slug) {
  const rows = [];
  let catalog = null, mode = "unknown", listingCents = null;
  try {
    const res = await fetchWithTimeout(new URL(CATALOG_PATH, ORIGIN));
    catalog = await json(res);
    const p = catalog?.payment ?? {};
    const ds = (catalog?.products ?? []).find((x) => x.id === "dataset");
    mode = typeof p.mode === "string" ? p.mode : "unknown";
    const ok = res.status === 200 && catalog?.schema_version === CATALOG_SCHEMA && p.processor === "Stripe" && /\/api\/machine\/datasets\/:slug\/purchase$/.test(ds?.url ?? "");
    rows.push(row("stripe.catalog", ok, ok ? "Stripe MPP, mode " + mode + (p.payable ? ", payable" : ", not payable yet") : "HTTP " + res.status + ", catalog incomplete"));
  } catch (e) { rows.push(row("stripe.catalog", false, e.message)); }
  try {
    const res = await fetchWithTimeout(new URL("/openapi.json", SITE));
    const doc = await json(res);
    const op = doc?.paths?.[OPENAPI_PURCHASE_PATH]?.post;
    rows.push(row("stripe.openapi", !!op?.["x-payment-info"], op?.["x-payment-info"] ? "x-payment-info present" : "missing on " + OPENAPI_PURCHASE_PATH));
  } catch (e) { rows.push(row("stripe.openapi", false, e.message)); }
  try {
    const res = await fetchWithTimeout(new URL("/api/marketplace/listings", SITE));
    const doc = await json(res);
    const l = (doc?.artifacts ?? []).find((a) => a.slug === slug);
    const usd = typeof l?.price === "number" ? l.price : null;
    listingCents = usd === null ? null : Math.round(usd * 100);
    rows.push(row("stripe.listing", usd !== null && usd >= 0.5, usd === null ? "not in the public listings" : "listed at " + usd.toFixed(2) + " USD (commercial license)"));
  } catch (e) { rows.push(row("stripe.listing", false, e.message)); }
  return { rows, mode, listingCents };
}

/** Parse the MPP challenge out of a 402. Returns null when there is none. */
export function parseStripeChallenge(res) {
  try {
    const all = Challenge.fromResponseList(res);
    return all.find((c) => c.method === "stripe" && c.intent === "charge") ?? null;
  } catch { return null; }
}

/** Check 4-5: the unpaid 402. In "off" mode the server answers 503, and both are skipped. */
export async function checkChallenge(slug, mode, listingCents, fetchImpl = fetchWithTimeout) {
  if (mode === "off") return { rows: skipRows(["stripe.challenge", "stripe.challenge_amount"], "Stripe machine payments are switched off on the server (MACHINE_PAYMENTS_ENABLED is not set)"), challenge: null, res: null };
  const init = { method: "POST", headers: { "content-type": "application/json" }, body: "{}" };
  const res = await fetchImpl(new URL(purchasePath(slug), ORIGIN), init);
  const ch = res.status === 402 ? parseStripeChallenge(res) : null;
  const rows = [row("stripe.challenge", !!ch, "HTTP " + res.status + (ch ? ", stripe charge challenge" + (ch.request?.methodDetails?.livemode === false ? " (test mode)" : " (live)") : ", no Stripe challenge"))];
  if (!ch) rows.push(...skipRows(["stripe.challenge_amount"], "no challenge to check"));
  else {
    const amt = Number(ch.request?.amount);
    const cur = String(ch.request?.currency ?? "").toLowerCase();
    rows.push(row("stripe.challenge_amount", cur === "usd" && listingCents !== null && amt === listingCents, "amount " + ch.request?.amount + " " + cur + (listingCents !== null ? ", listing " + listingCents : "")));
  }
  return { rows, challenge: ch, res, init };
}

/** Mint a test-mode Shared Payment Token with Stripe's test helper. Test keys only. */
export function testTokenFactory(secretKey, fetchImpl = fetch) {
  if (!/^sk_test_/.test(secretKey ?? "")) throw new Error("RIG_STRIPE_TEST_SECRET_KEY must be an sk_test_ key");
  return async ({ paymentMethod, amount, currency, networkId, expiresAt }) => {
    const body = new URLSearchParams({
      payment_method: paymentMethod,
      "usage_limits[currency]": currency,
      "usage_limits[max_amount]": amount,
      "usage_limits[expires_at]": String(expiresAt),
    });
    if (networkId) body.set("seller_details[network_id]", networkId);
    const res = await fetchImpl("https://api.stripe.com/v1/test_helpers/shared_payment/granted_tokens", {
      method: "POST",
      headers: { Authorization: "Basic " + btoa(secretKey + ":"), "Content-Type": "application/x-www-form-urlencoded", "Stripe-Version": "2026-07-29.preview" },
      body,
    });
    const out = await json(res);
    if (!res.ok || typeof out?.id !== "string") throw new Error("Stripe test token: " + (out?.error?.message ?? "HTTP " + res.status));
    return out.id;
  };
}

const RECEIPT_ID = /^x402-rcpt-[0-9a-f]{32}$/;

/**
 * The buyer receipt fields of one Stripe purchase response. A sandbox (test mode) purchase must say so and carry no public
 * receipt, no stored row and no badge. A live one (the rig never pays live; this is here so the same check can read a live
 * response) must carry a stored Ed25519 receipt on the stripe_mpp rail and a badge on certifieddata.io, with no Stripe ids.
 */
export function checkBuyerReceiptFields(body) {
  if (!body || typeof body !== "object") return { ok: false, detail: "no response body" };
  const text = JSON.stringify(body);
  if (body.sandbox === true) {
    const b = body.buyer_receipt;
    const marked = b?.sandbox === true && b?.stored === false;
    const none = !body.public_receipt && !body.receipt_badge && !/x402-rcpt-/.test(text);
    return { ok: marked && none, detail: marked && none ? "sandbox: marked, no public receipt, no badge" : "sandbox response " + (marked ? "carries" : "is missing the marker, or carries") + " a public receipt" };
  }
  const r = body.public_receipt;
  const bd = body.receipt_badge;
  const shown = JSON.stringify({ r, bd });
  const good =
    RECEIPT_ID.test(r?.receipt_id ?? "") && r?.rail === "stripe_mpp" && r?.signature_alg === "Ed25519" && r?.stored === true &&
    typeof bd?.badge_url === "string" && bd.badge_url.startsWith("https://certifieddata.io/x402-receipt/" + r.receipt_id) &&
    typeof bd?.verify_url === "string" && bd.verify_url.startsWith("https://certifieddata.io/x402-receipt/" + r.receipt_id) &&
    !/\b(pi|pm|cus|ch|spt)_[A-Za-z0-9]{6,}|@/.test(shown);
  return { ok: !!good, detail: good ? "live: signed receipt " + r.receipt_id + " and badge" : "live response is missing a stored receipt or badge, or shows a Stripe id" };
}

const stripVolatile = (b) => { if (!b || typeof b !== "object") return b; const { order, ...rest } = b; return { ...rest, order: order ? { ...order, replayed: undefined } : order }; };

/**
 * Check 6-10, Stripe test mode only. Pays once with the test card, then replays, recovers and tries the
 * credential on another dataset. Nothing here can move real money: the token comes from Stripe's test helper.
 */
export async function payTestMode({ slug, otherSlug, challengeRes, init, secretKey, fetchImpl = fetchWithTimeout, tokenFactory }) {
  const rows = [];
  const mppx = Mppx.create({ polyfill: false, methods: [stripe.charge({ livemode: false, paymentMethod: TEST_PAYMENT_METHOD, createToken: tokenFactory ?? testTokenFactory(secretKey) })] });
  const prepared = await mppx.preparePayment(challengeRes, { request: init });
  const credential = await prepared.createCredential();
  const paidInit = prepared.setCredential(init, credential);
  const credentialHash = "sha256:" + sha256Hex(credential);
  const url = new URL(purchasePath(slug), ORIGIN);
  const first = await fetchImpl(url, paidInit);
  const firstBody = await json(first);
  const okPaid = first.status === 200 && firstBody?.sandbox === true && !!first.headers.get("payment-receipt");
  rows.push(row("stripe.payment", okPaid, "HTTP " + first.status + (firstBody?.sandbox ? ", sandbox: true, nothing real delivered" : "") + (first.headers.get("payment-receipt") ? ", Payment-Receipt header" : ", no Payment-Receipt header")));
  rows.push(...skipRows(["stripe.receipt_signature"], "Stripe test mode delivers nothing real and carries no signed receipt, by design. Checked on live purchases only."));
  const replay = await fetchImpl(url, paidInit);
  const replayBody = await json(replay);
  const same = JSON.stringify(stripVolatile(replayBody)) === JSON.stringify(stripVolatile(firstBody));
  rows.push(row("stripe.replay", replay.status === 200 && replay.headers.get("x-cd-order-replayed") === "true" && same,
    "HTTP " + replay.status + ", X-CD-Order-Replayed " + (replay.headers.get("x-cd-order-replayed") ?? "missing") + (same ? ", same body" : ", body differs")));
  const recover = await fetchImpl(new URL(RECOVER_PATH, ORIGIN), { headers: { Authorization: credential } });
  const recBody = await json(recover);
  rows.push(row("stripe.recover", recover.status === 200 && !!recBody?.order, "HTTP " + recover.status));
  const cross = await fetchImpl(new URL(purchasePath(otherSlug), ORIGIN), paidInit);
  const crossBody = await json(cross);
  rows.push(row("stripe.cross_route", cross.status >= 400 && cross.status < 500, "HTTP " + cross.status + (crossBody?.error ? " " + crossBody.error : "")));
  const br = checkBuyerReceiptFields(firstBody);
  rows.push(row("stripe.buyer_receipt", br.ok, br.detail));
  return { rows, credentialHash, orderId: typeof firstBody?.order?.order_id === "string" ? firstBody.order.order_id : null };
}

export { PRODUCTION_KEYS_URL };
