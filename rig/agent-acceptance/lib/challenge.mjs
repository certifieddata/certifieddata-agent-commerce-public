import { ORIGIN, EXPECT, sameAddress, isAddress } from "./config.mjs";
import { b64json, check, fetchWithTimeout } from "./util.mjs";

/** GET the priced route with no payment. Returns the parsed x402 v2 PaymentRequired object. */
export async function fetchChallenge(path, method = "GET") {
  const res = await fetchWithTimeout(new URL(path, ORIGIN), { method });
  const text = await res.text();
  let body = null;
  try { body = JSON.parse(text); } catch { /* recorded below */ }
  const header = res.headers.get("payment-required");
  let fromHeader = null;
  try { fromHeader = header ? b64json(header) : null; } catch { /* malformed header is a finding */ }
  return {
    status: res.status,
    body,
    fromHeader,
    paymentRequired: fromHeader ?? body?.x402 ?? null,
    // True when the response carried a PAYMENT-REQUIRED header, even if that header did not parse.
    paymentRequiredHeader: Boolean(header),
  };
}

/**
 * Check 1. The live 402 must ask for exactly the expected terms, and pay the merchant we expect.
 * expectedPayTo comes from a secret and is compared, never printed.
 */
export function validateChallenge(ch, expectedPayTo) {
  const rows = [];
  const pr = ch.paymentRequired;
  rows.push(check("challenge.status", "Unpaid request gets HTTP 402", ch.status === 402 ? "pass" : "fail", "HTTP " + ch.status));
  if (!pr) {
    rows.push(check("challenge.parse", "402 carries an x402 v2 PaymentRequired", "fail", "no PAYMENT-REQUIRED header or body.x402"));
    return { rows, requirement: null };
  }
  rows.push(check("challenge.version", "x402 version 2", pr.x402Version === EXPECT.x402Version ? "pass" : "fail", "x402Version " + pr.x402Version));
  const accepts = Array.isArray(pr.accepts) ? pr.accepts : [];
  rows.push(check("challenge.accepts", "Exactly one way to pay", accepts.length === 1 ? "pass" : "fail", accepts.length + " option(s)"));
  const a = accepts[0] ?? {};
  rows.push(check("challenge.scheme", "Scheme is exact", a.scheme === EXPECT.scheme ? "pass" : "fail", a.scheme));
  rows.push(check("challenge.network", "Network is Base mainnet (eip155:8453)", a.network === EXPECT.network ? "pass" : "fail", a.network));
  rows.push(check("challenge.amount", "Price is 50000 atomic USDC ($0.05)", String(a.amount) === EXPECT.amountAtomic ? "pass" : "fail", "amount " + a.amount));
  rows.push(check("challenge.asset", "Asset is native USDC on Base", sameAddress(a.asset, EXPECT.asset) ? "pass" : "fail", isAddress(a.asset) ? a.asset : "missing"));
  const domainOk = a.extra?.name === EXPECT.eip712.name && String(a.extra?.version) === EXPECT.eip712.version;
  rows.push(check("challenge.eip712", "USDC signing domain is USD Coin v2", domainOk ? "pass" : "fail", (a.extra?.name ?? "?") + " v" + (a.extra?.version ?? "?")));
  if (!isAddress(a.payTo)) rows.push(check("challenge.payto", "payTo is the CertifiedData merchant address", "fail", "payTo missing or malformed"));
  else if (!expectedPayTo) rows.push(check("challenge.payto", "payTo is the CertifiedData merchant address", "skip", "RIG_EXPECTED_PAYTO not configured; format checked only"));
  else rows.push(check("challenge.payto", "payTo is the CertifiedData merchant address", sameAddress(a.payTo, expectedPayTo) ? "pass" : "fail", sameAddress(a.payTo, expectedPayTo) ? "matches the configured merchant address" : "DOES NOT match the configured merchant address"));
  const ext = Object.keys(pr.extensions ?? {});
  const missing = EXPECT.extensions.filter((e) => !ext.includes(e));
  rows.push(check("challenge.extensions", "Carries the certified-dataset-record and bazaar extensions", missing.length ? "fail" : "pass", missing.length ? "missing " + missing.join(", ") : ext.join(", ")));
  const info = pr.extensions?.["certified-dataset-record"]?.info;
  const infoOk = info && /^[0-9a-f]{64}$/.test(info.record_sha256 ?? "") && /^[0-9a-f]{64}$/.test(info.manifest_sha256 ?? "") && info.issuer?.keys_url && info.record_url;
  rows.push(check("challenge.cdr", "Names the signed dataset record it will deliver", infoOk ? "pass" : "fail", infoOk ? info.dataset?.name + " " + info.dataset?.version + ", record " + info.record_sha256.slice(0, 12) + "…" : "record info incomplete"));
  const ok = rows.every((r) => r.status !== "fail");
  return { rows, requirement: ok ? a : null, cdrInfo: info ?? null };
}

/** Demo route that still returns the $0.05 x402 challenge while the catalog previews are on hold. */
export const DEMO_VECTOR_KEYS_URL = "https://certifieddata.io/spec/cdr/v1/vectors/keys.json";

function paymentTermsPresent(ch) {
  if (!ch) return false;
  if (ch.paymentRequiredHeader || ch.fromHeader || ch.paymentRequired) return true;
  const body = ch.body;
  if (!body || typeof body !== "object") return false;
  if (body.x402 != null || body.paymentRequired != null || body.payment_required != null) return true;
  if (Array.isArray(body.accepts) && body.accepts.length > 0) return true;
  if (Array.isArray(body.x402?.accepts) && body.x402.accepts.length > 0) return true;
  return false;
}

/**
 * Held $0.05 catalog previews must answer 503 preview_on_hold and offer no payment terms.
 * HTTP 402 is a failure: it means a held preview is being sold again.
 */
export function validateHeldPreview(ch, slug) {
  const label = slug ? "Held preview " + slug : "Held preview";
  const terms = paymentTermsPresent(ch);
  const err = ch?.body?.error ?? null;
  if (ch?.status === 402) {
    return check("preview.hold", label + " returns 503 preview_on_hold with no payment terms", "fail",
      "HTTP 402: held preview is offering payment again" + (terms ? "; payment terms present" : ""));
  }
  const ok = ch?.status === 503 && err === "preview_on_hold" && !terms;
  let detail = "HTTP " + (ch?.status ?? "none") + (err ? " " + err : "");
  if (terms) detail += "; payment terms present";
  else detail += "; no payment terms";
  return check("preview.hold", label + " returns 503 preview_on_hold with no payment terms", ok ? "pass" : "fail", detail);
}
