import { decodePaymentResponseHeader } from "@x402/core/http";
import { ORIGIN, LEDGER_STATUS_PATH, REDELIVERY_TOKEN_HEADER, REDELIVERY_TOKEN_RE, EXPECT } from "./config.mjs";
import { check, fetchWithTimeout, sha256Hex } from "./util.mjs";

export const hasNoStore = (cacheControl) => typeof cacheControl === "string" && /\bno-store\b/i.test(cacheControl);

/** Extract a valid cdm_rdl_<64 hex> redelivery token from a paid response without logging it. */
export function extractRedeliveryToken(paidRes) {
  const raw = paidRes?.redeliveryToken ?? paidRes?.body?.payment?.redelivery_token ?? null;
  return typeof raw === "string" && REDELIVERY_TOKEN_RE.test(raw) ? raw : null;
}

/** One paid GET with a ready PAYMENT-SIGNATURE (and optional headers such as X-CDM-Redelivery-Token). */
export async function paidGet(header, path, extraHeaders = {}, { fetchImpl = fetchWithTimeout } = {}) {
  const res = await fetchImpl(new URL(path, ORIGIN), {
    headers: { "PAYMENT-SIGNATURE": header, ...extraHeaders },
  }, 60000);
  let body = null;
  try { body = await res.json(); } catch { /* reported by caller */ }
  let settlement = null;
  try { const h = res.headers.get("payment-response"); settlement = h ? decodePaymentResponseHeader(h) : null; } catch { /* reported */ }
  const hdrToken = res.headers.get(REDELIVERY_TOKEN_HEADER.toLowerCase()) || res.headers.get(REDELIVERY_TOKEN_HEADER);
  const redeliveryToken = (typeof hdrToken === "string" && hdrToken.trim()) || body?.payment?.redelivery_token || null;
  return {
    status: res.status,
    body,
    settlement,
    redeliveryToken,
    cacheControl: res.headers.get("cache-control") || "",
    hasPaymentRequired: !!res.headers.get("payment-required"),
  };
}

export const headerHash = (header) => "sha256:" + sha256Hex(Buffer.from(header, "utf8"));

/** Check 2. Facilitator verified and settled: 200, ok, live mode, a mainnet tx hash. */
export function checkSettled(first) {
  const tx = first.settlement?.transaction ?? first.body?.payment?.settlement_reference ?? null;
  const ok = first.status === 200 && first.body?.ok === true && first.body?.payment?.mode === "live" &&
    first.body?.payment?.network === EXPECT.network && /^0x[0-9a-fA-F]{64}$/.test(tx ?? "") && first.body?.payment?.replayed !== true;
  return { tx: ok ? tx : null, row: check("payment.settled", "Coinbase CDP facilitator verified and settled the payment", ok ? "pass" : "fail",
    ok ? "settled on " + EXPECT.network : "HTTP " + first.status + " " + (first.body?.error ?? "") + " " + (first.body?.reason ?? "")) };
}

/**
 * Check 7a (#685). Replaying a settled PAYMENT-SIGNATURE without a valid X-CDM-Redelivery-Token
 * (missing or invalid token) must be rejected with HTTP 403 redelivery_authorization_required,
 * payment_already_settled: true, Cache-Control: no-store, no PAYMENT-REQUIRED header, and no payload.
 */
export function checkUnauthorizedReplay(missingTokenRes, invalidTokenRes = null) {
  const verifyOne = (r) => {
    if (!r) return false;
    const noPayload = !r.body?.dataset && !r.body?.receipt && !r.body?.cdr;
    const ccOk = r.cacheControl === undefined ? true : hasNoStore(r.cacheControl);
    return r.status === 403 &&
      r.body?.ok === false &&
      r.body?.error === "redelivery_authorization_required" &&
      r.body?.payment_already_settled === true &&
      !r.hasPaymentRequired &&
      noPayload &&
      ccOk;
  };
  const missingOk = verifyOne(missingTokenRes);
  const invalidOk = invalidTokenRes ? verifyOne(invalidTokenRes) : true;
  const ok = missingOk && invalidOk;
  const fmt = (label, r) => label + "=HTTP " + r.status + " " + (r.body?.error ?? "none") +
    " (settled=" + r.body?.payment_already_settled + ", no-store=" + hasNoStore(r.cacheControl) + ")";
  const detail = invalidTokenRes
    ? fmt("missing", missingTokenRes) + "; " + fmt("invalid", invalidTokenRes)
    : fmt("missing", missingTokenRes);
  return check(
    "payment.replay_unauthorized",
    "Unauthorized replay (missing or invalid redelivery token) is rejected with 403 no-store",
    ok ? "pass" : "fail",
    detail,
  );
}

/** Check 7b (#685). Replaying the identical proof WITH the server-issued redelivery token redelivers with no second charge. */
export function checkReplay(first, replay, tx) {
  const sameFiles = JSON.stringify((first.body?.dataset?.files ?? []).map((f) => f.sha256)) === JSON.stringify((replay.body?.dataset?.files ?? []).map((f) => f.sha256));
  const replayTx = replay.settlement?.transaction ?? replay.body?.payment?.settlement_reference;
  const ccOk = replay.cacheControl === undefined ? true : hasNoStore(replay.cacheControl);
  const ok = replay.status === 200 && replay.body?.payment?.replayed === true && replayTx === tx && sameFiles && ccOk;
  return check("payment.replay", "Authorized redelivery with X-CDM-Redelivery-Token returns the same files with no second charge", ok ? "pass" : "fail",
    ok ? "replayed: true, same transaction, same files, no-store" : "HTTP " + replay.status + ", replayed=" + replay.body?.payment?.replayed + ", same tx=" + (replayTx === tx) + ", same files=" + sameFiles + ", no-store=" + ccOk);
}

/**
 * Check 6 (#685). Ledger status endpoint requires X-CDM-Redelivery-Token (unauthenticated requests
 * get uniform 403 with Cache-Control: no-store; authenticated request returns the settled row).
 */
export async function checkLedger(hash, tx, redeliveryToken = null, { fetchImpl = fetchWithTimeout } = {}) {
  const name = "Payment ledger status rejects unauthenticated lookup (403 no-store) and confirms settled row with redelivery token";
  const url = new URL(LEDGER_STATUS_PATH + encodeURIComponent(hash), ORIGIN);
  try {
    const unauthRes = await fetchImpl(url);
    const unauthBody = await unauthRes.json().catch(() => null);
    const unauthNoStore = hasNoStore(unauthRes.headers.get("cache-control") || "");
    const unauthOk = unauthRes.status === 403 && unauthBody?.error === "redelivery_authorization_required" && unauthNoStore;
    if (!unauthOk) {
      return check("ledger.row", name, "fail", "unauthenticated lookup returned HTTP " + unauthRes.status + " " + (unauthBody?.error ?? "") + " (no-store=" + unauthNoStore + ")");
    }
    if (!redeliveryToken) {
      return check("ledger.row", name, "fail", "unauthenticated 403 ok, but no valid redelivery token was issued on settlement");
    }
    const authRes = await fetchImpl(url, { headers: { [REDELIVERY_TOKEN_HEADER]: redeliveryToken } });
    const j = await authRes.json().catch(() => null);
    const authNoStore = hasNoStore(authRes.headers.get("cache-control") || "");
    const ok = authRes.status === 200 && j?.status === "settled" && j?.transaction === tx &&
      j?.amount_atomic === EXPECT.amountAtomic && j?.network === EXPECT.network && authNoStore;
    return check("ledger.row", name, ok ? "pass" : "fail",
      "unauth 403 no-store; auth HTTP " + authRes.status + ", status " + j?.status + ", amount " + j?.amount_atomic + ", same tx " + (j?.transaction === tx) + ", no-store " + authNoStore);
  } catch (e) {
    return check("ledger.row", name, "fail", "error " + e.message);
  }
}
