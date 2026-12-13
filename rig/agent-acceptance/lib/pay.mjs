import { decodePaymentResponseHeader } from "@x402/core/http";
import { ORIGIN, DATASET_PATH, LEDGER_STATUS_PATH, EXPECT } from "./config.mjs";
import { check, fetchWithTimeout, sha256Hex } from "./util.mjs";

/** One paid GET with a ready PAYMENT-SIGNATURE. Returns status, JSON body and the decoded PAYMENT-RESPONSE. */
export async function paidGet(header) {
  const res = await fetchWithTimeout(new URL(DATASET_PATH, ORIGIN), { headers: { "PAYMENT-SIGNATURE": header } }, 60000);
  let body = null;
  try { body = await res.json(); } catch { /* reported by caller */ }
  let settlement = null;
  try { const h = res.headers.get("payment-response"); settlement = h ? decodePaymentResponseHeader(h) : null; } catch { /* reported */ }
  return { status: res.status, body, settlement };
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

/** Check 7. Replaying the identical proof delivers the same thing and charges nothing more. */
export function checkReplay(first, replay, tx) {
  const sameFiles = JSON.stringify((first.body?.dataset?.files ?? []).map((f) => f.sha256)) === JSON.stringify((replay.body?.dataset?.files ?? []).map((f) => f.sha256));
  const replayTx = replay.settlement?.transaction ?? replay.body?.payment?.settlement_reference;
  const ok = replay.status === 200 && replay.body?.payment?.replayed === true && replayTx === tx && sameFiles;
  return check("payment.replay", "Replaying the identical PAYMENT-SIGNATURE redelivers with no second charge", ok ? "pass" : "fail",
    ok ? "replayed: true, same transaction, same files" : "HTTP " + replay.status + ", replayed=" + replay.body?.payment?.replayed + ", same tx=" + (replayTx === tx) + ", same files=" + sameFiles);
}

/**
 * Check 6. Exactly one settled ledger row for this proof, read from the public read-only status
 * endpoint. Until that endpoint is deployed this check is skipped, not passed.
 */
export async function checkLedger(hash, tx) {
  const name = "One settled row in the payment ledger for this proof";
  try {
    const res = await fetchWithTimeout(new URL(LEDGER_STATUS_PATH + encodeURIComponent(hash), ORIGIN));
    if (res.status === 404) {
      const j = await res.json().catch(() => null);
      if (j?.error === "payment_not_found") return check("ledger.row", name, "fail", "endpoint says no row for this proof");
      return check("ledger.row", name, "skip", "public ledger status endpoint not deployed yet");
    }
    const j = await res.json();
    const ok = res.status === 200 && j.status === "settled" && j.transaction === tx && j.amount_atomic === EXPECT.amountAtomic && j.network === EXPECT.network;
    return check("ledger.row", name, ok ? "pass" : "fail", "status " + j.status + ", amount " + j.amount_atomic + ", same tx " + (j.transaction === tx));
  } catch (e) {
    return check("ledger.row", name, "fail", "error " + e.message);
  }
}
