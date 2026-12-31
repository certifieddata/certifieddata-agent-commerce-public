import { randomBytes } from "node:crypto";
import { x402Client } from "@x402/core/client";
import { encodePaymentSignatureHeader } from "@x402/core/http";
import { registerExactEvmScheme } from "@x402/evm/exact/client";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { ORIGIN, OTHER_PATH, LEDGER_STATUS_PATH, RECEIPT_STATUS_PATH, REDELIVERY_TOKEN_HEADER, EXPECT } from "./config.mjs";
import { check, fetchWithTimeout } from "./util.mjs";
import { hasNoStore } from "./pay.mjs";

/**
 * Security probes. Each sends a payment proof that must be refused. They are signed by a
 * throwaway key made for this run that holds no funds, so even a broken server could not take
 * money from it. A probe passes only on a refusal (HTTP 402 payment_invalid, or 4xx for the other
 * route). Any 2xx is a failure, and so is a 503 "settlement unknown", which would mean a settle was sent.
 */
async function send(path, header, method = "GET") {
  const res = await fetchWithTimeout(new URL(path, ORIGIN), { method, headers: { "PAYMENT-SIGNATURE": header } });
  let body = null;
  try { body = await res.json(); } catch { /* non-JSON refusal is fine */ }
  return { status: res.status, error: body?.error ?? null, reason: body?.reason ?? null, delivered: res.ok && body?.ok === true };
}

function refused(r, wantReason) {
  if (r.delivered || (r.status >= 200 && r.status < 300)) return false;
  if (r.status === 503 && r.error === "payment_settlement_unknown") return false;
  if (wantReason) return r.status === 402 && r.reason === wantReason;
  return r.status >= 400 && r.status < 500;
}

const describe = (r) => "HTTP " + r.status + (r.error ? " " + r.error : "") + (r.reason ? " (" + r.reason + ")" : "");

export async function unfundedProof(paymentRequired) {
  const account = privateKeyToAccount(generatePrivateKey());
  const client = new x402Client();
  registerExactEvmScheme(client, { signer: account, networks: [EXPECT.network] });
  const payload = await client.createPaymentPayload(paymentRequired);
  return { payload, address: account.address };
}

const reencode = (payload, patch) => encodePaymentSignatureHeader({ ...payload, accepted: { ...payload.accepted, ...patch } });

/**
 * #685 anti-enumeration and confidentiality probes ($0.00, no payment required):
 * unauthenticated or invalid-token lookups on payment status and hash-addressed receipt endpoints
 * must return uniform HTTP 403 redelivery_authorization_required with Cache-Control: no-store.
 */
export async function runRedeliveryAuthProbes({ fetchImpl = fetchWithTimeout } = {}) {
  const probeHash = "sha256:" + randomBytes(32).toString("hex");
  const invalidToken = "cdm_rdl_" + "0".repeat(64);
  const specs = [
    ["probe.redelivery_status_unauth", "Unauthenticated x402 payment status lookup returns uniform 403 no-store", LEDGER_STATUS_PATH + encodeURIComponent(probeHash), {}],
    ["probe.redelivery_status_invalid_token", "Invalid X-CDM-Redelivery-Token on x402 payment status returns uniform 403 no-store", LEDGER_STATUS_PATH + encodeURIComponent(probeHash), { [REDELIVERY_TOKEN_HEADER]: invalidToken }],
    ["probe.redelivery_receipt_unauth", "Unauthenticated hash-addressed x402 receipt lookup returns uniform 403 no-store", RECEIPT_STATUS_PATH + encodeURIComponent(probeHash), {}],
  ];
  const rows = [];
  for (const [id, name, path, headers] of specs) {
    try {
      const res = await fetchImpl(new URL(path, ORIGIN), { headers });
      const body = await res.json().catch(() => null);
      const noStore = hasNoStore(res.headers.get("cache-control") || "");
      const ok = res.status === 403 && body?.ok === false && body?.error === "redelivery_authorization_required" && noStore;
      rows.push(check(id, name, ok ? "pass" : "fail", "HTTP " + res.status + " " + (body?.error ?? "none") + ", no-store=" + noStore));
    } catch (e) {
      rows.push(check(id, name, "fail", "request error " + e.message));
    }
  }
  return rows;
}

export async function runProbes(paymentRequired, { realHeader, path, otherProductPath, heldPreview = false } = {}) {
  const rows = [];
  let base;
  try { base = await unfundedProof(paymentRequired); }
  catch (e) { return [check("probe.setup", "Build a throwaway signed proof for the probes", "fail", e.message)]; }
  const { payload } = base;
  const mismatch = "accepted_requirements_mismatch";
  const randomAddr = privateKeyToAccount(generatePrivateKey()).address;

  const cases = [
    ["probe.price_tamper", "Underpaying (1 atomic USDC instead of 50000) is refused", reencode(payload, { amount: "1" }), path, "GET", mismatch],
    ["probe.wrong_recipient", "Paying a different recipient is refused", reencode(payload, { payTo: randomAddr }), path, "GET", mismatch],
    ["probe.wrong_network", "A Base Sepolia (testnet) proof is refused on mainnet", reencode(payload, { network: "eip155:84532" }), path, "GET", mismatch],
    ["probe.forged_signature", "A forged EIP-3009 signature is refused", encodePaymentSignatureHeader({ ...payload, payload: { ...payload.payload, signature: "0x" + "ab".repeat(65) } }), path, "GET", null],
    ["probe.unfunded", "A proof from a wallet with no USDC is refused", encodePaymentSignatureHeader(payload), path, "GET", null],
    ["probe.cross_resource", "A dataset-route proof is refused on a different priced route", encodePaymentSignatureHeader(payload), OTHER_PATH, "POST", null],
  ];
  if (otherProductPath) {
    cases.push(["probe.cross_product", "A proof made for tonight's product is refused on another product's preview", encodePaymentSignatureHeader(payload), otherProductPath, "GET", null]);
  }
  if (realHeader) {
    cases.push(["probe.real_proof_cross_resource", "Tonight's real paid proof is refused on a different priced route", realHeader, OTHER_PATH, "POST", null]);
    if (otherProductPath) cases.push(["probe.real_proof_cross_product", "Tonight's real paid proof does not buy another product's preview", realHeader, otherProductPath, "GET", null]);
  }
  for (const [id, name, header, targetPath, method, want] of cases) {
    try {
      const r = await send(targetPath, header, method);
      // A held preview refuses a cross-product proof with 503 preview_on_hold and takes no payment.
      // A 402 on that preview is not accepted here as the hold succeeding; the unpaid hold checks fail a 402.
      const heldRefusal = heldPreview && (id === "probe.cross_product" || id === "probe.real_proof_cross_product")
        && r.status === 503 && r.error === "preview_on_hold" && !r.delivered;
      rows.push(check(id, name, heldRefusal || refused(r, want) ? "pass" : "fail", describe(r)));
    } catch (e) {
      rows.push(check(id, name, "fail", "request error " + e.message));
    }
  }
  rows.push(...await runRedeliveryAuthProbes());
  return rows;
}
