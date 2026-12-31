#!/usr/bin/env node
// CDM legs of the CertifiedData agent acceptance rig. See README.md.
//
//   node cdm-run.mjs            direct x402 $0.01: micro notarization, action attestation, micro dataset
//   node cdm-run.mjs --stripe   Stripe stablecoin rail, same three products (expected price set by RIG_CDM_STRIPE_PRICE_CENTS)
//   add --product=notarize|attest|dataset to run only one product
//
// Each product publishes its own result row. Internal self-test. It buys only when all of these hold:
// RIG_MODE is not dry_run, the rail is payable, the 402 matches the fixed price and recipient, the payer
// key is configured, and the expected recipient secret is configured. Otherwise it records skips with the
// reason and signs nothing. Every purchase is capped at the rail price, at most $0.01 per purchase when
// the one-cent Stripe price is selected.
import { appendFileSync, mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { privateKeyToAccount } from "viem/accounts";
import { FRAMING, REDELIVERY_TOKEN_HEADER, isAddress, sameAddress } from "./lib/config.mjs";
import { check, makeLog, redact } from "./lib/util.mjs";
import { usdcBalance, waitForReceipt, usdcTransfers } from "./lib/onchain.mjs";
import { publishRun, RESULT_SCHEMA } from "./lib/publish.mjs";
import { reportHtml } from "./lib/media.mjs";
import { hasPinnedCdmVerifier } from "./lib/cdm-verify-child.mjs";
import {
  CDM_ORIGIN, CDM_VERIFIER_SOURCE, CDM_RAILS, CDM_PRODUCT_ORDER, CDM_SELECTABLE_PRODUCTS, cdmProduct, cdmRequestBody, cdmProductPath, cdmArtifactDigest, fetchCdmCatalog, checkCdmCatalog,
  fetchCdmChallenge, validateCdmChallenge, makeCdmClient, signCdmHeader, paidCdmPost, checkCdmSettled, checkCdmDelivery, verifyCdmEvidenceOffline, checkCdmReplay,
  checkCdmUnauthorizedReplay,
} from "./lib/cdm.mjs";
import { extractRedeliveryToken } from "./lib/pay.mjs";

const env = process.env;
const railKey = process.argv.includes("--stripe") ? "stripe" : "direct";
const rail = CDM_RAILS[railKey];
const only = process.argv.find((a) => a.startsWith("--product="))?.slice("--product=".length) ?? (env.RIG_CDM_PRODUCTS === "evidence" ? "evidence" : null);
if (only && !CDM_SELECTABLE_PRODUCTS.includes(only)) { console.error("unknown --product " + only); process.exit(2); }
// "remaining" checks only the attestation and micro dataset, for example to finish a run that
// already bought the notarization. Same per-purchase caps and one authorization per product.
const remainingOnly = !only && env.RIG_CDM_PRODUCTS === "remaining";
const products = only ? [only] : remainingOnly ? CDM_PRODUCT_ORDER.filter((k) => k !== "notarize") : [...CDM_PRODUCT_ORDER];
const { log } = makeLog();
const stamp = new Date().toISOString().replace(/[:.]/g, "-").replace(/-\d{3}Z$/, "Z");
const resultsDir = resolve(env.RESULTS_DIR || "out/agent-acceptance-rig");
const expectedPayTo = isAddress(railKey === "stripe" ? env.RIG_CDM_STRIPE_EXPECTED_PAYTO : env.RIG_EXPECTED_PAYTO)
  ? (railKey === "stripe" ? env.RIG_CDM_STRIPE_EXPECTED_PAYTO : env.RIG_EXPECTED_PAYTO) : null;
const rawKey = (env.RIG_PAYER_PRIVATE_KEY || "").trim();
const amount = BigInt(rail.amountAtomic);
const priceLabel = rail.label.replace(/ .*/, "");

log("CertifiedData agent acceptance rig · CDM legs (" + rail.label + ") · products " + products.join(", "));
log(FRAMING);

const catalog = await fetchCdmCatalog().catch(() => ({ status: 0, json: null }));
const published = [];
let anyFailed = false;

async function runProduct(productKey) {
  const product = cdmProduct(productKey);
  const path = cdmProductPath(railKey, productKey);
  const startedAt = new Date().toISOString();
  // Notarization keeps its historical run id shape; the other products add their key.
  const runId = stamp + "-cdm-" + railKey + (productKey === "notarize" ? "" : "-" + productKey) + (env.GITHUB_RUN_ID ? "-" + env.GITHUB_RUN_ID : "");
  const checks = [];
  const add = (rows) => { for (const r of [].concat(rows)) { checks.push(r); log((r.status === "pass" ? "✓ " : r.status === "fail" ? "✗ " : "– ") + r.name + (r.detail ? "  · " + r.detail : "")); } };
  const PAID_STEPS = [
    ["cdm.payment.settled", "Payment settled and the " + product.title + " was delivered"],
    ["cdm.onchain.transfer", "Exactly " + priceLabel + " USDC moved onchain, payer to recipient"],
    ["cdm.delivery", "Delivery is the " + product.title + " for the expected digest"],
    ["cdm.evidence.offline", "Delivered evidence verifies OFFLINE with the public verify.mjs"],
    ["cdm.payment.replay_unauthorized", "Unauthorized CDM replay (missing or invalid redelivery token) is rejected with 403 no-store"],
  ["cdm.payment.replay", "Authorized CDM redelivery with X-CDM-Redelivery-Token returns the same evidence with no second charge"],
    ["cdm.onchain.no_second_charge", "Payer balance went down by exactly the price across pay and replay"],
  ];
  const skipPaid = (why) => PAID_STEPS.map(([id, name]) => check(id, name, "skip", why));

  log("");
  log("· " + product.title + " (" + product.id + ") · run " + runId);
  log("endpoint: " + product.method + " " + CDM_ORIGIN + path + (productKey === "dataset" ? "" : " · artifact sha256 " + cdmArtifactDigest().slice(0, 12) + "… (hashed locally)"));

  let challengePayTo = null;
  let ch = null, v = { rows: [], requirement: null, paused: false };
  let tx = null, evidenceDoc = null, verification = "not run", replayNote = "not run";
  try {
  const c = checkCdmCatalog(catalog, railKey, productKey);
  add(c.rows);

  try { ch = await fetchCdmChallenge(railKey, productKey); v = validateCdmChallenge(ch, railKey, expectedPayTo); add(v.rows); }
  catch (e) { add(check("cdm.challenge", "Unpaid request gets HTTP 402", "fail", e.message)); }
  challengePayTo = ch?.paymentRequired?.accepts?.[0]?.payTo ?? null;

  const pinOk = hasPinnedCdmVerifier();
  add(check("cdm.verifier.pin", "Local verifier bytes match the reviewed SHA-256 pin", pinOk ? "pass" : "fail", pinOk ? "pin matched" : "pin mismatch; no payment authorized"));
  if (!pinOk) add(skipPaid("not paid: verifier integrity check failed"));
  else if (env.RIG_MODE === "dry_run") add(skipPaid("RIG_MODE=dry_run"));
  else if (v.paused) add(skipPaid("not paid: CDM is paused on this rail"));
  else if (!v.requirement) add(skipPaid("not paid: the challenge failed validation, so nothing was signed"));
  else if (!c.payable) add(skipPaid("not paid: the catalog does not mark this rail payable"));
  else if (!rawKey) add(skipPaid("not paid: no payer wallet configured yet"));
  else if (!expectedPayTo) add(skipPaid("not paid: the expected recipient secret is not configured"));
  else {
    let account = null;
    try { account = privateKeyToAccount(rawKey.startsWith("0x") ? rawKey : "0x" + rawKey); } catch { account = null; }
    if (!account) add(skipPaid("not paid: RIG_PAYER_PRIVATE_KEY is not a valid key"));
    else if (sameAddress(account.address, expectedPayTo)) add(skipPaid("not paid: the payer wallet must not be the recipient"));
    else {
      const payer = account.address;
      const before = await usdcBalance(payer).catch(() => null);
      if (before !== null && before < amount) add(skipPaid("not paid: the payer wallet holds less than " + rail.label));
      else {
        // A fresh client per product, so each purchase gets its own single authorization, capped at the rail price.
        const { client, authorizationsCreated } = makeCdmClient(account, railKey, expectedPayTo);
        const header = await signCdmHeader(client, ch.paymentRequired);
        const first = await paidCdmPost(railKey, header, cdmRequestBody(productKey), productKey);
        const settled = checkCdmSettled(first, productKey);
        add(settled.row);
        tx = settled.tx;
        if (tx) {
          const receipt = await waitForReceipt(tx);
          const transfers = usdcTransfers(receipt);
          const match = transfers.filter((t) => sameAddress(t.from, payer) && sameAddress(t.to, expectedPayTo));
          const tok = !!receipt && receipt.status === "0x1" && transfers.length === 1 && match.length === 1 && match[0].value === amount;
          add(check("cdm.onchain.transfer", PAID_STEPS[1][1], tok ? "pass" : "fail", transfers.length + " USDC transfer(s); matching " + match.length));
          add(checkCdmDelivery(first.body, railKey, productKey));
          const off = await verifyCdmEvidenceOffline(first.body?.evidence, productKey);
          verification = off.status;
          add(off);
          if (first.body?.evidence) evidenceDoc = { evidence: first.body.evidence, share: first.body.share ?? null, ...(productKey === "dataset" && first.body?.dataset ? { dataset: first.body.dataset } : {}), note: "Internal self-test delivery. No payment header or receipt is stored here." };
          const redeliveryToken = extractRedeliveryToken(first);
          const unauthMissing = await paidCdmPost(railKey, header, cdmRequestBody(productKey), productKey);
          const unauthInvalid = await paidCdmPost(railKey, header, cdmRequestBody(productKey), productKey, { [REDELIVERY_TOKEN_HEADER]: "cdm_rdl_" + "0".repeat(64) });
          const ur = checkCdmUnauthorizedReplay(unauthMissing, unauthInvalid);
          add(ur);
          const replay = redeliveryToken
            ? await paidCdmPost(railKey, header, cdmRequestBody(productKey), productKey, { [REDELIVERY_TOKEN_HEADER]: redeliveryToken })
            : { status: 0, body: null, settlement: null, cacheControl: "" };
          const rr = redeliveryToken
            ? checkCdmReplay(first, replay, tx)
            : check("cdm.payment.replay", "Authorized CDM redelivery with X-CDM-Redelivery-Token returns the same evidence with no second charge", "fail", "no valid redelivery token returned on initial settlement");
          replayNote = ur.status === "pass" && rr.status === "pass" ? "pass" : "fail";
          add(rr);
          await new Promise((ok) => setTimeout(ok, 4000));
          const after = await usdcBalance(payer).catch(() => null);
          const spent = before !== null && after !== null ? before - after : null;
          add(check("cdm.onchain.no_second_charge", PAID_STEPS[6][1], spent === amount ? "pass" : "fail", spent === null ? "balance unreadable" : "spent " + spent + " atomic"));
        } else {
          add(skipPaid("no settlement, so nothing further to check").slice(1));
        }
        add(check("cdm.client.limits", "Client signed at most one authorization, capped at " + rail.maxPerPayment, authorizationsCreated() <= 1 ? "pass" : "fail", authorizationsCreated() + " authorization(s)"));
      }
    }
  }

  } catch (e) {
    // Keep whatever this product already recorded (for example a settled purchase) instead of losing it.
    add(check("cdm.run.error", "CDM checks for " + product.title + " completed without an unexpected error", "fail", "unexpected error: " + String(e?.name ?? "Error") + ": " + String(e?.message ?? e).slice(0, 200)));
  }

  const passed = checks.filter((x) => x.status === "pass").length;
  const failed = checks.filter((x) => x.status === "fail").length;
  const skipped = checks.filter((x) => x.status === "skip").length;
  const overall = failed ? "fail" : tx ? "pass" : "dry_run_pass";
  const productInfo = { slug: product.id, title: product.title + " (" + rail.label + ")", url: CDM_ORIGIN + "/api/machine/catalog" };
  let result = {
    schema: RESULT_SCHEMA,
    run_id: runId,
    rail: rail.rail,
    internal_self_test: true,
    framing: FRAMING,
    started_at: startedAt,
    finished_at: new Date().toISOString(),
    mode: tx ? "paid" : "dry_run",
    funding: tx ? "funded" : "unfunded",
    endpoint: product.method + " " + CDM_ORIGIN + path,
    product: productInfo,
    expected: { network: "eip155:8453", amount_atomic: rail.amountAtomic, merchant: "compared against a secret; not published by the rig" },
    summary: {
      overall, passed, failed, skipped,
      rail: rail.rail,
      funding: tx ? "funded" : "unfunded",
      product: productInfo,
      dataset: null,
      amount_usd: tx ? rail.amountUsd : null,
      network: "eip155:8453",
      tx_hash: tx,
      receipt_id: null,
      buyer_receipt_id: null,
      cdr_record_id: null,
      cdr_record_sha256: null,
      verification,
      replay: replayNote,
    },
    checks,
    tools: { verifier: CDM_VERIFIER_SOURCE, x402: "@x402/core + @x402/evm", node: process.version },
    workflow_run_url: env.GITHUB_RUN_ID ? env.GITHUB_SERVER_URL + "/" + env.GITHUB_REPOSITORY + "/actions/runs/" + env.GITHUB_RUN_ID : null,
  };
  const secrets = [expectedPayTo, challengePayTo].filter(isAddress);
  result = redact(result, secrets);
  log((overall === "fail" ? "✗ FAIL" : overall === "pass" ? "✓ PASS" : "✓ DRY RUN PASS") + " · " + product.title + " · " + passed + " passed, " + failed + " failed, " + skipped + " skipped");

  mkdirSync(resultsDir, { recursive: true });
  const artifacts = { report: { name: "report.html", bytes: reportHtml(result) } };
  if (evidenceDoc) artifacts.evidence = { name: "evidence.json", bytes: JSON.stringify(redact(evidenceDoc, secrets), null, 2) + "\n" };
  const entry = publishRun(resultsDir, result, artifacts);
  published.push({ runId, overall, path: join(resultsDir, "runs", runId, "result.json") });
  if (failed) anyFailed = true;
  log("published " + entry.files.result);
}

for (const productKey of products) await runProduct(productKey);

if (env.GITHUB_OUTPUT && published.length) {
  const last = published[published.length - 1];
  const overall = published.some((p) => p.overall === "fail") ? "fail" : published.every((p) => p.overall === "pass") ? "pass" : "dry_run_pass";
  appendFileSync(env.GITHUB_OUTPUT, "result_path=" + last.path + "\nresult_paths<<CDM_PATHS\n" + published.map((p) => p.path).join("\n") + "\nCDM_PATHS\nrun_id=" + published[0].runId + "\noverall=" + overall + "\n");
}
process.exitCode = anyFailed ? 1 : 0;
