#!/usr/bin/env node
// CertifiedData agent acceptance rig. See README.md.
//
// Permanent dry-run by default: scheduled executions and default runs NEVER sign or spend funds.
// Funded execution requires ALL THREE of: RIG_MODE=pay, RIG_FUNDED_AUTHORIZED=true, and
// RIG_PAYER_PRIVATE_KEY. It never prints a key, redelivery token, or the merchant address.
import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { privateKeyToAccount } from "viem/accounts";
import { DATASET_PATH, EXPECT, FRAMING, PRODUCTS, PRODUCTION_KEYS_URL, REDELIVERY_TOKEN_HEADER, isAddress, sameAddress, selectProduct } from "./lib/config.mjs";
import { check, makeLog, redact } from "./lib/util.mjs";
import { DEMO_VECTOR_KEYS_URL, fetchChallenge, validateChallenge, validateHeldPreview } from "./lib/challenge.mjs";
import { makeRigClient, signHeader } from "./lib/client.mjs";
import { paidGet, headerHash, extractRedeliveryToken, checkSettled, checkUnauthorizedReplay, checkReplay, checkLedger } from "./lib/pay.mjs";
import { usdcBalance, waitForReceipt, checkTransfer, checkExplorer } from "./lib/onchain.mjs";
import { fetchJson, verifyOffline, verifyReceipt, runConformance } from "./lib/verify.mjs";
import { runProbes } from "./lib/probes.mjs";
import { publishRun, RESULT_SCHEMA } from "./lib/publish.mjs";
import { reportHtml, asciicast, recordVideo } from "./lib/media.mjs";
import { generateAll } from "./datasets/generate.mjs";

const env = process.env;
const { log, lines } = makeLog();
const startedAt = new Date().toISOString();
const runId = startedAt.replace(/[:.]/g, "-").replace(/-\d{3}Z$/, "Z") + (env.GITHUB_RUN_ID ? "-" + env.GITHUB_RUN_ID : "");
const resultsDir = resolve(env.RESULTS_DIR || "out/agent-acceptance-rig");
const expectedPayTo = isAddress(env.RIG_EXPECTED_PAYTO) ? env.RIG_EXPECTED_PAYTO : null;
const rawKey = (env.RIG_PAYER_PRIVATE_KEY || "").trim();
const modeRequested = (env.RIG_MODE || "dry_run").trim();
const fundedAuthorized = env.RIG_FUNDED_AUTHORIZED === "true";
const wantPaid = (modeRequested === "pay" || modeRequested === "paid") && fundedAuthorized && rawKey.length > 0;
const product = selectProduct(env);
const otherProduct = PRODUCTS[(PRODUCTS.indexOf(product) + 1) % PRODUCTS.length];
const checks = [];
const add = (rows) => { for (const r of [].concat(rows)) { checks.push(r); log((r.status === "pass" ? "✓ " : r.status === "fail" ? "✗ " : "– ") + r.name + (r.detail ? "  · " + r.detail : "")); } };
const skipPaid = (why) => [
  ["payment.settled", "Coinbase CDP facilitator verified and settled the payment"],
  ["onchain.transfer", "Exactly $0.05 USDC moved onchain, payer to merchant"],
  ["explorer.basescan", "BaseScan transaction page resolves"],
  ["delivery.verify_offline", "Delivered dataset verifies OFFLINE with @certifieddata/verify"],
  ["receipt.signature", "Receipt signature verifies (Ed25519, offline)"],
  ["ledger.row", "Payment ledger status rejects unauthenticated lookup (403 no-store) and confirms settled row with redelivery token"],
  ["payment.replay_unauthorized", "Unauthorized replay (missing or invalid redelivery token) is rejected with 403 no-store"],
  ["payment.replay", "Authorized redelivery with X-CDM-Redelivery-Token returns the same files with no second charge"],
  ["onchain.no_second_charge", "Payer balance went down by exactly $0.05 across pay and replay"],
].map(([id, name]) => check(id, name, "skip", why));

log("CertifiedData agent acceptance rig · run " + runId);
log(FRAMING);
log("product: " + product.title + " · $0.05 x402 preview · " + product.url);
log("mode: " + (wantPaid ? "funded paid run ($0.05 USDC, explicit manual authorization)" : "unfunded dry run ($0.00, nothing is signed or paid)"));

// Held catalog previews (release 1b248b86): unpaid GET must be 503 preview_on_hold with no payment terms.
// A 402 here is a failure, because it would mean a held preview is being sold again.
// The $0.05 402 term checks run against the dataset demo, which is still payable.
for (const held of PRODUCTS) {
  try {
    add(validateHeldPreview(await fetchChallenge(held.path), held.slug));
  } catch (e) {
    add(check("preview.hold", "Held preview " + held.slug + " returns 503 preview_on_hold with no payment terms", "fail", e.message));
  }
}

// 1. Challenge: the $0.05 dataset demo, not a held preview.
let ch = null, v = { rows: [], requirement: null, cdrInfo: null };
try {
  ch = await fetchChallenge(DATASET_PATH);
  v = validateChallenge(ch, expectedPayTo);
  add(v.rows);
} catch (e) {
  add(check("challenge.status", "Unpaid request gets HTTP 402", "fail", e.message));
}
const challengePayTo = ch?.paymentRequired?.accepts?.[0]?.payTo ?? null;

// Public inputs for offline verification, fetched up front.
// The record and receipt of a real product must be signed with CertifiedData's production keys.
let keys = null, advertised = null;
if (v.cdrInfo) {
  // The dataset demo advertises the published CDR test-vector keys, not the production preview keys.
  const advertisedKeys = v.cdrInfo.issuer?.keys_url;
  const keysOk = advertisedKeys === DEMO_VECTOR_KEYS_URL;
  const recordUrlOk = /^https:\/\/certifieddata\.io\//.test(v.cdrInfo.record_url ?? "");
  add(check("challenge.demo_keys", "The dataset demo's advertised record names the published CDR test-vector keys", keysOk && recordUrlOk ? "pass" : "fail",
    keysOk ? (recordUrlOk ? DEMO_VECTOR_KEYS_URL : "record_url is not on certifieddata.io") : "issuer keys_url " + (advertisedKeys ?? "missing")));
  if (keysOk && recordUrlOk) {
    try {
      [keys, advertised] = await Promise.all([fetchJson(DEMO_VECTOR_KEYS_URL), fetchJson(v.cdrInfo.record_url)]);
    } catch (e) { add(check("inputs.fetch", "Fetch the issuer keys and advertised record", "fail", e.message)); }
  }
}
if (keys && advertised) {
  const r = verifyOffline({ record: advertised, keys });
  const idOk = JSON.stringify(advertised).includes(v.cdrInfo.record_id);
  add(check("dryrun.advertised_record", "The record the 402 advertises verifies OFFLINE (record only)", r.verdict === "VALID" && idOk ? "pass" : "fail", r.verdict + (idOk ? "" : ", record id differs")));
}

// 2-7. Paid path (only when explicitly authorized for funded execution)
let summaryExtra = { tx_hash: null, receipt_id: null, buyer_receipt_id: null, verification: "not run (dry run)", replay: "not run (dry run)" };
let realHeader = null;
let receiptDoc = null;
if (!wantPaid) {
  const why = rawKey && !fundedAuthorized
    ? "dry run: funded execution requires explicit manual authorization (RIG_FUNDED_AUTHORIZED=true and RIG_MODE=pay)"
    : modeRequested === "dry_run"
      ? "RIG_MODE=dry_run (permanent default for scheduled runs; $0.00 spent)"
      : "dry run: no payer wallet configured";
  add(skipPaid(why));
} else if (checks.some((c) => c.id === "preview.hold")) {
  add(skipPaid("not paid: the $0.05 catalog previews are on hold, and the dataset demo is checked unpaid only"));
} else if (!v.requirement) {
  add(skipPaid("not paid: the challenge failed validation, so nothing was signed"));
} else if (!expectedPayTo) {
  add(skipPaid("not paid: RIG_EXPECTED_PAYTO is not configured"));
} else {
  let account;
  try { account = privateKeyToAccount(rawKey.startsWith("0x") ? rawKey : "0x" + rawKey); }
  catch { account = null; }
  if (!account) add(skipPaid("not paid: RIG_PAYER_PRIVATE_KEY is not a valid key"));
  else if (sameAddress(account.address, expectedPayTo)) add(skipPaid("not paid: the payer wallet must not be the merchant wallet"));
  else {
    const payer = account.address;
    const before = await usdcBalance(payer).catch(() => null);
    if (before !== null && before < BigInt(EXPECT.amountAtomic)) {
      add(skipPaid("not paid: the payer wallet holds less than $0.05 USDC"));
    } else {
      const { client, authorizationsCreated } = makeRigClient(account, expectedPayTo);
      const { header } = await signHeader(client, ch.paymentRequired);
      realHeader = header;
      const hash = headerHash(header);
      const first = await paidGet(header, product.path);
      const redeliveryToken = extractRedeliveryToken(first);
      const settled = checkSettled(first);
      add(settled.row);
      const tx = settled.tx;
      summaryExtra.tx_hash = tx;
      summaryExtra.receipt_id = first.body?.receipt?.receipt_id ?? null;
      // The public, address-free buyer receipt the server issues for every settled mainnet purchase (when stored).
      const pub = first.body?.public_receipt;
      summaryExtra.buyer_receipt_id = pub?.stored && /^x402-rcpt-[0-9a-f]{32}$/.test(pub.receipt_id ?? "") ? pub.receipt_id : null;
      if (first.body?.receipt) {
        // Strip bearer redelivery_token before persisting receipt.json (defense in depth alongside redact()).
        const { redelivery_token: _omitToken, ...safePayment } = first.body.payment ?? {};
        receiptDoc = { product: first.body.product, receipt: first.body.receipt, payment: safePayment, cdr_record: first.body.cdr, public_keys_url: first.body.public_keys_url, verify: first.body.verify };
      }
      const gotSlug = first.body?.product?.dataset_slug;
      add(check("delivery.product", "The delivery is tonight's product", gotSlug === product.slug ? "pass" : "fail", gotSlug ?? "no product in the response"));
      if (tx) {
        const receipt = await waitForReceipt(tx);
        add(checkTransfer(receipt, payer, expectedPayTo));
        add(await checkExplorer(tx));
        const files = (first.body?.dataset?.files ?? []).map((f) => ({ path: f.path, bytes: Buffer.from(f.content, "base64") }));
        const vr = keys ? verifyOffline({ record: first.body?.cdr, keys, files }) : { verdict: "NO_KEYS" };
        summaryExtra.verification = vr.verdict;
        add(check("delivery.verify_offline", "Delivered dataset verifies OFFLINE with @certifieddata/verify", vr.verdict === "VALID" ? "pass" : "fail", vr.verdict + ", " + files.length + " files"));
        const pem = keys?.keys?.find((k) => k.key_id === first.body?.receipt?.key_id)?.public_key_pem;
        if (pem) add(verifyReceipt(first.body.receipt, pem, v.cdrInfo).rows);
        else add(check("receipt.signature", "Receipt signature verifies (Ed25519, offline)", "fail", "receipt key not in the published production key list"));
        add(await checkLedger(hash, tx, redeliveryToken));
        // #685: unauthorized replay (missing token + invalid token) must be rejected with 403 no-store.
        const unauthMissing = await paidGet(header, product.path);
        const unauthInvalid = await paidGet(header, product.path, { [REDELIVERY_TOKEN_HEADER]: "cdm_rdl_" + "0".repeat(64) });
        const ur = checkUnauthorizedReplay(unauthMissing, unauthInvalid);
        add(ur);
        // #685: authorized redelivery with the server-issued token must succeed with no second charge.
        const replay = redeliveryToken
          ? await paidGet(header, product.path, { [REDELIVERY_TOKEN_HEADER]: redeliveryToken })
          : { status: 0, body: null, settlement: null, cacheControl: "" };
        const rr = redeliveryToken
          ? checkReplay(first, replay, tx)
          : check("payment.replay", "Authorized redelivery with X-CDM-Redelivery-Token returns the same files with no second charge", "fail", "no valid redelivery token returned on initial settlement");
        summaryExtra.replay = ur.status === "pass" && rr.status === "pass" ? "unauth 403; authorized redelivery ok, no second charge" : "failed";
        add(rr);
        await new Promise((ok) => setTimeout(ok, 4000));
        const after = await usdcBalance(payer).catch(() => null);
        const spent = before !== null && after !== null ? before - after : null;
        add(check("onchain.no_second_charge", "Payer balance went down by exactly $0.05 across pay and replay", spent === BigInt(EXPECT.amountAtomic) ? "pass" : "fail",
          spent === null ? "balance unreadable" : "spent " + spent + " atomic"));
      } else {
        add(skipPaid("no settlement, so nothing further to check").slice(1));
      }
      add(check("client.limits", "Client signed at most one authorization, capped at $0.05", authorizationsCreated() <= 1 ? "pass" : "fail", authorizationsCreated() + " authorization(s)"));
    }
  }
}


// Security probes (including #685 anti-enumeration probes) and conformance (no payment, throwaway unfunded key)
if (env.RIG_NO_PROBES !== "1" && ch?.paymentRequired) add(await runProbes(ch.paymentRequired, { realHeader, path: DATASET_PATH, otherProductPath: otherProduct.path, heldPreview: true }));
add(runConformance());

// Synthetic sample datasets: regenerated from the seed, must be byte-identical every run.
const ds1 = generateAll(), ds2 = generateAll();
const same = ds1.every((d, i) => d.sha256 === ds2[i].sha256);
add(check("datasets.deterministic", "Synthetic sample datasets regenerate byte-for-byte from their seed", same ? "pass" : "fail", ds1.map((d) => d.slug + " " + d.sha256.slice(0, 10) + "…").join("; ")));

const passed = checks.filter((c) => c.status === "pass").length;
const failed = checks.filter((c) => c.status === "fail").length;
const skipped = checks.filter((c) => c.status === "skip").length;
const paidRan = wantPaid && summaryExtra.tx_hash;
const funding = paidRan ? "funded" : "unfunded";
const overall = failed ? "fail" : paidRan ? "pass" : "dry_run_pass";
const info = v.cdrInfo;
let result = {
  schema: RESULT_SCHEMA,
  run_id: runId,
  rail: "x402_base",
  framing: FRAMING,
  started_at: startedAt,
  finished_at: new Date().toISOString(),
  mode: paidRan ? "paid" : "dry_run",
  funding,
  endpoint: "GET https://api.certifieddata.io" + DATASET_PATH,
  product: { slug: product.slug, title: product.title, url: product.url },
  expected: { network: EXPECT.network, amount_atomic: EXPECT.amountAtomic, asset: EXPECT.asset, merchant: "compared against a secret; not published by the rig" },
  summary: {
    overall, passed, failed, skipped,
    rail: "x402_base",
    funding,
    product: { slug: product.slug, title: product.title, url: product.url },
    dataset: info ? { name: info.dataset?.name, version: info.dataset?.version } : null,
    amount_usd: paidRan ? EXPECT.amountUsd : null,
    network: EXPECT.network,
    tx_hash: summaryExtra.tx_hash,
    receipt_id: summaryExtra.receipt_id,
    buyer_receipt_id: summaryExtra.buyer_receipt_id,
    cdr_record_id: info?.record_id ?? null,
    cdr_record_sha256: info?.record_sha256 ?? null,
    verification: summaryExtra.verification,
    replay: summaryExtra.replay,
  },
  checks,
  tools: { verifier: "@certifieddata/verify", x402: "@x402/core + @x402/evm", node: process.version },
  workflow_run_url: env.GITHUB_RUN_ID ? env.GITHUB_SERVER_URL + "/" + env.GITHUB_REPOSITORY + "/actions/runs/" + env.GITHUB_RUN_ID : null,
};
const secrets = [expectedPayTo, challengePayTo].filter(isAddress);
result = redact(result, secrets);
log((overall === "fail" ? "✗ FAIL" : overall === "pass" ? "✓ PASS" : "✓ DRY RUN PASS") + " · " + funding + " · " + passed + " passed, " + failed + " failed, " + skipped + " skipped");

// Media and publication
const artifacts = {
  report: { name: "report.html", bytes: reportHtml(result) },
  cast: { name: "terminal.cast", bytes: asciicast(redact(lines, secrets), "CertifiedData acceptance rig " + runId) },
};
if (env.RIG_NO_VIDEO !== "1") {
  const media = await recordVideo(result);
  if (media.mp4) artifacts.video_mp4 = { name: "run.mp4", bytes: media.mp4 };
  if (media.gif) artifacts.video_gif = { name: "run.gif", bytes: media.gif };
  if (media.reason) process.stdout.write("video: " + media.reason + "\n");
}
if (receiptDoc) {
  // The delivery receipt and the signed record, for anyone who wants to re-check them.
  artifacts.receipt = { name: "receipt.json", bytes: JSON.stringify(redact(receiptDoc, secrets), null, 2) + "\n" };
}
mkdirSync(resultsDir, { recursive: true });
const entry = publishRun(resultsDir, result, artifacts);
mkdirSync(join(resultsDir, "datasets"), { recursive: true });
for (const d of ds1) writeFileSync(join(resultsDir, "datasets", d.file), d.content);
writeFileSync(join(resultsDir, "datasets", "manifest.json"), JSON.stringify({
  note: "Synthetic sample data made by CertifiedData's own code from a fixed seed. No real people, businesses or IPs. Free to use; not certified and not for sale.",
  generator: "rig/agent-acceptance/datasets/generate.mjs", datasets: ds1.map(({ content, ...rest }) => rest),
}, null, 2) + "\n");
if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, "result_path=" + join(resultsDir, "runs", runId, "result.json") + "\nrun_id=" + runId + "\noverall=" + overall + "\nfunding=" + funding + "\n");
log("published " + entry.files.result);
process.exitCode = failed ? 1 : 0;
