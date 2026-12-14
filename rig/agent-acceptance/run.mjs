#!/usr/bin/env node
// CertifiedData agent acceptance rig. See README.md.
//
// Without RIG_PAYER_PRIVATE_KEY it runs every check that needs no payment, plus a dry run
// (fetch the challenge, validate it, verify the advertised record) and never signs anything.
// With it, it buys one $0.05 x402 preview of a real CertifiedData dataset (a different one of three
// each night), then checks settlement, the onchain transfer, offline verification, the ledger and a
// replay. It never prints a key or the merchant address.
import { appendFileSync, mkdirSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { privateKeyToAccount } from "viem/accounts";
import { EXPECT, FRAMING, PRODUCTS, PRODUCTION_KEYS_URL, isAddress, sameAddress, selectProduct } from "./lib/config.mjs";
import { check, makeLog, redact } from "./lib/util.mjs";
import { fetchChallenge, validateChallenge } from "./lib/challenge.mjs";
import { makeRigClient, signHeader } from "./lib/client.mjs";
import { paidGet, headerHash, checkSettled, checkReplay, checkLedger } from "./lib/pay.mjs";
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
const wantPaid = env.RIG_MODE !== "dry_run" && rawKey.length > 0;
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
  ["ledger.row", "One settled row in the payment ledger for this proof"],
  ["payment.replay", "Replaying the identical PAYMENT-SIGNATURE redelivers with no second charge"],
  ["onchain.no_second_charge", "Payer balance went down by exactly $0.05 across pay and replay"],
].map(([id, name]) => check(id, name, "skip", why));

log("CertifiedData agent acceptance rig · run " + runId);
log(FRAMING);
log("product: " + product.title + " · $0.05 x402 preview · " + product.url);
log("mode: " + (wantPaid ? "paid ($0.05 USDC, one authorization)" : "dry run (nothing is signed or paid)"));

// 1. Challenge
let ch = null, v = { rows: [], requirement: null, cdrInfo: null };
try {
  ch = await fetchChallenge(product.path);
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
  const keysOk = v.cdrInfo.issuer?.keys_url === PRODUCTION_KEYS_URL;
  const recordUrlOk = /^https:\/\/certifieddata\.io\//.test(v.cdrInfo.record_url ?? "");
  add(check("challenge.production_keys", "The advertised record names CertifiedData's production signing keys", keysOk && recordUrlOk ? "pass" : "fail",
    keysOk ? (recordUrlOk ? PRODUCTION_KEYS_URL : "record_url is not on certifieddata.io") : "issuer keys_url " + (v.cdrInfo.issuer?.keys_url ?? "missing")));
  if (keysOk && recordUrlOk) {
    try {
      [keys, advertised] = await Promise.all([fetchJson(PRODUCTION_KEYS_URL), fetchJson(v.cdrInfo.record_url)]);
    } catch (e) { add(check("inputs.fetch", "Fetch the issuer keys and advertised record", "fail", e.message)); }
  }
}
if (keys && advertised) {
  const r = verifyOffline({ record: advertised, keys });
  const idOk = JSON.stringify(advertised).includes(v.cdrInfo.record_id);
  add(check("dryrun.advertised_record", "The record the 402 advertises verifies OFFLINE (record only)", r.verdict === "VALID" && idOk ? "pass" : "fail", r.verdict + (idOk ? "" : ", record id differs")));
}

// 2-7. Paid path
let summaryExtra = { tx_hash: null, receipt_id: null, buyer_receipt_id: null, verification: "not run (dry run)", replay: "not run (dry run)" };
let realHeader = null;
let receiptDoc = null;
if (!wantPaid) {
  add(skipPaid(rawKey ? "RIG_MODE=dry_run" : "dry run: no payer wallet configured yet"));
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
      const settled = checkSettled(first);
      add(settled.row);
      const tx = settled.tx;
      summaryExtra.tx_hash = tx;
      summaryExtra.receipt_id = first.body?.receipt?.receipt_id ?? null;
      // The public, address-free buyer receipt the server issues for every settled mainnet purchase (when stored).
      const pub = first.body?.public_receipt;
      summaryExtra.buyer_receipt_id = pub?.stored && /^x402-rcpt-[0-9a-f]{32}$/.test(pub.receipt_id ?? "") ? pub.receipt_id : null;
      if (first.body?.receipt) receiptDoc = { product: first.body.product, receipt: first.body.receipt, payment: first.body.payment, cdr_record: first.body.cdr, public_keys_url: first.body.public_keys_url, verify: first.body.verify };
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
        add(await checkLedger(hash, tx));
        const replay = await paidGet(header, product.path);
        const rr = checkReplay(first, replay, tx);
        summaryExtra.replay = rr.status === "pass" ? "same delivery, no second charge" : "failed";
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

// Security probes and conformance (no payment, throwaway unfunded key)
if (env.RIG_NO_PROBES !== "1" && ch?.paymentRequired) add(await runProbes(ch.paymentRequired, { realHeader, path: product.path, otherProductPath: otherProduct.path }));
add(runConformance());

// Synthetic sample datasets: regenerated from the seed, must be byte-identical every run.
const ds1 = generateAll(), ds2 = generateAll();
const same = ds1.every((d, i) => d.sha256 === ds2[i].sha256);
add(check("datasets.deterministic", "Synthetic sample datasets regenerate byte-for-byte from their seed", same ? "pass" : "fail", ds1.map((d) => d.slug + " " + d.sha256.slice(0, 10) + "…").join("; ")));

const passed = checks.filter((c) => c.status === "pass").length;
const failed = checks.filter((c) => c.status === "fail").length;
const skipped = checks.filter((c) => c.status === "skip").length;
const paidRan = wantPaid && summaryExtra.tx_hash;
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
  endpoint: "GET https://api.certifieddata.io" + product.path,
  product: { slug: product.slug, title: product.title, url: product.url },
  expected: { network: EXPECT.network, amount_atomic: EXPECT.amountAtomic, asset: EXPECT.asset, merchant: "compared against a secret; not published by the rig" },
  summary: {
    overall, passed, failed, skipped,
    rail: "x402_base",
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
log((overall === "fail" ? "✗ FAIL" : overall === "pass" ? "✓ PASS" : "✓ DRY RUN PASS") + " · " + passed + " passed, " + failed + " failed, " + skipped + " skipped");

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
if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, "result_path=" + join(resultsDir, "runs", runId, "result.json") + "\nrun_id=" + runId + "\noverall=" + overall + "\n");
log("published " + entry.files.result);
process.exitCode = failed ? 1 : 0;
