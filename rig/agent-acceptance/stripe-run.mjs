#!/usr/bin/env node
// Stripe leg of the CertifiedData agent acceptance rig (MPP, cards through Stripe). See README.md.
//
// Runs after run.mjs and publishes its own row to the same hash-chained log, with rail "stripe_mpp".
// It never spends money: it pays only in Stripe test mode, when the server is in its Stripe sandbox and
// RIG_STRIPE_TEST_SECRET_KEY is set. Everything it cannot run is a skip with the reason.
import { appendFileSync, mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { FRAMING, PRODUCTS, selectProduct } from "./lib/config.mjs";
import { makeLog } from "./lib/util.mjs";
import { STRIPE_RAIL, STRIPE_STEPS, SITE, purchasePath, checkDiscovery, checkChallenge, payTestMode, skipRows } from "./lib/stripe.mjs";
import { publishRun, RESULT_SCHEMA } from "./lib/publish.mjs";
import { reportHtml } from "./lib/media.mjs";

const env = process.env;
const { log } = makeLog();
const startedAt = new Date().toISOString();
const runId = startedAt.replace(/[:.]/g, "-").replace(/-\d{3}Z$/, "Z") + "-stripe" + (env.GITHUB_RUN_ID ? "-" + env.GITHUB_RUN_ID : "");
const resultsDir = resolve(env.RESULTS_DIR || "out/agent-acceptance-rig");
const testKey = (env.RIG_STRIPE_TEST_SECRET_KEY || "").trim();
const product = selectProduct(env);
const otherProduct = PRODUCTS[(PRODUCTS.indexOf(product) + 1) % PRODUCTS.length];
const checks = [];
const add = (rows) => { for (const r of [].concat(rows)) { checks.push(r); log((r.status === "pass" ? "✓ " : r.status === "fail" ? "✗ " : "– ") + r.name + (r.detail ? "  · " + r.detail : "")); } };
const PAY_STEPS = ["stripe.payment", "stripe.receipt_signature", "stripe.replay", "stripe.recover", "stripe.cross_route"];

log("CertifiedData agent acceptance rig · Stripe leg · run " + runId);
log(FRAMING);
log("product: " + product.title + " · full dataset at the listing price · POST " + purchasePath(product.slug));

const d = await checkDiscovery(product.slug);
add(d.rows);
let paidTest = false;
let orderNote = "not run";
if (env.RIG_MODE === "dry_run") {
  add(skipRows(["stripe.challenge", "stripe.challenge_amount", ...PAY_STEPS], "RIG_MODE=dry_run"));
} else {
  let c = { rows: [], challenge: null };
  try { c = await checkChallenge(product.slug, d.mode, d.listingCents); }
  catch (e) { c.rows = skipRows(["stripe.challenge_amount"], "no challenge to check"); add({ id: "stripe.challenge", name: STRIPE_STEPS[3][1], status: "fail", detail: e.message }); }
  add(c.rows);
  const live = c.challenge && c.challenge.request?.methodDetails?.livemode !== false;
  if (!c.challenge) add(skipRows(PAY_STEPS, d.mode === "off" ? "Stripe machine payments are switched off on the server" : "no Stripe challenge to pay"));
  else if (live) add(skipRows(PAY_STEPS, "the server is in live mode; the rig never pays Stripe live, so nothing was charged"));
  else if (!testKey) add(skipRows(PAY_STEPS, "RIG_STRIPE_TEST_SECRET_KEY is not configured, so the test-mode payment was not attempted"));
  else {
    try {
      const p = await payTestMode({ slug: product.slug, otherSlug: otherProduct.slug, challengeRes: c.res, init: c.init, secretKey: testKey });
      add(p.rows);
      paidTest = p.rows.some((r) => r.id === "stripe.payment" && r.status === "pass");
      orderNote = p.orderId ? "test-mode order recorded" : "no order id returned";
    } catch (e) {
      add({ id: "stripe.payment", name: STRIPE_STEPS[5][1], status: "fail", detail: String(e.message).replace(/sk_(test|live)_[A-Za-z0-9]+/g, "[key]") });
      add(skipRows(PAY_STEPS.slice(1), "the test-mode payment did not go through"));
    }
  }
}
add(skipRows(["stripe.buyer_receipt"], "not built yet: public buyer receipts and badges are issued for settled x402 purchases only so far"));

const passed = checks.filter((c) => c.status === "pass").length;
const failed = checks.filter((c) => c.status === "fail").length;
const skipped = checks.filter((c) => c.status === "skip").length;
const overall = failed ? "fail" : paidTest ? "test_mode_pass" : "dry_run_pass";
const replayRow = checks.find((c) => c.id === "stripe.replay");
const result = {
  schema: RESULT_SCHEMA,
  run_id: runId,
  rail: STRIPE_RAIL,
  framing: FRAMING,
  started_at: startedAt,
  finished_at: new Date().toISOString(),
  mode: paidTest ? "test_mode" : "dry_run",
  endpoint: "POST " + SITE.replace("https://", "https://api.") + purchasePath(product.slug),
  product: { slug: product.slug, title: product.title, url: product.url },
  expected: { processor: "Stripe", protocol: "MPP (Machine Payments Protocol)", server_mode: d.mode, money: "none: Stripe test mode only" },
  summary: {
    overall, passed, failed, skipped,
    rail: STRIPE_RAIL,
    product: { slug: product.slug, title: product.title, url: product.url },
    dataset: null,
    amount_usd: null,
    network: null,
    tx_hash: null,
    receipt_id: null,
    cdr_record_id: null,
    cdr_record_sha256: null,
    verification: paidTest ? "test mode: nothing delivered, by design" : "not run (Stripe " + d.mode + ")",
    replay: replayRow ? (replayRow.status === "pass" ? "same response, no second charge" : replayRow.status === "fail" ? "failed" : "not run") : "not run",
    order: orderNote,
  },
  checks,
  tools: { mpp: "mppx 0.22.12", node: process.version },
  workflow_run_url: env.GITHUB_RUN_ID ? env.GITHUB_SERVER_URL + "/" + env.GITHUB_REPOSITORY + "/actions/runs/" + env.GITHUB_RUN_ID : null,
};
log((overall === "fail" ? "✗ FAIL" : overall === "test_mode_pass" ? "✓ TEST MODE PASS" : "✓ DRY RUN PASS") + " · " + passed + " passed, " + failed + " failed, " + skipped + " skipped");
mkdirSync(resultsDir, { recursive: true });
const entry = publishRun(resultsDir, result, { report: { name: "report.html", bytes: reportHtml(result) } });
if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, "result_path=" + join(resultsDir, "runs", runId, "result.json") + "\nrun_id=" + runId + "\noverall=" + overall + "\n");
log("published " + entry.files.result);
process.exitCode = failed ? 1 : 0;
