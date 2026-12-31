import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { validateChallenge } from "../lib/challenge.mjs";
import { rigPolicy, makeRigClient, signHeader } from "../lib/client.mjs";
import { redact } from "../lib/util.mjs";
import { publishRun, readLog, verifyChain, toCsv } from "../lib/publish.mjs";
import { generateAll } from "../datasets/generate.mjs";

// Captured from the live endpoint; only payTo is replaced (see the fixture's note).
const fx = JSON.parse(readFileSync(new URL("./fixtures/live-402.json", import.meta.url), "utf8"));
const MERCHANT = "0x1111111111111111111111111111111111111111";
const ch = (pr = fx.paymentRequired, status = 402) => ({ status, paymentRequired: structuredClone(pr) });
const failed = (v) => v.rows.filter((r) => r.status === "fail").map((r) => r.id);

test("the live 402 passes validation against the expected merchant", () => {
  const v = validateChallenge(ch(), MERCHANT);
  assert.deepEqual(failed(v), []);
  assert.ok(v.requirement);
});

test("drift in any term fails validation and yields no requirement to sign", () => {
  for (const [field, value, id] of [["amount", "50001", "challenge.amount"], ["network", "eip155:84532", "challenge.network"],
    ["asset", "0x036CbD53842c5426634e7929541eC2318f3dCF7e", "challenge.asset"], ["payTo", "0x2222222222222222222222222222222222222222", "challenge.payto"]]) {
    const pr = structuredClone(fx.paymentRequired);
    pr.accepts[0][field] = value;
    const v = validateChallenge(ch(pr), MERCHANT);
    assert.ok(failed(v).includes(id), field);
    assert.equal(v.requirement, null, field);
  }
  assert.ok(failed(validateChallenge(ch(fx.paymentRequired, 200), MERCHANT)).includes("challenge.status"));
});

test("without the merchant secret the payTo check is skipped, not passed", () => {
  const v = validateChallenge(ch(), null);
  assert.equal(v.rows.find((r) => r.id === "challenge.payto").status, "skip");
});

test("the signing policy keeps only the exact expected terms", () => {
  const ok = fx.paymentRequired.accepts[0];
  const p = rigPolicy(MERCHANT);
  assert.equal(p(2, [ok]).length, 1);
  assert.equal(p(2, [{ ...ok, amount: "50001" }]).length, 0);
  assert.equal(p(2, [{ ...ok, payTo: "0x2222222222222222222222222222222222222222" }]).length, 0);
  assert.equal(p(2, [{ ...ok, network: "eip155:84532" }]).length, 0);
});

test("the client signs one authorization per run and refuses a second", async () => {
  const account = privateKeyToAccount(generatePrivateKey());
  const { client, authorizationsCreated } = makeRigClient(account, MERCHANT);
  const { payload, header } = await signHeader(client, structuredClone(fx.paymentRequired));
  assert.equal(payload.accepted.amount, "50000");
  assert.ok(header.length > 100);
  await assert.rejects(signHeader(client, structuredClone(fx.paymentRequired)));
  assert.equal(authorizationsCreated(), 1);
});

test("the client refuses to sign for a different recipient", async () => {
  const { client } = makeRigClient(privateKeyToAccount(generatePrivateKey()), "0x2222222222222222222222222222222222222222");
  await assert.rejects(signHeader(client, structuredClone(fx.paymentRequired)));
});

test("a paying client cannot be built without the merchant secret", () => {
  assert.throws(() => makeRigClient(privateKeyToAccount(generatePrivateKey()), null));
});

test("redaction removes the merchant address in plain and topic-padded forms", () => {
  const padded = "0x000000000000000000000000" + MERCHANT.slice(2);
  const out = JSON.stringify(redact({ a: MERCHANT.toUpperCase().replace("0X", "0x"), b: ["pay " + MERCHANT], c: padded }, [MERCHANT]));
  assert.ok(!out.toLowerCase().includes(MERCHANT.slice(2)));
});

function fakeResult(id, overall = "dry_run_pass") {
  return { run_id: id, started_at: id, finished_at: id, mode: "dry_run", checks: [],
    summary: { overall, passed: 1, failed: 0, skipped: 0, dataset: { name: "d", version: "1" }, amount_usd: null, network: "eip155:8453",
      tx_hash: null, receipt_id: null, cdr_record_id: "r", cdr_record_sha256: "h", verification: "not run", replay: "not run" } };
}

test("the log is newest first and hash-chained; tampering breaks the chain", () => {
  const dir = mkdtempSync(join(tmpdir(), "rig-test-"));
  publishRun(dir, fakeResult("2026-01-01T00-00-00Z"));
  publishRun(dir, fakeResult("2026-01-02T00-00-00Z", "fail"));
  const log = readLog(dir);
  assert.equal(log.runs[0].run_id, "2026-01-02T00-00-00Z");
  assert.deepEqual(verifyChain(log.runs), { ok: true });
  log.runs[1].overall = "pass";
  assert.equal(verifyChain(log.runs).ok, false);
});

test("CSV cells cannot start a spreadsheet formula", () => {
  const csv = toCsv([{ finished_at: "=HYPERLINK(1)", mode: "dry_run", files: {} }]);
  assert.ok(csv.split("\n")[1].startsWith("'=HYPERLINK"));
});

test("synthetic datasets are deterministic and use documentation IP ranges only", () => {
  const [a, b] = [generateAll(), generateAll()];
  assert.deepEqual(a.map((d) => d.sha256), b.map((d) => d.sha256));
  const sec = a.find((d) => d.slug === "synthetic-security-events").content;
  for (const ip of sec.match(/\b\d+\.\d+\.\d+\.\d+\b/g)) assert.match(ip, /^(192\.0\.2|198\.51\.100|203\.0\.113)\./);
  assert.ok(!/atm/i.test(a.map((d) => d.content + d.title + d.describe).join("")));
});

test("products rotate by UTC day, one of three, and RIG_PRODUCT picks one", async () => {
  const { PRODUCTS, selectProduct } = await import("../lib/config.mjs");
  assert.equal(PRODUCTS.length, 3);
  const day = (n) => new Date(n * 86400000 + 9 * 3600000);
  const seen = new Set([0, 1, 2].map((n) => selectProduct({}, day(20000 + n)).slug));
  assert.equal(seen.size, 3);
  assert.equal(selectProduct({}, day(20000)).slug, selectProduct({}, day(20003)).slug);
  assert.equal(selectProduct({ RIG_PRODUCT: "synthetic-login-risk-dataset-v1" }).slug, "synthetic-login-risk-dataset-v1");
  assert.ok(PRODUCTS.includes(selectProduct({ RIG_PRODUCT: "auto" })));
  assert.ok(PRODUCTS.includes(selectProduct({ RIG_PRODUCT: "../etc" })));
  for (const p of PRODUCTS) {
    assert.match(p.path, /^\/api\/agent-commerce\/x402-sample\/synthetic-[a-z-]+-dataset-v1$/);
    assert.equal(p.url, "https://certifieddata.io/artifacts/" + p.slug);
  }
});

test("the log and CSV name the product that was bought", () => {
  const dir = mkdtempSync(join(tmpdir(), "rig-prod-"));
  const product = { slug: "synthetic-call-leads-dataset-v1", title: "Synthetic Inbound Call Leads (50k rows)", url: "https://certifieddata.io/artifacts/synthetic-call-leads-dataset-v1" };
  const result = { run_id: "2026-12-14T09-17-00Z-1", started_at: "2026-12-14T09:17:00.000Z", finished_at: "2026-12-14T09:18:00.000Z", mode: "dry_run",
    summary: { overall: "dry_run_pass", passed: 1, failed: 0, skipped: 0, product, dataset: { name: product.slug, version: "sha256-abc" }, amount_usd: null, network: "eip155:8453", tx_hash: null, receipt_id: null, cdr_record_id: null, cdr_record_sha256: null, verification: "x", replay: "y" } };
  const e = publishRun(dir, result);
  assert.deepEqual(e.product, product);
  const csv = toCsv(readLog(dir).runs);
  assert.match(csv.split("\n")[0], /^date,mode,overall,product,product_url,dataset,/);
  assert.ok(csv.includes(product.url));
  assert.ok(verifyChain(readLog(dir).runs).ok);
});


import { generateKeyPairSync, sign as edSign } from "node:crypto";
import { verifyReceipt } from "../lib/verify.mjs";
import { checkExplorer } from "../lib/onchain.mjs";
import { sha256Hex } from "../lib/util.mjs";

test("verifyReceipt normalizes optional sha256: prefix on receipt.binding and still rejects genuinely different hashes", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const recHash = "693e065eaa63212107e5131b26c4e67e62517db0a007f7005002fa07e86a73ab";
  const manHash = "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff";
  const makeReceipt = (recordSha, manifestSha) => {
    const canonical = JSON.stringify({ delivered: { cdr: { record_sha256: recordSha, manifest_sha256: manifestSha } } });
    const buf = Buffer.from(canonical, "utf8");
    return {
      canonical_payload: canonical,
      record_hash: "sha256:" + sha256Hex(buf),
      signature_alg: "Ed25519",
      signature: edSign(null, buf, privateKey).toString("base64"),
      key_id: "ed25519-test",
    };
  };

  const prefixed = verifyReceipt(makeReceipt("sha256:" + recHash, "sha256:" + manHash), pubPem, { record_sha256: recHash, manifest_sha256: manHash });
  assert.equal(prefixed.rows.find((r) => r.id === "receipt.binding").status, "pass");

  const different = verifyReceipt(makeReceipt("sha256:" + "0".repeat(64), "sha256:" + manHash), pubPem, { record_sha256: recHash, manifest_sha256: manHash });
  assert.equal(different.rows.find((r) => r.id === "receipt.binding").status, "fail");

  const malformed = verifyReceipt(makeReceipt("sha256:not-a-hash", "sha256:" + manHash), pubPem, { record_sha256: "not-a-hash", manifest_sha256: manHash });
  assert.equal(malformed.rows.find((r) => r.id === "receipt.binding").status, "fail");
});

test("checkExplorer falls back to Base RPC receipt when BaseScan returns 403 and Blockscout fails, and fails on missing/reverted receipt", async () => {
  const tx = "0x" + "ab".repeat(32);
  const blockedExplorers = (rpcResult) => async (url) => {
    if (url.includes("basescan.org")) return new Response("Forbidden", { status: 403 });
    if (url.includes("blockscout.com")) return new Response("<!DOCTYPE html>blocked", { status: 200 });
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: rpcResult }), { status: 200, headers: { "content-type": "application/json" } });
  };

  const ok = await checkExplorer(tx, { fetchImpl: blockedExplorers({ transactionHash: tx, status: "0x1", blockNumber: "0x1234" }) });
  assert.equal(ok.status, "pass");
  assert.match(ok.detail, /Base RPC confirms settled tx/);

  const reverted = await checkExplorer(tx, { fetchImpl: blockedExplorers({ transactionHash: tx, status: "0x0", blockNumber: "0x1234" }) });
  assert.equal(reverted.status, "fail");

  const missing = await checkExplorer(tx, { fetchImpl: blockedExplorers(null) });
  assert.equal(missing.status, "fail");
});

import { extractRedeliveryToken, checkUnauthorizedReplay, checkReplay, checkLedger } from "../lib/pay.mjs";
import { runRedeliveryAuthProbes } from "../lib/probes.mjs";
import { summarizeRuns } from "../lib/publish.mjs";

test("#685 redelivery token: extractRedeliveryToken validates cdm_rdl_<64 hex> and redact scrubs tokens everywhere", () => {
  const validTok = "cdm_rdl_" + "a1b2c3d4".repeat(8);
  assert.equal(extractRedeliveryToken({ redeliveryToken: validTok }), validTok);
  assert.equal(extractRedeliveryToken({ body: { payment: { redelivery_token: validTok } } }), validTok);
  assert.equal(extractRedeliveryToken({ redeliveryToken: "cdm_rdl_short" }), null);

  const redacted = JSON.stringify(redact({
    note: "leak " + validTok + " here",
    payment: { redelivery_token: validTok, tx: "0x123" },
  }, [MERCHANT]));
  assert.ok(!redacted.includes(validTok));
  assert.ok(redacted.includes("[redelivery-token]"));
});

test("#685 unauthorized replay: missing and invalid tokens must be rejected with 403 no-store and no payload", () => {
  const rejected = {
    status: 403,
    body: { ok: false, error: "redelivery_authorization_required", payment_already_settled: true },
    cacheControl: "private, no-store",
    hasPaymentRequired: false,
  };
  assert.equal(checkUnauthorizedReplay(rejected, rejected).status, "pass");

  // Fails if server returns 200 or leaks dataset or omits no-store or sends PAYMENT-REQUIRED
  assert.equal(checkUnauthorizedReplay({ ...rejected, status: 200, body: { ok: true, dataset: { files: [] } } }, rejected).status, "fail");
  assert.equal(checkUnauthorizedReplay({ ...rejected, cacheControl: "public, max-age=60" }, rejected).status, "fail");
  assert.equal(checkUnauthorizedReplay({ ...rejected, hasPaymentRequired: true }, rejected).status, "fail");
  assert.equal(checkUnauthorizedReplay(rejected, { ...rejected, status: 402 }).status, "fail");
});

test("#685 authorized redelivery: valid token returns 200 replayed=true, same tx, same files, no-store", () => {
  const tx = "0x" + "cd".repeat(32);
  const first = { status: 200, body: { dataset: { files: [{ sha256: "abc" }] }, payment: { settlement_reference: tx } } };
  const okReplay = {
    status: 200,
    body: { dataset: { files: [{ sha256: "abc" }] }, payment: { replayed: true, settlement_reference: tx } },
    settlement: { transaction: tx },
    cacheControl: "private, no-store",
  };
  assert.equal(checkReplay(first, okReplay, tx).status, "pass");
  assert.equal(checkReplay(first, { ...okReplay, cacheControl: "" }, tx).status, "fail");
  assert.equal(checkReplay(first, { ...okReplay, status: 403 }, tx).status, "fail");
});

test("#685 checkLedger verifies unauthenticated 403 no-store and authenticated 200 settled row", async () => {
  const tx = "0x" + "ef".repeat(32);
  const tok = "cdm_rdl_" + "9".repeat(64);
  const hash = "sha256:" + "1".repeat(64);
  const mockFetch = async (_url, init = {}) => {
    const hdr = init?.headers?.["X-CDM-Redelivery-Token"];
    if (!hdr) {
      return new Response(JSON.stringify({ ok: false, error: "redelivery_authorization_required" }), {
        status: 403,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    }
    if (hdr === tok) {
      return new Response(JSON.stringify({ status: "settled", transaction: tx, amount_atomic: "50000", network: "eip155:8453" }), {
        status: 200,
        headers: { "content-type": "application/json", "cache-control": "private, no-store" },
      });
    }
    return new Response(JSON.stringify({ ok: false, error: "redelivery_authorization_required" }), {
      status: 403,
      headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
  };

  const passRow = await checkLedger(hash, tx, tok, { fetchImpl: mockFetch });
  assert.equal(passRow.status, "pass");
  assert.ok(!passRow.detail.includes(tok));

  const missingTokRow = await checkLedger(hash, tx, null, { fetchImpl: mockFetch });
  assert.equal(missingTokRow.status, "fail");
});

test("#685 unfunded anti-enumeration probes verify uniform 403 no-store on status and receipt endpoints", async () => {
  const okFetch = async () => new Response(JSON.stringify({ ok: false, error: "redelivery_authorization_required" }), {
    status: 403,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
  const rows = await runRedeliveryAuthProbes({ fetchImpl: okFetch });
  assert.equal(rows.length, 3);
  assert.ok(rows.every((r) => r.status === "pass"));

  const oracleFetch = async () => new Response(JSON.stringify({ error: "payment_not_found" }), {
    status: 404,
    headers: { "content-type": "application/json" },
  });
  const badRows = await runRedeliveryAuthProbes({ fetchImpl: oracleFetch });
  assert.ok(badRows.every((r) => r.status === "fail"));
});

test("publishRun reports funded and unfunded runs separately without breaking the hash chain", () => {
  const dir = mkdtempSync(join(tmpdir(), "rig-funding-"));
  const paidRes = { ...fakeResult("2026-12-22T09-00-00Z", "pass"), mode: "paid", funding: "funded" };
  const dryRes = { ...fakeResult("2026-12-23T09-17-00Z", "dry_run_pass"), mode: "dry_run", funding: "unfunded" };
  publishRun(dir, paidRes);
  publishRun(dir, dryRes);
  const log = readLog(dir);
  assert.equal(verifyChain(log.runs).ok, true);
  assert.deepEqual(log.counts, { total: 2, funded: 1, unfunded: 1, by_mode: { paid: 1, dry_run: 1, test_mode: 0 } });
  assert.equal(log.latest_funded_run_id, "2026-12-22T09-00-00Z");
  assert.equal(log.latest_unfunded_run_id, "2026-12-23T09-17-00Z");
  const latestFunded = JSON.parse(readFileSync(join(dir, "latest-funded.json"), "utf8"));
  const latestUnfunded = JSON.parse(readFileSync(join(dir, "latest-unfunded.json"), "utf8"));
  assert.equal(latestFunded.run_id, "2026-12-22T09-00-00Z");
  assert.equal(latestUnfunded.run_id, "2026-12-23T09-17-00Z");
  const csv = toCsv(log.runs);
  assert.ok(csv.split("\n")[0].endsWith(",funding"));
  assert.ok(csv.includes(",unfunded"));
  assert.ok(csv.includes(",funded"));
  assert.equal(summarizeRuns(log.runs).counts.funded, 1);
});

import { validateHeldPreview } from "../lib/challenge.mjs";

test("a held preview passes only on 503 preview_on_hold with no payment terms", () => {
  const held = {
    status: 503,
    body: { ok: false, error: "preview_on_hold", message: "This dataset preview is on hold and is not for sale." },
    fromHeader: null,
    paymentRequired: null,
    paymentRequiredHeader: false,
  };
  const row = validateHeldPreview(held, "synthetic-call-leads-dataset-v1");
  assert.equal(row.status, "pass");
  assert.match(row.detail, /no payment terms/);
});

test("a 402 from a held preview is a failure, even without parsed terms", () => {
  const sold = { status: 402, body: { error: "payment_required" }, fromHeader: null, paymentRequired: null, paymentRequiredHeader: false };
  const row = validateHeldPreview(sold, "synthetic-login-risk-dataset-v1");
  assert.equal(row.status, "fail");
  assert.match(row.detail, /HTTP 402/);
});

test("a held preview that still carries payment terms fails", () => {
  const withHeader = {
    status: 503,
    body: { ok: false, error: "preview_on_hold" },
    fromHeader: null,
    paymentRequired: null,
    paymentRequiredHeader: true,
  };
  assert.equal(validateHeldPreview(withHeader, "synthetic-sports-predictions-dataset-v1").status, "fail");
  const withBody = {
    status: 503,
    body: { ok: false, error: "preview_on_hold", x402: { accepts: [{ amount: "50000" }] } },
    paymentRequired: { accepts: [{ amount: "50000" }] },
    paymentRequiredHeader: false,
  };
  assert.equal(validateHeldPreview(withBody, "synthetic-sports-predictions-dataset-v1").status, "fail");
});

test("a 503 that is not preview_on_hold fails the hold check", () => {
  const other = { status: 503, body: { error: "unavailable" }, paymentRequired: null, paymentRequiredHeader: false };
  assert.equal(validateHeldPreview(other, "synthetic-call-leads-dataset-v1").status, "fail");
});
