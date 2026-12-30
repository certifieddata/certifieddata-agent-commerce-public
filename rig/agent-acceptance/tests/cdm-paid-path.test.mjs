// Offline test of the paid path of cdm-run.mjs, through redelivery.
// NO FUNDS, NO NETWORK, NO REAL KEY: an ephemeral local account signs, and every fetch is faked
// by tests/fixtures/cdm-paid-path-fetch.mjs, which refuses any request it does not fake.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { CDM_DATASET_BYTES, cdmDatasetDigest } from "../lib/cdm.mjs";

const rigDir = fileURLToPath(new URL("..", import.meta.url));
const fake = pathToFileURL(join(rigDir, "tests/fixtures/cdm-paid-path-fetch.mjs")).href;
const DIRECT_PAYTO = "0x1111111111111111111111111111111111111111";
const STRIPE_PAYTO = "0x2222222222222222222222222222222222222222";

function runLeg({ stripe = false, products, scenario = "ok" } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "cdm-paid-"));
  const log = join(dir, "fake.log");
  const key = generatePrivateKey();
  const env = {
    PATH: process.env.PATH,
    RESULTS_DIR: dir,
    RIG_MODE: "pay",
    RIG_FUNDED_AUTHORIZED: "true",
    RIG_PAYER_PRIVATE_KEY: key,
    RIG_EXPECTED_PAYTO: DIRECT_PAYTO,
    RIG_CDM_STRIPE_EXPECTED_PAYTO: STRIPE_PAYTO,
    RIG_CDM_STRIPE_PRICE_CENTS: "1",
    RIG_CDM_ORIGIN: "https://cdm.fake.test",
    BASE_RPC_URL: "https://rpc.fake.test",
    FAKE_LOG: log,
    FAKE_SCENARIO: scenario,
    FAKE_DATASET_B64: CDM_DATASET_BYTES.toString("base64"),
    FAKE_DATASET_SHA: cdmDatasetDigest(),
    ...(products ? { RIG_CDM_PRODUCTS: products } : {}),
  };
  const res = spawnSync(process.execPath, ["--import", fake, "cdm-run.mjs", ...(stripe ? ["--stripe"] : [])], { cwd: rigDir, env, encoding: "utf8", timeout: 120000 });
  const lines = existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").filter(Boolean) : [];
  const runsDir = join(dir, "runs");
  const results = existsSync(runsDir) ? readdirSync(runsDir).map((d) => JSON.parse(readFileSync(join(runsDir, d, "result.json"), "utf8"))) : [];
  return { res, lines, results, payer: privateKeyToAccount(key).address };
}
const paid = (lines) => lines.filter((l) => l.startsWith("PAID ")).map((l) => l.split(" ")[1]);
const status = (r, id) => r.checks.find((c) => c.id === id)?.status;

for (const stripe of [false, true]) {
  const rail = stripe ? "stripe" : "direct";
  test("paid path (" + rail + "): three products settle, deliver, redeliver, one payment each", () => {
    const { res, lines, results } = runLeg({ stripe });
    assert.doesNotMatch(res.stderr + res.stdout, /is not defined/);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    assert.deepEqual(paid(lines), [rail + "/notarize", rail + "/attest", rail + "/dataset"]);
    assert.equal(lines.filter((l) => l.startsWith("REDELIVER ")).length, 3);
    assert.equal(lines.filter((l) => l.startsWith("REPLAY-DENIED ")).length, 6);
    assert.ok(!lines.some((l) => l.startsWith("BLOCKED ")), "no outside network");
    assert.equal(results.length, 3);
    for (const r of results) {
      assert.equal(status(r, "cdm.payment.settled"), "pass", r.run_id);
      assert.equal(status(r, "cdm.onchain.transfer"), "pass", r.run_id);
      assert.equal(status(r, "cdm.payment.replay_unauthorized"), "pass", r.run_id);
      assert.equal(status(r, "cdm.payment.replay"), "pass", r.run_id);
      assert.equal(status(r, "cdm.onchain.no_second_charge"), "pass", r.run_id);
      assert.equal(status(r, "cdm.client.limits"), "pass", r.run_id);
      assert.match(r.summary.tx_hash ?? "", /^0x[0-9a-f]{64}$/);
    }
  });
}

test("cdm_products=remaining buys only attest and dataset on each rail", () => {
  for (const stripe of [false, true]) {
    const rail = stripe ? "stripe" : "direct";
    const { res, lines, results } = runLeg({ stripe, products: "remaining" });
    assert.equal(res.status, 0, res.stdout + res.stderr);
    assert.deepEqual(paid(lines), [rail + "/attest", rail + "/dataset"]);
    assert.equal(results.length, 2);
  }
});

test("cdm_products=evidence still buys only evidence", () => {
  const { lines } = runLeg({ products: "evidence" });
  assert.deepEqual(paid(lines), ["direct/evidence"]);
});

test("a crash during redelivery still records the settled purchase and continues", () => {
  const { res, lines, results } = runLeg({ scenario: "crash" });
  assert.equal(res.status, 1);
  assert.deepEqual(paid(lines), ["direct/notarize", "direct/attest", "direct/dataset"]);
  assert.equal(results.length, 3, "every product, including the crashed one, is recorded");
  const attest = results.find((r) => r.run_id.includes("-attest"));
  assert.ok(attest, "attest result recorded");
  assert.equal(attest.summary.overall, "fail");
  assert.match(attest.summary.tx_hash ?? "", /^0x[0-9a-f]{64}$/);
  assert.equal(status(attest, "cdm.payment.settled"), "pass");
  assert.equal(status(attest, "cdm.run.error"), "fail");
});
