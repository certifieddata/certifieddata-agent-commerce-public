// Local unit tests for the published cdm-mcp acceptance harness. No network payments, no real keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, existsSync, cpSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { recoverTypedDataAddress } from "viem";
import { createSignerCore, startSignerServer, validateQuote, SignerRefusal } from "../isolated-signer.mjs";
import { sanitize, assertSanitized, txRef } from "../sanitize.mjs";
import { startIsolatedSigner, signerRequest, inspectPublishedInstall, PINS, EXPECTED_SHA1, EXPECTED_INTEGRITY } from "../run-published-cdm-mcp-acceptance.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const repo = join(root, "..", "..");
const TEST_KEY = "0x" + "11".repeat(32); // well-known throwaway test key, never funded
const hex = (n) => randomBytes(n).toString("hex");

function quote(rail = "direct", over = {}) {
  const url = rail === "direct" ? "https://certifieddata.io/api/cdm/evidence" : "https://certifieddata.io/api/cdm/stripe/evidence";
  return { intent_id: hex(16), rail, method: "POST", url, body: { kind: "executed_task", sha256: hex(32), parent_record_sha256s: [] },
    required: { x402Version: 2, resource: { url, mimeType: "application/json" }, accepts: [{ scheme: "exact", network: "eip155:8453", amount: "10000",
      asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: PINS[rail], maxTimeoutSeconds: 60, extra: { name: "USD Coin", version: "2" } }] },
    price_usd: "0.01", expires_at: Date.now() + 40_000, ...over };
}

test("signer produces a valid EIP-3009 signature recoverable to the payer", async () => {
  const core = createSignerCore({ privateKey: TEST_KEY, pins: PINS });
  const q = quote("direct");
  const r = await core.sign(q);
  assert.equal(r.ok, true);
  const a = r.payload.payload.authorization;
  assert.equal(a.value, "10000");
  assert.equal(a.to.toLowerCase(), PINS.direct);
  const recovered = await recoverTypedDataAddress({
    domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    types: { TransferWithAuthorization: [{ name: "from", type: "address" }, { name: "to", type: "address" }, { name: "value", type: "uint256" },
      { name: "validAfter", type: "uint256" }, { name: "validBefore", type: "uint256" }, { name: "nonce", type: "bytes32" }] },
    primaryType: "TransferWithAuthorization",
    message: { from: a.from, to: a.to, value: 10000n, validAfter: 0n, validBefore: BigInt(a.validBefore), nonce: a.nonce },
    signature: r.payload.payload.signature });
  assert.equal(recovered.toLowerCase(), core.status().payer_address.toLowerCase());
  assert.deepEqual(Object.keys(r.payload).sort(), ["accepted", "payload", "resource", "x402Version"]);
});

test("signer enforces the hard $0.02 / 2 signature aggregate cap across rails, independently", async () => {
  const core = createSignerCore({ privateKey: TEST_KEY, pins: PINS });
  assert.equal((await core.sign(quote("direct"))).ok, true);
  assert.equal((await core.sign(quote("stripe"))).ok, true);
  const third = await core.sign(quote("direct"));
  assert.deepEqual(third, { ok: false, code: "rail_already_purchased" });
  const u = core.status().usage;
  assert.equal(u.signatures, 2);
  assert.equal(u.spent_micro_usd, 20_000);
  assert.equal(u.cap_micro_usd, 20_000);
});

test("signer allows at most one purchase per rail", async () => {
  const core = createSignerCore({ privateKey: TEST_KEY, pins: PINS });
  assert.equal((await core.sign(quote("direct"))).ok, true);
  assert.equal((await core.sign(quote("direct"))).code, "rail_already_purchased");
  assert.equal(core.status().usage.signatures, 1);
});

test("signer rejects duplicate intent_id and duplicate business operation", async () => {
  const core = createSignerCore({ privateKey: TEST_KEY, pins: PINS });
  const q1 = quote("direct");
  assert.equal((await core.sign(q1)).ok, true);
  assert.equal((await core.sign({ ...quote("stripe"), intent_id: q1.intent_id })).code, "duplicate_intent_id");
  assert.equal((await core.sign({ ...quote("direct"), body: q1.body })).code, "duplicate_business_operation");
  assert.equal(core.status().usage.signatures, 1);
});

test("signer fails closed on wrong recipient, wrong amount, wrong network, expiry, missing key", async () => {
  const core = createSignerCore({ privateKey: TEST_KEY, pins: PINS });
  const wrongPayee = quote("direct"); wrongPayee.required.accepts[0].payTo = PINS.stripe;
  assert.equal((await core.sign(wrongPayee)).code, "recipient_pin_mismatch");
  const wrongAmount = quote("direct"); wrongAmount.required.accepts[0].amount = "20000";
  assert.equal((await core.sign(wrongAmount)).code, "challenge_terms_mismatch");
  const wrongNet = quote("stripe"); wrongNet.required.accepts[0].network = "eip155:84532";
  assert.equal((await core.sign(wrongNet)).code, "challenge_terms_mismatch");
  assert.equal((await core.sign(quote("direct", { expires_at: Date.now() - 1 }))).code, "intent_expired");
  assert.equal((await core.sign(quote("direct", { url: "https://evil.example/api" }))).code, "non_canonical_request");
  assert.equal(core.status().usage.signatures, 0);
  const noKey = createSignerCore({ pins: PINS });
  assert.equal((await noKey.sign(quote("direct"))).code, "signer_has_no_key");
  assert.throws(() => createSignerCore({ privateKey: "not-a-key", pins: PINS }), /invalid_payer_key/);
  assert.throws(() => validateQuote(quote("direct"), { direct: "bad" }), SignerRefusal);
});

test("concurrent sign requests cannot exceed the cap", async () => {
  const core = createSignerCore({ privateKey: TEST_KEY, pins: PINS });
  const results = await Promise.all([core.sign(quote("direct")), core.sign(quote("direct")), core.sign(quote("stripe")), core.sign(quote("stripe"))]);
  assert.equal(results.filter((r) => r.ok).length, 2);
  assert.equal(core.status().usage.signatures, 2);
});

test("isolated signer child: socket is 0600, bearer token required, key stays out of the parent", async () => {
  const before = process.env.RIG_PAYER_PRIVATE_KEY;
  const signer = await startIsolatedSigner({ key: TEST_KEY });
  try {
    assert.equal(signer.socketMode, 0o600);
    assert.equal("RIG_PAYER_PRIVATE_KEY" in process.env, before !== undefined);
    const noTok = await signerRequest(signer.socketPath, { op: "status" });
    assert.deepEqual(noTok, { ok: false, code: "unauthorized" });
    const badTok = await signerRequest(signer.socketPath, { token: "x".repeat(64), op: "sign", quote: quote("direct") });
    assert.equal(badTok.code, "unauthorized");
    const st = await signer.call({ op: "status" });
    assert.equal(st.has_key, true);
    assert.equal(st.usage.signatures, 0);
    // the child never echoes key material
    assert.equal(JSON.stringify(st).includes("11".repeat(32)), false);
    // child environment holds the key; parent does not (Linux procfs)
    if (existsSync("/proc/" + signer.child.pid + "/environ")) {
      const childEnv = readFileSync("/proc/" + signer.child.pid + "/environ", "utf8");
      assert.equal(childEnv.includes("RIG_PAYER_PRIVATE_KEY="), true);
      assert.equal(readFileSync("/proc/self/environ", "utf8").includes("RIG_PAYER_PRIVATE_KEY=" + TEST_KEY), false);
    }
    assert.equal((await signer.call({ op: "sign", quote: quote("direct") })).ok, true);
    assert.equal((await signer.call({ op: "sign", quote: quote("stripe") })).ok, true);
    assert.equal((await signer.call({ op: "sign", quote: quote("direct") })).ok, false);
  } finally { await signer.stop(); }
  assert.equal(existsSync(signer.socketPath), false);
});

test("sanitization removes keys, full addresses, bearer tokens and payment authorizations", () => {
  const key = "0x" + "ab".repeat(32);
  const addr = "0xf643f75b1c7cf5ddb2fc673ce9e938072d47be35";
  const sig = "0x" + "cd".repeat(65);
  const blob = Buffer.from(JSON.stringify({ payload: { signature: sig, authorization: { from: addr } }, pad: "x".repeat(60) })).toString("base64");
  const input = { detail: "payer " + addr + " key " + key + " sig " + sig, header: "PAYMENT-SIGNATURE: " + blob, x: "X-PAYMENT=" + blob,
    auth: "Bearer abc123DEF456ghi789jkl", payment_signature: blob, token: "secret-token-value", nested: [{ from: addr, note: blob }] };
  const text = JSON.stringify(sanitize(input, [key]));
  for (const leak of [key, key.slice(2), addr, sig, blob, "abc123DEF456ghi789jkl", "secret-token-value"]) assert.equal(text.includes(leak), false, "leak: " + leak.slice(0, 12));
  assert.equal(text.includes("...be35"), true);
  assertSanitized(text, [key]);
  assert.throws(() => assertSanitized(JSON.stringify({ a: addr })), /full_address_present/);
  assert.throws(() => assertSanitized(JSON.stringify({ a: key })), /hex32_present/);
  // public package digests survive
  const pub = JSON.stringify(sanitize({ i: EXPECTED_INTEGRITY, f: "sha256:" + "a".repeat(64) }));
  assert.equal(pub.includes(EXPECTED_INTEGRITY), true);
  assertSanitized(pub);
  assert.match(txRef("0x" + "12".repeat(32)), /^sha256:[0-9a-f]{16}$/);
});

test("workflow is workflow_dispatch only, dry_run by default, pinned actions, least privilege, sanitized artifact", () => {
  const wf = readFileSync(join(repo, ".github/workflows/cdm-mcp-published-acceptance.yml"), "utf8");
  const onBlock = wf.slice(wf.indexOf("\non:"), wf.indexOf("\npermissions:"));
  assert.match(onBlock, /workflow_dispatch:/);
  for (const trig of ["push:", "pull_request:", "schedule:", "workflow_run:", "repository_dispatch:"]) assert.equal(onBlock.includes(trig), false, trig);
  assert.match(onBlock, /default: dry_run/);
  assert.match(onBlock, /options: \[dry_run, pay\]/);
  assert.match(wf, /if: github\.repository == 'certifieddata\/certifieddata-agent-commerce-public' && github\.ref == 'refs\/heads\/main'/);
  assert.match(wf, /environment: agent-acceptance-rig/);
  assert.match(wf, /^permissions:\n  contents: read$/m);
  assert.equal(/contents: write|id-token: write/.test(wf), false);
  assert.match(wf, /group: cdm-mcp-published-acceptance\n  cancel-in-progress: false/);
  const uses = [...wf.matchAll(/uses: (\S+)/g)].map((m) => m[1]);
  assert.ok(uses.length >= 3);
  for (const u of uses) assert.match(u, /@[0-9a-f]{40}$/, u);
  const rig = readFileSync(join(repo, ".github/workflows/agent-acceptance-rig.yml"), "utf8");
  for (const u of uses) assert.equal(rig.includes(u), true, "SHA not copied from agent-acceptance-rig.yml: " + u);
  // install/integrity step comes before the run step and carries no secrets
  const installIdx = wf.indexOf("Download, integrity-check and install published");
  const runIdx = wf.indexOf("Run published-package acceptance");
  assert.ok(installIdx > 0 && runIdx > installIdx);
  const installBlock = wf.slice(installIdx, wf.indexOf("\n      - name:", installIdx + 10));
  assert.equal(installBlock.includes("secrets."), false);
  assert.match(installBlock, /sha1sum -c -/);
  assert.match(installBlock, new RegExp(EXPECTED_SHA1));
  assert.match(installBlock, /sha512-FhLfdU15vafBZybV8\+auj\/O5k1ByOB6fjrqLpsKHRPFD6QjgoqXcurW\/c5w97B1yczgg80W\+m0GcDOOM16OIfA==/);
  assert.match(installBlock, /npm install --ignore-scripts/);
  assert.match(installBlock, /RUNNER_TEMP/);
  assert.match(wf, /RIG_PAYER_PRIVATE_KEY: \$\{\{ inputs\.mode == 'pay' && secrets\.RIG_PAYER_PRIVATE_KEY \|\| '' \}\}/);
  assert.match(wf, /cdm-mcp-published-acceptance-summary\.json/);
});

test("harness source keeps the key out of the MCP process and sets both caps", () => {
  const src = readFileSync(join(root, "run-published-cdm-mcp-acceptance.mjs"), "utf8");
  const deleteIdx = src.indexOf("delete process.env.RIG_PAYER_PRIVATE_KEY");
  const loadIdx = src.indexOf("await loadPublished(");
  assert.ok(deleteIdx > 0 && loadIdx > deleteIdx);
  assert.match(src, /maxSessionMicroUsd: CAP_MICRO_USD/);
  assert.match(src, /maxSessionAttempts: MAX_SESSION_ATTEMPTS/);
  assert.equal(/retry|retries/i.test(src.replace(/\/\/.*$/gm, "").replace(/never retr[a-z]*|no automatic retr[a-z]*/gi, "")), false);
  const signer = readFileSync(join(root, "isolated-signer.mjs"), "utf8");
  assert.match(signer, /CAP_MICRO_USD = 20_000/);
  assert.match(signer, /MAX_SIGNATURES = 2/);
});

// Dry run end to end against the live endpoint, using the published package if it is installed locally.
const publishedDir = process.env.CDM_MCP_PUBLISHED_DIR || "/tmp/cdm-pub/clean";
test("dry run through the harness signs nothing, removes the key from env, writes a sanitized summary", { skip: !existsSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp/package.json")) }, () => {
  const results = mkdtempSync(join(tmpdir(), "cdm-acc-test-"));
  const r = spawnSync(process.execPath, [join(root, "run-published-cdm-mcp-acceptance.mjs")], { encoding: "utf8", timeout: 90_000,
    env: { PATH: process.env.PATH, CDM_ACCEPTANCE_MODE: "dry_run", CDM_MCP_PUBLISHED_DIR: publishedDir, RESULTS_DIR: results, RIG_PAYER_PRIVATE_KEY: TEST_KEY } });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const text = readFileSync(join(results, "cdm-mcp-published-acceptance-summary.json"), "utf8");
  const s = JSON.parse(text);
  assert.equal(s.mode, "dry_run");
  assert.equal(s.overall, "pass");
  assert.equal(s.signer_requests.signer_sign_requests, 0);
  assert.equal(s.tools.includes("cdm_issue_evidence"), false);
  assert.equal(text.includes(TEST_KEY.slice(2)), false);
  assert.equal((r.stdout + r.stderr).includes(TEST_KEY.slice(2)), false);
  assertSanitized(text, [TEST_KEY]);
  assert.deepEqual(readdirSync(results), ["cdm-mcp-published-acceptance-summary.json"]);
});

test("published install inspection rejects a different version", { skip: !existsSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp/package.json")) }, () => {
  const info = inspectPublishedInstall(publishedDir);
  assert.equal(info.version, "0.1.0");
  const tmp = mkdtempSync(join(tmpdir(), "cdm-ver-"));
  mkdirSync(join(tmp, "node_modules/@certifieddata"), { recursive: true });
  cpSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp"), join(tmp, "node_modules/@certifieddata/cdm-mcp"), { recursive: true });
  const p = join(tmp, "node_modules/@certifieddata/cdm-mcp/package.json");
  writeFileSync(p, JSON.stringify({ ...JSON.parse(readFileSync(p, "utf8")), version: "0.2.0" }));
  assert.throws(() => inspectPublishedInstall(tmp), /published_package_version_mismatch/);
});
