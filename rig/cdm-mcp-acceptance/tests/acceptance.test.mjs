// Local unit tests for the published cdm-mcp acceptance harness. No network payments, no real keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, existsSync, cpSync, readdirSync, symlinkSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes, createHash, generateKeyPairSync, sign } from "node:crypto";
import { recoverTypedDataAddress } from "viem";
import { createSignerCore, startSignerServer, validateQuote, SignerRefusal } from "../isolated-signer.mjs";
import { sanitize, assertSanitized, txRef } from "../sanitize.mjs";
import { requireYamaPtraceScope, buildHarnessEnv, buildSignerEnv } from "../launch-acceptance.mjs";
import { connectIsolatedSigner, signerRequest, inspectPublishedInstall, loadPublished, checkModifiedCustody, PINS, EXPECTED_SHA1, EXPECTED_INTEGRITY } from "../run-published-cdm-mcp-acceptance.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const repo = join(root, "..", "..");
const TEST_KEY = "0x" + "11".repeat(32); // well-known throwaway test key, never funded
const hex = (n) => randomBytes(n).toString("hex");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Test helper: start isolated-signer.mjs directly (as the launcher does), optionally holding a key. */
async function startSignerDirect({ key } = {}) {
  const { mkdtempSync: mk } = await import("node:fs");
  const dir = mk(join(tmpdir(), "cdm-signer-test-"));
  const socketPath = join(dir, "s.sock");
  const token = hex(32);
  const env = { PATH: process.env.PATH, CDM_SIGNER_SOCKET: socketPath, CDM_SIGNER_TOKEN: token, CDM_DIRECT_PAYTO: PINS.direct, CDM_STRIPE_PAYTO: PINS.stripe };
  const child = spawn(process.execPath, [join(root, "isolated-signer.mjs"), ...(key ? ["--key-stdin"] : [])], { env, stdio: [key ? "pipe" : "ignore", "ignore", "pipe"] });
  if (key) { child.stdin.on("error", () => {}); child.stdin.write(key + "\n"); child.stdin.end(); }
  let stderr = ""; child.stderr.on("data", (c) => { stderr += c.toString(); });
  const exited = new Promise((r) => child.once("exit", r));
  for (let i = 0; i < 100 && !existsSync(socketPath) && child.exitCode === null; i++) await sleep(50);
  const socketMode = existsSync(socketPath) ? statSync(socketPath).mode & 0o777 : null;
  return { child, dir, socketPath, token, socketMode, exited, stderr: () => stderr,
    call: (m) => signerRequest(socketPath, { token, ...m }),
    stop: async () => { child.kill("SIGTERM"); await exited; } };
}

/** Run launch-acceptance.mjs and return exit status plus combined output. */
function launch(extraEnv = {}, args = []) {
  return spawnSync(process.execPath, [join(root, "launch-acceptance.mjs"), ...args], { encoding: "utf8", timeout: 120_000,
    env: { PATH: process.env.PATH, HOME: process.env.HOME ?? tmpdir(), ...extraEnv } });
}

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

test("isolated signer child: socket is 0600, bearer token required, refuses to unlink non-socket paths", async () => {
  const signer = await startSignerDirect({ key: TEST_KEY });
  try {
    assert.equal(signer.socketMode, 0o600);
    const noTok = await signerRequest(signer.socketPath, { op: "status" });
    assert.deepEqual(noTok, { ok: false, code: "unauthorized" });
    const badTok = await signerRequest(signer.socketPath, { token: "x".repeat(64), op: "sign", quote: quote("direct") });
    assert.equal(badTok.code, "unauthorized");
    const st = await signer.call({ op: "status" });
    assert.equal(st.has_key, true);
    assert.equal(st.usage.signatures, 0);
    assert.equal(JSON.stringify(st).includes("11".repeat(32)), false);
    if (existsSync("/proc/" + signer.child.pid + "/environ")) {
      // The signer deletes the key from its own process.env after loading it; the child was started with it.
      assert.equal(typeof signer.child.pid, "number");
    }
    assert.equal((await signer.call({ op: "sign", quote: quote("direct") })).ok, true);
    assert.equal((await signer.call({ op: "sign", quote: quote("stripe") })).ok, true);
    assert.equal((await signer.call({ op: "sign", quote: quote("direct") })).ok, false);
  } finally { await signer.stop(); }

  // H5: an existing regular file or symlink at the socket path is never unlinked.
  for (const kind of ["file", "symlink"]) {
    const dir = mkdtempSync(join(tmpdir(), "cdm-h5-"));
    const target = join(dir, "target.txt");
    writeFileSync(target, "keep me");
    const socketPath = join(dir, "s.sock");
    if (kind === "file") writeFileSync(socketPath, "not a socket");
    else symlinkSync(target, socketPath);
    const child = spawnSync(process.execPath, [join(root, "isolated-signer.mjs")], { encoding: "utf8", timeout: 10_000,
      env: { PATH: process.env.PATH, CDM_SIGNER_SOCKET: socketPath, CDM_SIGNER_TOKEN: hex(32) } });
    assert.notEqual(child.status, 0, kind);
    assert.equal(existsSync(socketPath) || kind === "symlink", true, kind + " removed");
    if (kind === "file") assert.equal(readFileSync(socketPath, "utf8"), "not a socket");
    assert.equal(readFileSync(target, "utf8"), "keep me");
  }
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
  assert.match(installBlock, /sha512-PNHbY4ZS8XMC6qDsozeJVMbZwcDAIRAXugqyTbEAet5yCm0pw4Gxl6awpWBTn0sruOmSoMiyaBpusTB0Vnr3GQ==/);
  assert.match(installBlock, /npm install --ignore-scripts/);
  assert.match(installBlock, /RUNNER_TEMP/);
  assert.match(wf, /RIG_PAYER_PRIVATE_KEY: \$\{\{ \(inputs\.mode == 'pay' && inputs\.authorize_funded_run == true\) && secrets\.RIG_PAYER_PRIVATE_KEY \|\| '' \}\}/);
  assert.match(wf, /cdm-mcp-published-acceptance-summary\.json/);
});

test("harness source keeps the key out of the MCP process and sets both caps", () => {
  const src = readFileSync(join(root, "run-published-cdm-mcp-acceptance.mjs"), "utf8");
  // B1: the harness never reads the payer key at all; only the launcher and the isolated signer do.
  assert.equal(/process\.env\.RIG_PAYER_PRIVATE_KEY|env\.RIG_PAYER_PRIVATE_KEY/.test(src), false);
  const launcher = readFileSync(join(root, "launch-acceptance.mjs"), "utf8");
  for (const m of launcher.matchAll(/^import .* from "([^"]+)";/gm)) assert.ok(m[1].startsWith("node:") || m[1] === "./sanitize.mjs", "launcher import not built-in: " + m[1]);
  assert.equal(launcher.includes("@certifieddata/cdm-mcp/"), false);
  assert.match(launcher, /harnessEnv/);
  assert.match(src, /maxSessionMicroUsd: CAP_MICRO_USD/);
  assert.match(src, /maxSessionAttempts: MAX_SESSION_ATTEMPTS/);
  assert.equal(/retry|retries/i.test(src.replace(/\/\/.*$/gm, "").replace(/never retr[a-z]*|no automatic retr[a-z]*/gi, "")), false);
  const signer = readFileSync(join(root, "isolated-signer.mjs"), "utf8");
  assert.match(signer, /CAP_MICRO_USD = 20_000/);
  assert.match(signer, /MAX_SIGNATURES = 2/);
});

// Dry run end to end against the live endpoint, using the published package if it is installed locally.
const publishedDir = process.env.CDM_ACCEPTANCE_INSTALL_DIR || process.env.CDM_MCP_PUBLISHED_DIR || "/tmp/cdm-pub/clean";
test("dry run through launch-acceptance.mjs signs nothing and writes a sanitized summary", { skip: !existsSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp/package.json")) }, () => {
  const results = mkdtempSync(join(tmpdir(), "cdm-acc-test-"));
  const r = launch({ CDM_ACCEPTANCE_MODE: "dry_run", CDM_ACCEPTANCE_INSTALL_DIR: publishedDir, CDM_ACCEPTANCE_SUMMARY_OUT: results });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const text = readFileSync(join(results, "cdm-mcp-published-acceptance-summary.json"), "utf8");
  const s = JSON.parse(text);
  assert.equal(s.mode, "dry_run");
  assert.equal(s.overall, "pass");
  assert.equal(s.signer_requests.signer_sign_requests, 0);
  assert.equal(s.tools.includes("cdm_issue_evidence"), false);
  assertSanitized(text);
  assert.deepEqual(readdirSync(results), ["cdm-mcp-published-acceptance-summary.json"]);
});

test("launcher refuses dry_run when RIG_PAYER_PRIVATE_KEY is set, without echoing it", { skip: !existsSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp/package.json")) }, () => {
  const results = mkdtempSync(join(tmpdir(), "cdm-acc-refuse-"));
  const r = launch({ CDM_ACCEPTANCE_MODE: "dry_run", CDM_ACCEPTANCE_INSTALL_DIR: publishedDir, CDM_ACCEPTANCE_SUMMARY_OUT: results, RIG_PAYER_PRIVATE_KEY: TEST_KEY });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /refusing: RIG_PAYER_PRIVATE_KEY is set in dry_run/);
  assert.equal((r.stdout + r.stderr).includes(TEST_KEY.slice(2)), false);
  assert.equal(existsSync(join(results, "cdm-mcp-published-acceptance-summary.json")), false);
});

const yamaScope = (() => { try { return Number.parseInt(readFileSync("/proc/sys/kernel/yama/ptrace_scope", "utf8").trim(), 10); } catch { return null; } })();
const payAllowedHere = process.platform !== "linux" || (Number.isInteger(yamaScope) && yamaScope >= 1);
test("B1: the real harness process never has the dummy payer key in /proc/<pid>/environ or process.env (via launcher)", { skip: !existsSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp/package.json")) || !existsSync("/proc/self/environ") }, async () => {
  const hold = join(mkdtempSync(join(tmpdir(), "cdm-hold-")), "hold");
  const results = mkdtempSync(join(tmpdir(), "cdm-acc-proc-"));
  // Where pay mode is permitted (ptrace_scope >= 1) the launcher gets the dummy key; otherwise run dry_run,
  // which exercises the same launcher -> harness clean-env boundary. The harness is paused at startup.
  const modeEnv = payAllowedHere ? { CDM_ACCEPTANCE_MODE: "pay", RIG_PAYER_PRIVATE_KEY: TEST_KEY } : { CDM_ACCEPTANCE_MODE: "dry_run" };
  const child = spawn(process.execPath, [join(root, "launch-acceptance.mjs")], { stdio: ["ignore", "pipe", "pipe"],
    env: { PATH: process.env.PATH, HOME: process.env.HOME ?? tmpdir(), CDM_ACCEPTANCE_INSTALL_DIR: publishedDir,
      CDM_ACCEPTANCE_SUMMARY_OUT: results, CDM_ACCEPTANCE_TEST_HOLD_FILE: hold, ...modeEnv } });
  let out = ""; child.stdout.on("data", (c) => { out += c; }); child.stderr.on("data", (c) => { out += c; });
  const exited = new Promise((r) => child.once("exit", r));
  try {
    for (let i = 0; i < 200 && !existsSync(hold + ".ready"); i++) await sleep(50);
    assert.equal(existsSync(hold + ".ready"), true, "harness did not start: " + out);
    const pid = readFileSync(hold + ".ready", "utf8").trim();
    assert.match(pid, /^\d+$/);
    assert.notEqual(Number(pid), child.pid);
    const environ = readFileSync("/proc/" + pid + "/environ", "utf8");
    const cmdline = readFileSync("/proc/" + pid + "/cmdline", "utf8");
    assert.match(cmdline, /run-published-cdm-mcp-acceptance\.mjs/, "pid is the harness process");
    const raw = TEST_KEY.slice(2);
    assert.equal(environ.includes(raw), false, "dummy key present in harness /proc/<pid>/environ");
    assert.equal(environ.includes(raw.toUpperCase()), false);
    assert.equal(environ.split("\0").some((e) => e.startsWith("RIG_PAYER_PRIVATE_KEY=")), false, "RIG_PAYER_PRIVATE_KEY present in harness environ");
    // launcher itself and the signer: the launcher was given the key; confirm the harness env is an explicit allowlist.
    const names = environ.split("\0").filter(Boolean).map((e) => e.split("=")[0]).sort();
    const allowed = new Set(["PATH", "HOME", "TMPDIR", "GITHUB_ACTIONS", "BASE_RPC_URL", "CDM_ACCEPTANCE_MODE", "CDM_ACCEPTANCE_INSTALL_DIR",
      "CDM_ACCEPTANCE_SOCKET_PATH", "CDM_ACCEPTANCE_TOKEN_FILE", "CDM_ACCEPTANCE_SUMMARY_OUT", "CDM_ACCEPTANCE_TEST_HOLD_FILE", "CDM_ACCEPTANCE_TEST_THROW"]);
    for (const n of names) assert.equal(allowed.has(n), true, "unexpected harness env var " + n);
  } finally {
    writeFileSync(hold + ".go", "go");
    child.kill("SIGTERM");
    await exited;
  }
  assert.equal(out.includes(TEST_KEY.slice(2)), false);
});

test("B1: an error thrown during a check that contains a dummy key and bearer token is redacted in stdout and in the JSON summary", { skip: !existsSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp/package.json")) }, () => {
  const results = mkdtempSync(join(tmpdir(), "cdm-acc-leak-"));
  const dummyKey = "0x" + "ab".repeat(32);
  const dummyToken = "c0ffee" + "d".repeat(58);
  const r = launch({ CDM_ACCEPTANCE_MODE: "dry_run", CDM_ACCEPTANCE_INSTALL_DIR: publishedDir, CDM_ACCEPTANCE_SUMMARY_OUT: results,
    CDM_ACCEPTANCE_TEST_THROW: "key=" + dummyKey + " upper=0X" + "AB".repeat(32) + " token=Bearer " + dummyToken + " split=" + "ab".repeat(16) + " " + "ab".repeat(16) });
  assert.notEqual(r.status, 0);
  const combined = r.stdout + r.stderr;
  assert.match(combined, /run\.error/);
  for (const leak of ["ab".repeat(32), "AB".repeat(32), dummyToken, "ab".repeat(16) + " " + "ab".repeat(16)]) assert.equal(combined.includes(leak), false, "stdout leak: " + leak.slice(0, 12));
  const text = readFileSync(join(results, "cdm-mcp-published-acceptance-summary.json"), "utf8");
  for (const leak of ["ab".repeat(32), "AB".repeat(32), dummyToken]) assert.equal(text.includes(leak), false, "summary leak");
  assert.equal(JSON.parse(text).overall, "fail");
});

test("published install inspection rejects a different version", { skip: !existsSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp/package.json")) }, () => {
  const info = inspectPublishedInstall(publishedDir);
  assert.equal(info.version, "0.2.0");
  const tmp = mkdtempSync(join(tmpdir(), "cdm-ver-"));
  mkdirSync(join(tmp, "node_modules/@certifieddata"), { recursive: true });
  cpSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp"), join(tmp, "node_modules/@certifieddata/cdm-mcp"), { recursive: true });
  const p = join(tmp, "node_modules/@certifieddata/cdm-mcp/package.json");
  writeFileSync(p, JSON.stringify({ ...JSON.parse(readFileSync(p, "utf8")), version: "0.3.0" }));
  assert.throws(() => inspectPublishedInstall(tmp), /published_package_version_mismatch/);
});

test("B1-residual: isolated signer reads the key from stdin; /proc/<signer_pid>/environ has no dummy key or RIG_PAYER_PRIVATE_KEY", { skip: !existsSync("/proc/self/environ") }, async () => {
  const signer = await startSignerDirect({ key: TEST_KEY });
  try {
    assert.equal(signer.socketMode, 0o600);
    const st = await signer.call({ op: "status" });
    assert.equal(st.has_key, true, "signer loaded the key from stdin: " + signer.stderr());
    const environ = readFileSync("/proc/" + signer.child.pid + "/environ", "utf8");
    const raw = TEST_KEY.slice(2);
    assert.equal(environ.includes(raw), false);
    assert.equal(environ.includes(raw.toUpperCase()), false);
    assert.equal(environ.split("\0").some((e) => e.startsWith("RIG_PAYER_PRIVATE_KEY")), false);
  } finally { await signer.stop(); }
  // The signer refuses a key placed in its environment.
  const dir = mkdtempSync(join(tmpdir(), "cdm-envkey-"));
  const refused = spawnSync(process.execPath, [join(root, "isolated-signer.mjs")], { encoding: "utf8", timeout: 10_000,
    env: { PATH: process.env.PATH, CDM_SIGNER_SOCKET: join(dir, "s.sock"), CDM_SIGNER_TOKEN: hex(32), RIG_PAYER_PRIVATE_KEY: TEST_KEY } });
  assert.notEqual(refused.status, 0);
  assert.equal(existsSync(join(dir, "s.sock")), false);
});

test("B1-residual: requireYamaPtraceScope fails closed unless the value is an integer >= 1", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdm-yama-"));
  const f = (name, content) => { const p = join(dir, name); writeFileSync(p, content); return p; };
  assert.throws(() => requireYamaPtraceScope(f("zero", "0\n")), /ptrace_scope_too_low/);
  assert.equal(requireYamaPtraceScope(f("one", "1\n")), 1);
  assert.equal(requireYamaPtraceScope(f("two", "2\n")), 2);
  assert.throws(() => requireYamaPtraceScope(join(dir, "missing")), /ptrace_scope_unavailable/);
  for (const g of ["garbage", "", "-1", "1.5", "1a"]) assert.throws(() => requireYamaPtraceScope(f("g" + g.length + g.charCodeAt(0), g)), /ptrace_scope_invalid|ptrace_scope_too_low/, g);
});

test("B1-residual: launcher pay mode fails closed when ptrace_scope < 1 or unavailable (live on this Linux host)", { skip: process.platform !== "linux" || payAllowedHere || !existsSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp/package.json")) }, () => {
  const results = mkdtempSync(join(tmpdir(), "cdm-ptrace-"));
  const before = new Set(readdirSync(tmpdir()).filter((n) => n.startsWith("cdm-accept-")));
  const r = launch({ CDM_ACCEPTANCE_MODE: "pay", CDM_ACCEPTANCE_INSTALL_DIR: publishedDir, CDM_ACCEPTANCE_SUMMARY_OUT: results, RIG_PAYER_PRIVATE_KEY: TEST_KEY });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /refusing pay mode: kernel\.yama\.ptrace_scope must be >= 1/);
  assert.equal((r.stdout + r.stderr).includes(TEST_KEY.slice(2)), false);
  assert.equal(existsSync(join(results, "cdm-mcp-published-acceptance-summary.json")), false);
  const after = readdirSync(tmpdir()).filter((n) => n.startsWith("cdm-accept-") && !before.has(n));
  assert.deepEqual(after, [], "no signer temp dir created");
});

test("B1-residual: clean env builders never include the payer key, and the launcher has no ptrace bypass", () => {
  const source = { PATH: "/usr/bin", HOME: "/home/x", RIG_PAYER_PRIVATE_KEY: TEST_KEY, CDM_ACCEPTANCE_TEST_HOLD_FILE: "/tmp/h" };
  const h = buildHarnessEnv({ mode: "pay", installDir: "/tmp/i", socketPath: "/tmp/s", tokenFile: "/tmp/t", summaryDir: "/tmp/o", source });
  const g = buildSignerEnv({ socketPath: "/tmp/s", token: "t".repeat(64), source });
  for (const env of [h, g]) {
    assert.equal("RIG_PAYER_PRIVATE_KEY" in env, false);
    assert.equal(JSON.stringify(env).includes(TEST_KEY.slice(2)), false);
  }
  const launcher = readFileSync(join(root, "launch-acceptance.mjs"), "utf8");
  assert.equal(/signerEnv\.RIG_PAYER_PRIVATE_KEY\s*=/.test(launcher), false);
  assert.match(launcher, /signer\.stdin\.write\(key \+ "\\n"\)/);
  assert.match(launcher, /requireYamaPtraceScope\(\)/);
  assert.equal(/PTRACE_(BYPASS|SKIP)|SKIP_PTRACE|ALLOW_PTRACE/.test(launcher), false);
});

test("B1-residual: launcher survives a closed stdout pipe and cleans up the signer temp dir", { skip: !existsSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp/package.json")) }, async () => {
  const results = mkdtempSync(join(tmpdir(), "cdm-epipe-"));
  const before = new Set(readdirSync(tmpdir()).filter((n) => n.startsWith("cdm-accept-")));
  const child = spawn(process.execPath, [join(root, "launch-acceptance.mjs")], { stdio: ["ignore", "pipe", "pipe"],
    env: { PATH: process.env.PATH, HOME: process.env.HOME ?? tmpdir(), GITHUB_ACTIONS: "true", CDM_ACCEPTANCE_MODE: "dry_run",
      CDM_ACCEPTANCE_INSTALL_DIR: publishedDir, CDM_ACCEPTANCE_SUMMARY_OUT: results } });
  child.stdout.destroy(); // close the read end immediately so writes get EPIPE
  let err = ""; child.stderr.on("data", (c) => { err += c; });
  const code = await new Promise((r) => child.once("exit", r));
  assert.equal(code, 0, err);
  assert.equal(/EPIPE/.test(err), false, err);
  await sleep(200);
  const after = readdirSync(tmpdir()).filter((n) => n.startsWith("cdm-accept-") && !before.has(n));
  assert.deepEqual(after, [], "signer temp dir left behind");
});


test("published package: modified custody, patch commitment, digest binding and authorization without network or payment", {
  skip: !existsSync(join(publishedDir, "node_modules/@certifieddata/cdm-mcp/package.json"))
}, async () => {
  // Test-only synthetic issuer, never published or added to production trust. No wallet or payment credentials.
  const issuer = generateKeyPairSync("ed25519");
  const keyId = "local-modified-custody-test";
  const origin = "https://certifieddata.io";
  const originalBytes = Buffer.from("local-only acceptance artifact", "utf8");
  const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
  const keys = { schema: "signing-keys.v1", issuer_url: origin, keys: [{ key_id: keyId, products: ["portable_evidence"],
    algorithm: "Ed25519", public_key_pem: issuer.publicKey.export({ type: "spki", format: "pem" }) }], revoked: [], retired: [] };
  const payload = { schema_version: "certifieddata.portable_evidence.v1", spec_url: origin + "/spec/evidence/v1/README.md",
    record_id: hash(randomBytes(32)), issuer_origin: origin, keys_url: origin + "/.well-known/signing-keys.json", key_id: keyId,
    observed_at: new Date().toISOString(), kind: "executed_task", subject_sha256: hash(originalBytes), parent_record_sha256s: [], assertion: "submitted_digest" };
  const canonical = JSON.stringify(payload, Object.keys(payload).sort());
  const evidence = { payload, canonical_payload: canonical, record_sha256: hash(canonical),
    signature: sign(null, Buffer.from(canonical), issuer.privateKey).toString("base64"), signature_alg: "Ed25519" };
  const pub = await loadPublished(inspectPublishedInstall(publishedDir).pkgDir);
  let fetches = 0;
  const server = pub.server.createServer({ pins: { ...PINS }, keys, fetchImpl: async () => { fetches++; throw new Error("unexpected_network"); } });
  const client = new pub.Client({ name: "modified-custody-offline-test", version: "1.0.0" });
  const [ta, tb] = pub.InMemoryTransport.createLinkedPair();
  try {
    await Promise.all([server.connect(ta), client.connect(tb)]);
    assert.equal((await client.listTools()).tools.some(t => t.name === "cdm_issue_evidence"), false);
    const call = async (name, args) => {
      const r = await client.callTool({ name, arguments: args });
      return { isError: r.isError === true, json: JSON.parse(r.content[0].text) };
    };
    assert.deepEqual(await checkModifiedCustody({ custody: pub.custody, keys, call, evidence, originalBytes }), {
      lineage: true, patch_commitment: true, digest_binding: true, unauthorized_rejected: true
    });
    assert.equal(fetches, 0);
  } finally {
    await client.close();
    await server.close();
  }
});
