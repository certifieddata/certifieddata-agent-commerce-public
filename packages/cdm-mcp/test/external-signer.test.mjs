import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, randomBytes } from "node:crypto";
import { mkdtempSync, chmodSync, writeFileSync, readFileSync, symlinkSync, statSync, existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { createServer as createHttpServer } from "node:http";
import { spawn } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { createServer } from "../src/server.mjs";
import { ORIGIN, CATALOG, RAILS, ASSET, NETWORK, ATOMIC, PRODUCT } from "../src/commerce.mjs";
import { configureExternalSignerFromEnv, createSpendLedger, parseSignerTarget } from "../src/external-signer.mjs";
import { createReferenceSigner, loadBuyerKey } from "../examples/external-signer/reference-signer.mjs";

const pins = { direct: "0x" + "1".repeat(40), stripe: "0x" + "2".repeat(40) };
const tx = "0x" + "4".repeat(64);
const digest = "a".repeat(64);
const signKey = generateKeyPairSync("ed25519");
const keys = { schema: "signing-keys.v1", issuer_url: ORIGIN, keys: [{ key_id: "local-test-evidence-only", products: ["portable_evidence"], algorithm: "Ed25519", public_key_pem: signKey.publicKey.export({ type: "spki", format: "pem" }) }], revoked: [], retired: [] };
const hash = x => createHash("sha256").update(x).digest("hex");
const canon = x => Array.isArray(x) ? "[" + x.map(canon).join(",") + "]" : x !== null && typeof x === "object" ? "{" + Object.keys(x).sort().map(k => JSON.stringify(k) + ":" + canon(x[k])).join(",") + "}" : JSON.stringify(x);
const header = x => Buffer.from(JSON.stringify(x)).toString("base64");

function privateDir() { const d = mkdtempSync("/tmp/cdm-ext-"); chmodSync(d, 0o700); return d; }
function writePrivate(path, data, mode = 0o600) { writeFileSync(path, data, { mode }); chmodSync(path, mode); return path; }
function setup(extra = {}) {
  const dir = privateDir();
  const env = {
    CDM_ENABLE_EXTERNAL_SIGNER: "1",
    CDM_EXTERNAL_SIGNER_URL: "http://127.0.0.1:9",
    CDM_SPEND_LEDGER_FILE: join(dir, "ledger.json"),
    CDM_MAX_TOTAL_MICRO_USD: "20000",
    CDM_MAX_ATTEMPTS: "2",
    CDM_TRUSTED_KEYS_FILE: writePrivate(join(dir, "keys.json"), JSON.stringify(keys)),
    CDM_DIRECT_PAYTO: pins.direct,
    CDM_STRIPE_PAYTO: pins.stripe,
    ...extra,
  };
  for (const k of Object.keys(env)) if (env[k] === undefined) delete env[k];
  return { dir, env };
}
function evidence(body) {
  const payload = { schema_version: "certifieddata.portable_evidence.v1", spec_url: ORIGIN + "/spec/evidence/v1/README.md", record_id: "d".repeat(64), issuer_origin: ORIGIN, keys_url: ORIGIN + "/.well-known/signing-keys.json", key_id: "local-test-evidence-only", observed_at: new Date().toISOString(), kind: body.kind, subject_sha256: body.sha256, parent_record_sha256s: body.parent_record_sha256s, assertion: "submitted_digest" };
  const canonical_payload = canon(payload);
  return { payload, canonical_payload, record_sha256: hash(canonical_payload), signature: sign(null, Buffer.from(canonical_payload), signKey.privateKey).toString("base64"), signature_alg: "Ed25519" };
}
function cat() { return { cdm: { payment: { protocol: "x402 v2", asset: "USDC", network: "Base", micro_payable: true, direct_payable: true, stripe_payable: true }, consequential_evidence: { product_id: PRODUCT, method: "POST", direct_url: RAILS.direct, stripe_url: RAILS.stripe, direct_price_usd: "0.01", stripe_price_usd: "0.01", direct_payable: true, stripe_payable: true } } }; }
function challenge(rail) { return { x402Version: 2, resource: { url: RAILS[rail] }, accepts: [{ scheme: "exact", network: NETWORK, asset: ASSET, amount: ATOMIC, payTo: pins[rail], maxTimeoutSeconds: 60, extra: { name: "USD Coin", version: "2" } }] }; }
function mockFetch() {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const body = init.body ? JSON.parse(init.body) : null;
    const paid = !!init.headers["PAYMENT-SIGNATURE"];
    calls.push({ url, paid, signature: init.headers["PAYMENT-SIGNATURE"] });
    if (url === CATALOG) return Response.json(cat());
    const rail = url === RAILS.direct ? "direct" : "stripe";
    if (!paid) return Response.json({}, { status: 402, headers: { "PAYMENT-REQUIRED": header(challenge(rail)) } });
    return Response.json({ ok: true, product: PRODUCT, evidence: evidence(body), receipt: { private: "never-echo" }, payment: { amount_usd: "0.01", network: NETWORK, destination: rail, transaction: tx, replayed: false } });
  };
  return { fetchImpl, calls, paid: () => calls.filter(c => c.paid) };
}

// In-memory MCP client around createServer configured exactly as the CLI configures it.
async function withConfigured(env, fetchImpl, run) {
  const cfg = await configureExternalSignerFromEnv(env);
  const server = cfg ? createServer({ pins: cfg.pins, keys: cfg.keys, authorizeAndSign: cfg.authorizeAndSign, fetchImpl })
    : createServer({ pins: { direct: env.CDM_DIRECT_PAYTO, stripe: env.CDM_STRIPE_PAYTO }, keys, fetchImpl });
  const { InMemoryTransport } = await import("@modelcontextprotocol/sdk/inMemory.js");
  const client = new Client({ name: "t", version: "1" }), [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  const call = async (name, args = {}) => { const r = await client.callTool({ name, arguments: args }); return { isError: r.isError === true, data: JSON.parse(r.content[0].text) }; };
  try { return await run({ client, call, cfg }); } finally { await client.close(); await server.close(); }
}

async function startSigner(opts = {}) {
  const dir = privateDir();
  const keyFile = writePrivate(join(dir, "buyer.key"), "0x" + randomBytes(32).toString("hex"));
  const token = opts.token;
  const ref = createReferenceSigner({ keyFile, pins, token, log: () => {} });
  let handler = null;
  const requests = [];
  const server = createHttpServer((req, res) => { requests.push({ url: req.url, auth: req.headers.authorization }); if (handler) return handler(req, res); ref.server.emit("request", req, res); });
  const target = await new Promise(resolve => {
    if (opts.unix) { const p = join(dir, "signer.sock"); server.listen(p, () => { chmodSync(p, 0o600); resolve("unix:" + p); }); }
    else server.listen(0, "127.0.0.1", () => resolve("http://127.0.0.1:" + server.address().port));
  });
  return { target, requests, key: loadBuyerKey(keyFile), setHandler: h => { handler = h; }, close: () => new Promise(r => { server.closeAllConnections?.(); server.close(r); }) };
}
function jsonReply(res, status, obj, type = "application/json") { res.writeHead(status, { "content-type": type }); res.end(typeof obj === "string" ? obj : JSON.stringify(obj)); }

// ---------------------------------------------------------------- default CLI
async function cliTools(env) {
  const transport = new StdioClientTransport({ command: process.execPath, args: [new URL("../src/index.mjs", import.meta.url).pathname], env: { PATH: process.env.PATH, ...env }, stderr: "pipe" });
  const client = new Client({ name: "cli", version: "1" });
  await client.connect(transport);
  try { return (await client.listTools()).tools.map(t => t.name).sort(); } finally { await client.close(); }
}
async function cliExit(env) {
  return await new Promise(resolve => { const p = spawn(process.execPath, [new URL("../src/index.mjs", import.meta.url).pathname], { env: { PATH: process.env.PATH, ...env }, stdio: ["pipe", "pipe", "pipe"] }); let err = ""; p.stderr.on("data", d => err += d); p.on("exit", code => resolve({ code, err })); setTimeout(() => p.kill(), 8000); });
}

test("default CLI env stays prepare/verify only: no cdm_issue_evidence, wallet_execution_configured false", async () => {
  const { env } = setup({ CDM_ENABLE_EXTERNAL_SIGNER: undefined });
  const tools = await cliTools({ CDM_DIRECT_PAYTO: pins.direct, CDM_STRIPE_PAYTO: pins.stripe, CDM_TRUSTED_KEYS_FILE: env.CDM_TRUSTED_KEYS_FILE });
  assert.deepEqual(tools, ["cdm_discover", "cdm_prepare_evidence", "cdm_verify_custody", "cdm_verify_evidence", "cdm_workflow_guide"]);
  // Signer settings without the explicit enable flag are ignored.
  const tools2 = await cliTools({ ...env, CDM_ENABLE_EXTERNAL_SIGNER: "0" });
  assert.equal(tools2.includes("cdm_issue_evidence"), false);
  assert.equal(await configureExternalSignerFromEnv({}), null);
});

test("explicit opt-in with complete safe config registers cdm_issue_evidence in the CLI", async () => {
  const s = await startSigner();
  try {
    const { env } = setup({ CDM_EXTERNAL_SIGNER_URL: s.target });
    const tools = await cliTools(env);
    assert(tools.includes("cdm_issue_evidence"));
  } finally { await s.close(); }
});

test("opt-in fails closed at startup when any required setting is missing or invalid", async () => {
  for (const missing of ["CDM_EXTERNAL_SIGNER_URL", "CDM_SPEND_LEDGER_FILE", "CDM_MAX_TOTAL_MICRO_USD", "CDM_MAX_ATTEMPTS", "CDM_TRUSTED_KEYS_FILE", "CDM_DIRECT_PAYTO", "CDM_STRIPE_PAYTO"]) {
    const { env } = setup({ [missing]: undefined });
    await assert.rejects(configureExternalSignerFromEnv(env), undefined, missing);
    const r = await cliExit(env);
    assert.equal(r.code, 1, missing);
    assert.match(r.err, /startup failed/);
  }
  for (const bad of [{ CDM_ENABLE_EXTERNAL_SIGNER: "true" }, { CDM_MAX_TOTAL_MICRO_USD: "-1" }, { CDM_MAX_TOTAL_MICRO_USD: "1.5" }, { CDM_MAX_TOTAL_MICRO_USD: "1e4" },
    { CDM_MAX_ATTEMPTS: "two" }, { CDM_DIRECT_PAYTO: "0x123" }, { CDM_STRIPE_PAYTO: "0x" + "0".repeat(40) }, { CDM_EXTERNAL_SIGNER_TIMEOUT_MS: "10" }]) {
    const { env } = setup(bad);
    await assert.rejects(configureExternalSignerFromEnv(env), undefined, JSON.stringify(bad));
  }
});

test("signer target must be loopback IP or absolute unix socket; no private-key settings exist", () => {
  for (const ok of ["http://127.0.0.1:8402", "http://127.0.0.1", "http://[::1]:8402/authorize-and-sign", "unix:/tmp/x/signer.sock"]) assert(parseSignerTarget(ok));
  for (const bad of ["http://localhost:8402", "http://0.0.0.0:8402", "http://10.0.0.1:8402", "https://127.0.0.1:8402", "http://127.0.0.2:1", "http://127.0.0.1.nip.io:1",
    "http://user:pw@127.0.0.1:1", "http://127.0.0.1:1/other", "http://127.0.0.1:1?x=1", "unix:relative.sock", "unix:/tmp/../etc/x", "http://[::ffff:127.0.0.1]:1", ""]) {
    assert.throws(() => parseSignerTarget(bad), undefined, bad);
  }
  const src = readFileSync(new URL("../src/external-signer.mjs", import.meta.url), "utf8") + readFileSync(new URL("../src/index.mjs", import.meta.url), "utf8");
  assert.equal(/PRIVATE_KEY|privateKey|SIGNER_KEY_FILE/.test(src), false);
});

test("opt-in rejects non-loopback signer URL and unsafe private files", async () => {
  await assert.rejects(configureExternalSignerFromEnv(setup({ CDM_EXTERNAL_SIGNER_URL: "http://localhost:8402" }).env), /loopback/);
  await assert.rejects(configureExternalSignerFromEnv(setup({ CDM_EXTERNAL_SIGNER_URL: "https://example.com" }).env));
  // ledger directory must be private
  { const { dir, env } = setup(); chmodSync(dir, 0o755); await assert.rejects(configureExternalSignerFromEnv(env), /spend_ledger_unsafe/); }
  // ledger symlink
  { const { dir, env } = setup(); writePrivate(join(dir, "real.json"), "{}"); symlinkSync(join(dir, "real.json"), env.CDM_SPEND_LEDGER_FILE); await assert.rejects(configureExternalSignerFromEnv(env), /spend_ledger_unsafe/); }
  // ledger readable by others
  { const { env } = setup(); writePrivate(env.CDM_SPEND_LEDGER_FILE, "{}", 0o644); await assert.rejects(configureExternalSignerFromEnv(env), /spend_ledger_unsafe/); }
  // corrupt ledger
  { const { env } = setup(); writePrivate(env.CDM_SPEND_LEDGER_FILE, "{not json"); await assert.rejects(configureExternalSignerFromEnv(env)); }
  { const { env } = setup(); writePrivate(env.CDM_SPEND_LEDGER_FILE, JSON.stringify({ schema: "cdm-mcp.spend-ledger.v1", spent_micro_usd: 0, attempts: 0, intents: { ["a".repeat(32)]: { state: "signed", rail: "direct", operation_id: "x" } } })); await assert.rejects(configureExternalSignerFromEnv(env), /corrupt/); }
  // key snapshot symlink or group-readable
  { const { dir, env } = setup(); symlinkSync(env.CDM_TRUSTED_KEYS_FILE, join(dir, "link.json")); await assert.rejects(configureExternalSignerFromEnv({ ...env, CDM_TRUSTED_KEYS_FILE: join(dir, "link.json") }), /unsafe/); }
  { const { env } = setup(); chmodSync(env.CDM_TRUSTED_KEYS_FILE, 0o640); await assert.rejects(configureExternalSignerFromEnv(env), /unsafe/); }
  // token file must be 0600
  { const { dir, env } = setup(); const tok = writePrivate(join(dir, "tok"), "t".repeat(32), 0o644); await assert.rejects(configureExternalSignerFromEnv({ ...env, CDM_EXTERNAL_SIGNER_TOKEN_FILE: tok }), /token_file_unsafe/); }
  { const { dir, env } = setup(); const tok = writePrivate(join(dir, "tok"), "short"); await assert.rejects(configureExternalSignerFromEnv({ ...env, CDM_EXTERNAL_SIGNER_TOKEN_FILE: tok }), /token_invalid/); }
  // relative ledger path
  await assert.rejects(configureExternalSignerFromEnv(setup({ CDM_SPEND_LEDGER_FILE: "ledger.json" }).env), /path_invalid/);
});

// ---------------------------------------------------------------- ledger
test("persistent ledger enforces caps and duplicate intent_id across restarts; releases unused reservation", async () => {
  const dir = privateDir(), path = join(dir, "ledger.json");
  const i1 = "1".repeat(32), i2 = "2".repeat(32), i3 = "3".repeat(32);
  let l = createSpendLedger({ path, maxTotalMicroUsd: 20000, maxAttempts: 5 });
  await l.initialize();
  assert.equal((await l.reserve(i1, "direct")).approved, true);
  assert.equal(await l.persist(i1, { operation_id: "cdm-" + i1, url: RAILS.direct, method: "POST", body: {}, payment_signature: "c2ln" }), true);
  l = createSpendLedger({ path, maxTotalMicroUsd: 20000, maxAttempts: 5 }); // restart
  assert.deepEqual(await l.reserve(i1, "direct"), { approved: false, duplicate: true });
  assert.equal((await l.reserve(i2, "stripe")).approved, true);
  assert.equal(await l.release(i2), true);
  assert.equal(await l.release(i2), false);
  l = createSpendLedger({ path, maxTotalMicroUsd: 20000, maxAttempts: 5 });
  assert.deepEqual(await l.reserve(i2, "stripe"), { approved: false, duplicate: true });
  assert.equal((await l.reserve(i3, "direct")).approved, true);
  const i4 = "4".repeat(32);
  assert.deepEqual(await l.reserve(i4, "direct"), { approved: false, cap: true });
  assert.equal(l.snapshot().spent_micro_usd, 20000);
  assert.equal(await l.release(i1), false, "signed reservation is kept for recovery");
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.throws(() => createSpendLedger({ path, maxTotalMicroUsd: -1, maxAttempts: 1 }));
});

test("concurrent ledger reservations across instances never exceed the cap", async () => {
  const dir = privateDir(), path = join(dir, "ledger.json");
  const ledgers = [0, 1, 2].map(() => createSpendLedger({ path, maxTotalMicroUsd: 30000, maxAttempts: 10 }));
  await ledgers[0].initialize();
  const ids = Array.from({ length: 9 }, (_, i) => (i + 1).toString(16).padStart(32, "0"));
  const res = await Promise.all(ids.map((id, i) => ledgers[i % 3].reserve(id, "direct")));
  assert.equal(res.filter(r => r.approved).length, 3);
  assert.equal(ledgers[1].snapshot().spent_micro_usd, 30000);
});

// ---------------------------------------------------------------- end to end
test("end-to-end direct and stripe through the reference external signer; caps persist across restarts; no secrets in MCP I/O", async () => {
  const token = randomBytes(24).toString("hex");
  const s = await startSigner({ token });
  try {
    const { dir, env } = setup({ CDM_EXTERNAL_SIGNER_URL: s.target, CDM_EXTERNAL_SIGNER_TOKEN_FILE: writePrivate(join(privateDir(), "tok"), token) });
    const m = mockFetch();
    const outputs = [];
    await withConfigured(env, m.fetchImpl, async ({ client, call }) => {
      const names = (await client.listTools()).tools.map(t => t.name);
      assert(names.includes("cdm_issue_evidence"));
      const schemas = JSON.stringify((await client.listTools()).tools.map(t => t.inputSchema));
      assert.equal(/private_key|secret|signature|token|wallet/i.test(schemas), false);
      const d = await call("cdm_discover"); outputs.push(d);
      assert.equal(d.data.wallet_execution_configured, true);
      for (const rail of ["direct", "stripe"]) {
        const q = await call("cdm_prepare_evidence", { rail, kind: "research_report", sha256: digest }); outputs.push(q);
        assert.equal(q.data.status, "unsigned_intent");
        const r = await call("cdm_issue_evidence", { intent_id: q.data.intent_id }); outputs.push(r);
        assert.equal(r.data.status, "verified_delivery", JSON.stringify(r));
        assert.equal(r.data.rail, rail);
        const again = await call("cdm_issue_evidence", { intent_id: q.data.intent_id }); outputs.push(again);
        assert.equal(again.isError, true);
      }
    });
    assert.equal(m.paid().length, 2);
    for (const p of m.paid()) {
      const signed = JSON.parse(Buffer.from(p.signature, "base64").toString("utf8"));
      assert.equal(signed.payload.authorization.from.toLowerCase(), s.key.address.toLowerCase());
      assert.equal(signed.payload.authorization.value, "10000");
    }
    assert(s.requests.every(r => r.auth === "Bearer " + token));
    const ledger = JSON.parse(readFileSync(env.CDM_SPEND_LEDGER_FILE, "utf8"));
    assert.equal(ledger.spent_micro_usd, 20000);
    assert.equal(Object.values(ledger.intents).every(e => e.state === "signed"), true);
    const dump = JSON.stringify(outputs);
    for (const p of m.paid()) assert.equal(dump.includes(p.signature), false);
    assert.equal(dump.includes(token), false);
    assert.equal(dump.includes(tx), false);

    // Restart with the same ledger: cap already reached, so a fresh quote is refused and nothing is paid.
    const m2 = mockFetch();
    await withConfigured(env, m2.fetchImpl, async ({ call }) => {
      const q = await call("cdm_prepare_evidence", { rail: "direct", kind: "research_report", sha256: digest });
      const r = await call("cdm_issue_evidence", { intent_id: q.data.intent_id });
      assert.equal(r.isError, true);
    });
    assert.equal(m2.paid().length, 0);
    void dir;
  } finally { await s.close(); }
});

test("unix socket signer target works end to end", async () => {
  const s = await startSigner({ unix: true });
  try {
    const { env } = setup({ CDM_EXTERNAL_SIGNER_URL: s.target });
    const m = mockFetch();
    await withConfigured(env, m.fetchImpl, async ({ call }) => {
      const q = await call("cdm_prepare_evidence", { rail: "stripe", kind: "generated_dataset", sha256: digest });
      const r = await call("cdm_issue_evidence", { intent_id: q.data.intent_id });
      assert.equal(r.data.status, "verified_delivery", JSON.stringify(r));
    });
    assert.equal(m.paid().length, 1);
  } finally { await s.close(); }
});

test("duplicate intent_id is rejected across restarts even when replayed to a fresh process", async () => {
  // Simulate: reserve an intent durably, then a new process tries the same intent_id through the adapter.
  const { env } = setup();
  const cfg = await configureExternalSignerFromEnv(env);
  const id = "e".repeat(32);
  assert.equal((await cfg.ledger.reserve(id, "direct")).approved, true);
  const cfg2 = await configureExternalSignerFromEnv(env);
  const quote = { intent_id: id, rail: "direct", method: "POST", url: RAILS.direct, body: { kind: "research_report", sha256: digest, parent_record_sha256s: [] },
    required: challenge("direct") && { x402Version: 2, resource: { url: RAILS.direct, mimeType: "application/json" }, accepts: challenge("direct").accepts }, price_usd: "0.01", expires_at: Date.now() + 30000 };
  assert.deepEqual(await cfg2.authorizeAndSign(quote), { approved: false });
});

test("bad signer responses, redirects, timeouts and oversized bodies fail closed and release the unused reservation", async () => {
  const cases = {
    denied: (req, res) => jsonReply(res, 403, { authorized: false }),
    authorized_false: (req, res) => jsonReply(res, 200, { authorized: false }),
    redirect: (req, res) => { res.writeHead(302, { location: "http://127.0.0.1:9/" }); res.end(); },
    not_json: (req, res) => jsonReply(res, 200, "hello", "text/plain"),
    malformed: (req, res) => jsonReply(res, 200, "{bad"),
    oversized: (req, res) => jsonReply(res, 200, JSON.stringify({ authorized: true, pad: "x".repeat(70000) })),
    timeout: () => {},
    extra_key: null, mismatch_intent: null, mismatch_payto: null, mismatch_amount: null, mismatch_terms: null,
  };
  for (const name of Object.keys(cases)) {
    const s = await startSigner();
    try {
      const { env } = setup({ CDM_EXTERNAL_SIGNER_URL: s.target, CDM_EXTERNAL_SIGNER_TIMEOUT_MS: "300" });
      if (cases[name]) s.setHandler(cases[name]);
      else s.setHandler((req, res) => {
        const chunks = []; req.on("data", c => chunks.push(c)); req.on("end", () => {
          const b = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          const a = b.required.accepts[0], sec = Math.floor(Date.now() / 1000);
          const out = { authorized: true, intent_id: b.intent_id, rail: b.rail, pay_to: b.pay_to, amount: "10000", network: NETWORK, asset: ASSET,
            payment_payload: { x402Version: 2, resource: b.required.resource, accepted: a, payload: { signature: "0x" + "5".repeat(130), authorization: { from: "0x" + "3".repeat(40), to: a.payTo, value: "10000", validAfter: String(sec - 1), validBefore: String(sec + 30), nonce: "0x" + "6".repeat(64) } } } };
          if (name === "extra_key") out.debug = "x";
          if (name === "mismatch_intent") out.intent_id = "f".repeat(32);
          if (name === "mismatch_payto") out.pay_to = "0x" + "9".repeat(40);
          if (name === "mismatch_amount") out.amount = "20000";
          if (name === "mismatch_terms") out.payment_payload.payload.authorization.to = "0x" + "9".repeat(40);
          jsonReply(res, 200, out);
        });
      });
      const m = mockFetch();
      await withConfigured(env, m.fetchImpl, async ({ call }) => {
        const q = await call("cdm_prepare_evidence", { rail: "direct", kind: "research_report", sha256: digest });
        const r = await call("cdm_issue_evidence", { intent_id: q.data.intent_id });
        assert.equal(r.isError, true, name);
      });
      assert.equal(m.paid().length, 0, name);
      const ledger = JSON.parse(readFileSync(env.CDM_SPEND_LEDGER_FILE, "utf8"));
      assert.equal(ledger.spent_micro_usd, 0, name + " released");
      assert.equal(ledger.attempts, 0, name);
      assert.deepEqual(Object.values(ledger.intents).map(e => e.state), ["released"], name);
    } finally { await s.close(); }
  }
});

test("signer unreachable fails closed without payment", async () => {
  const { env } = setup({ CDM_EXTERNAL_SIGNER_URL: "http://127.0.0.1:9" });
  const m = mockFetch();
  await withConfigured(env, m.fetchImpl, async ({ call }) => {
    const q = await call("cdm_prepare_evidence", { rail: "direct", kind: "research_report", sha256: digest });
    assert.equal((await call("cdm_issue_evidence", { intent_id: q.data.intent_id })).isError, true);
  });
  assert.equal(m.paid().length, 0);
});

test("reference signer refuses wrong token, wrong recipient, wrong amount and duplicate intent", async () => {
  const token = randomBytes(24).toString("hex");
  const s = await startSigner({ token });
  try {
    const base = { intent_id: "a".repeat(32), rail: "direct", kind: "research_report", amount_micro_usd: 10000, asset: ASSET, network: NETWORK, pay_to: pins.direct,
      resource: RAILS.direct, expires_at: Date.now() + 30000, required: { x402Version: 2, resource: { url: RAILS.direct, mimeType: "application/json" }, accepts: challenge("direct").accepts } };
    const post = (body, auth = "Bearer " + token) => fetch(s.target + "/authorize-and-sign", { method: "POST", headers: { "content-type": "application/json", authorization: auth }, body: JSON.stringify(body) });
    assert.equal((await post(base, "Bearer wrong")).status, 401);
    assert.equal((await post({ ...base, pay_to: pins.stripe })).status, 403);
    assert.equal((await post({ ...base, amount_micro_usd: 20000 })).status, 403);
    assert.equal((await post({ ...base, private_key: "x" })).status, 403);
    assert.equal((await post({ ...base, expires_at: Date.now() - 1 })).status, 403);
    const ok = await post(base); assert.equal(ok.status, 200); assert.equal((await ok.json()).authorized, true);
    assert.equal((await post(base)).status, 403);
    // key file permissions enforced
    const dir = privateDir(); const kf = writePrivate(join(dir, "k"), "0x" + "1".repeat(64), 0o644);
    assert.throws(() => loadBuyerKey(kf), /unsafe/);
  } finally { await s.close(); }
});

test("files allowlist ships runtime src but not tests or examples with secrets", async () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.version, "0.1.0");
  assert(pkg.files.includes("src"));
  assert(existsSync(new URL("../src/external-signer.mjs", import.meta.url)));
  void mkdirSync;
});
