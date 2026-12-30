// Test-only fetch fake for the CDM paid path. Loaded with --import. No network: any request that
// is not one of the fake endpoints below fails the test. Keys here are ephemeral and test-only.
import { appendFileSync } from "node:fs";
import { createHash, generateKeyPairSync, sign } from "node:crypto";

const scenario = process.env.FAKE_SCENARIO || "ok";
const logFile = process.env.FAKE_LOG;
const issuer = generateKeyPairSync("ed25519");
const canon = (x) => Array.isArray(x) ? "[" + x.map(canon).join(",") + "]" : x !== null && typeof x === "object" ? "{" + Object.keys(x).sort().map((k) => JSON.stringify(k) + ":" + canon(x[k])).join(",") + "}" : JSON.stringify(x);
const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const balances = new Map();
const receipts = new Map();
const settled = new Map();
let txCounter = 0;
const USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const payTo = { direct: (process.env.RIG_EXPECTED_PAYTO || "").toLowerCase(), stripe: (process.env.RIG_CDM_STRIPE_EXPECTED_PAYTO || "").toLowerCase() };

const note = (line) => { if (logFile) appendFileSync(logFile, line + "\n"); };
const json = (status, body, headers = {}) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
const topic = (a) => "0x" + a.toLowerCase().replace(/^0x/, "").padStart(64, "0");
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64");

function productFor(pathname) {
  const stripe = pathname.startsWith("/api/cdm/stripe/");
  const tail = pathname.replace(/^\/api\/cdm\/(stripe\/)?/, "");
  const key = { notarize: "notarize", "attest-action": "attest", dataset: "dataset", evidence: "evidence" }[tail];
  return key ? { rail: stripe ? "stripe" : "direct", key } : null;
}
const PRODUCT = {
  notarize: { id: "cdm_micro_notarization_v1", kind: "delivered_document" },
  attest: { id: "cdm_action_attestation_v1", kind: "executed_task" },
  dataset: { id: "cdm_micro_dataset_v1", kind: "generated_dataset" },
  evidence: { id: "cdm_action_attestation_v1", kind: "research_report" },
};

function evidenceFor(key, subject) {
  const payload = {
    schema_version: "certifieddata.portable_evidence.v1", spec_url: "https://certifieddata.io/spec/evidence/v1/README.md",
    record_id: sha256("record-" + key + subject), issuer_origin: "https://certifieddata.io", keys_url: "https://certifieddata.io/.well-known/signing-keys.json",
    key_id: "cdm-evidence-fake-test", observed_at: "2026-12-30T00:00:00.000Z", kind: PRODUCT[key].kind, subject_sha256: subject,
    parent_record_sha256s: [], assertion: key === "dataset" ? "issuer_generated_bytes" : "submitted_digest",
  };
  const canonical = canon(payload);
  return { payload, canonical_payload: canonical, record_sha256: sha256(Buffer.from(canonical, "utf8")), signature: sign(null, Buffer.from(canonical, "utf8"), issuer.privateKey).toString("base64"), signature_alg: "Ed25519" };
}

globalThis.fetch = async (input, init = {}) => {
  const url = new URL(typeof input === "string" ? input : input.url ?? String(input));
  const method = (init.method || "GET").toUpperCase();
  const headers = new Headers(init.headers || {});
  if (url.hostname === "rpc.fake.test") {
    const { method: m, params } = JSON.parse(init.body);
    if (m === "eth_call") {
      const addr = "0x" + params[0].data.slice(-40);
      return json(200, { jsonrpc: "2.0", id: 1, result: "0x" + (balances.get(addr) ?? 1000000n).toString(16) });
    }
    if (m === "eth_getTransactionReceipt") return json(200, { jsonrpc: "2.0", id: 1, result: receipts.get(params[0]) ?? null });
    throw new Error("unexpected rpc " + m);
  }
  if (url.hostname === "certifieddata.io" && url.pathname === "/.well-known/signing-keys.json") {
    return json(200, { schema: "signing-keys.v1", issuer_url: "https://certifieddata.io", keys: [{ key_id: "cdm-evidence-fake-test", algorithm: "Ed25519", public_key_pem: issuer.publicKey.export({ type: "spki", format: "pem" }) }], revoked: [], retired: [] });
  }
  if (url.hostname !== "cdm.fake.test") { note("BLOCKED " + method + " " + url.href); throw new Error("network blocked in test: " + url.href); }

  if (url.pathname === "/api/machine/catalog") {
    note("CATALOG");
    const p = (id) => ({ id, price_usd: "0.01", stripe_price_usd: "0.01", payable: true, stripe_payable: true });
    return json(200, { cdm: { products: [p("cdm_micro_notarization_v1"), p("cdm_action_attestation_v1"), p("cdm_micro_dataset_v1")], consequential_evidence: { product_id: "cdm_action_attestation_v1", direct_price_usd: "0.01", stripe_price_usd: "0.01", direct_payable: true, stripe_payable: true } } });
  }
  const prod = productFor(url.pathname);
  if (!prod) { note("UNKNOWN " + url.pathname); return json(404, { error: "not_found" }); }
  const sig = headers.get("payment-signature");
  const tag = prod.rail + "/" + prod.key;
  if (!sig) {
    note("QUOTE " + tag);
    const pr = { x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", amount: "10000", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: payTo[prod.rail], maxTimeoutSeconds: 60, extra: { name: "USD Coin", version: "2" } }] };
    return json(402, { error: "payment_required", x402: pr }, { "payment-required": b64(pr) });
  }
  const prior = settled.get(sig);
  const rdl = headers.get("x-cdm-redelivery-token");
  if (!prior) {
    txCounter += 1;
    const tx = "0x" + txCounter.toString(16).padStart(64, "0");
    const token = "cdm_rdl_" + txCounter.toString(16).padStart(64, "0");
    const decoded = JSON.parse(Buffer.from(sig, "base64").toString("utf8"));
    const payer = (decoded?.payload?.authorization?.from || "").toLowerCase();
    const value = BigInt(decoded?.payload?.authorization?.value ?? "0");
    balances.set(payer, (balances.get(payer) ?? 1000000n) - value);
    receipts.set(tx, { status: "0x1", logs: [{ address: USDC, topics: [TRANSFER, topic(payer), topic(payTo[prod.rail])], data: "0x" + value.toString(16) }] });
    const subject = prod.key === "dataset" ? process.env.FAKE_DATASET_SHA : (JSON.parse(init.body || "{}").sha256);
    const body = { ok: true, product: PRODUCT[prod.key].id, evidence: evidenceFor(prod.key, subject ?? ""), receipt: { id: "r" + txCounter }, payment: { amount_usd: "0.01", transaction: tx, redelivery_token: token } };
    if (prod.key === "dataset") {
      const bytes = Buffer.from(process.env.FAKE_DATASET_B64, "base64");
      body.dataset = { encoding: "base64", content: bytes.toString("base64"), sha256: process.env.FAKE_DATASET_SHA };
    }
    settled.set(sig, { tx, token, body });
    note("PAID " + tag + " " + tx + " value " + value);
    return json(200, body, { "payment-response": b64({ success: true, transaction: tx, network: "eip155:8453" }), "x-cdm-redelivery-token": token, "cache-control": "no-store" });
  }
  if (rdl && rdl === prior.token) {
    note("REDELIVER " + tag);
    if (scenario === "crash" && prod.key === "attest") { note("CRASH-DURING-REDELIVERY " + tag); throw new Error("simulated connection drop during redelivery"); }
    return json(200, { ...prior.body, payment: { ...prior.body.payment, replayed: true } }, { "payment-response": b64({ success: true, transaction: prior.tx, network: "eip155:8453" }), "cache-control": "no-store" });
  }
  note("REPLAY-DENIED " + tag + (rdl ? " invalid-token" : " missing-token"));
  return json(403, { ok: false, error: "redelivery_authorization_required", payment_already_settled: true }, { "cache-control": "no-store" });
};
