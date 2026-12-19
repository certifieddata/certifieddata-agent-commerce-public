#!/usr/bin/env node
// Isolated buyer signer for the published @certifieddata/cdm-mcp@0.2.0 acceptance run.
//
// This is the ONLY process that ever holds the rig payer key. The launcher passes it over stdin
// (--key-stdin), never in the environment, so /proc/<signer_pid>/environ never contains it.
// The key never crosses the socket.
//
// Transport: a Unix domain socket created with mode 0600 inside a 0700 directory, plus a random
// per-run bearer token that every request must carry. Only newline-delimited JSON requests:
//   {token, op:"status"}                       -> payer address (public), usage counters
//   {token, op:"sign", quote:{...}}            -> x402 v2 exact / EIP-3009 payment payload
//
// Policy enforced HERE, independently of the MCP process:
//   - hard aggregate cap: 2 signatures, 20,000 micro-USD ($0.02) per run, across both rails
//   - at most one signature per rail (direct, stripe)
//   - duplicate intent_id refused; the same business operation (rail + request body) refused
//   - exact terms only: x402 v2, scheme exact, Base (eip155:8453), 10000 atomic native USDC,
//     payTo equal to the pinned recipient of the rail, canonical resource URL
//   - no retries: a refused or failed request is never re-signed
import { createServer } from "node:net";
import { chmodSync, existsSync, lstatSync, mkdirSync, unlinkSync } from "node:fs";
import { dirname } from "node:path";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { pathToFileURL } from "node:url";
import { privateKeyToAccount } from "viem/accounts";

export const PRICE_MICRO_USD = 10_000;
export const CAP_MICRO_USD = 20_000;
export const MAX_SIGNATURES = 2;
export const NETWORK = "eip155:8453";
export const CHAIN_ID = 8453;
export const ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const ATOMIC = "10000";
export const ORIGIN = "https://certifieddata.io";
export const RAILS = Object.freeze({ direct: ORIGIN + "/api/cdm/evidence", stripe: ORIGIN + "/api/cdm/stripe/evidence" });
const KINDS = ["research_report", "generated_dataset", "prediction", "purchased_artifact", "executed_task", "delivered_document", "ai_decision"];

const isAddress = (s) => typeof s === "string" && /^0x[0-9a-fA-F]{40}$/.test(s);
const sameAddress = (a, b) => isAddress(a) && isAddress(b) && a.toLowerCase() === b.toLowerCase();
const obj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const exactKeys = (x, keys) => obj(x) && Object.keys(x).length === keys.length && keys.every((k) => Object.hasOwn(x, k));
const stable = (x) => Array.isArray(x) ? "[" + x.map(stable).join(",") + "]" : obj(x) ? "{" + Object.keys(x).sort().map((k) => JSON.stringify(k) + ":" + stable(x[k])).join(",") + "}" : JSON.stringify(x);

export class SignerRefusal extends Error {}
const refuse = (code) => { throw new SignerRefusal(code); };

/** Validate the prepared quote against the fixed one-cent terms and the rail's pinned recipient. */
export function validateQuote(quote, pins, now = Date.now()) {
  if (!obj(quote)) refuse("invalid_quote");
  if (typeof quote.intent_id !== "string" || !/^[0-9a-f]{32}$/.test(quote.intent_id)) refuse("invalid_intent_id");
  const rail = quote.rail;
  if (!Object.hasOwn(RAILS, rail)) refuse("unknown_rail");
  if (quote.method !== "POST" || quote.url !== RAILS[rail]) refuse("non_canonical_request");
  const body = quote.body;
  if (!obj(body) || Object.keys(body).some((k) => !["kind", "sha256", "parent_record_sha256s"].includes(k)) ||
      !KINDS.includes(body.kind) || typeof body.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(body.sha256)) refuse("invalid_request_body");
  if (!Number.isFinite(quote.expires_at) || quote.expires_at <= now) refuse("intent_expired");
  const req = quote.required, accepts = req?.accepts, a = Array.isArray(accepts) ? accepts[0] : undefined;
  if (req?.x402Version !== 2 || !Array.isArray(accepts) || accepts.length !== 1 || req.resource?.url !== RAILS[rail]) refuse("challenge_terms_mismatch");
  if (a?.scheme !== "exact" || a.network !== NETWORK || a.amount !== ATOMIC || !sameAddress(a.asset, ASSET) ||
      !Number.isInteger(a.maxTimeoutSeconds) || a.maxTimeoutSeconds < 1 || a.maxTimeoutSeconds > 60 ||
      !exactKeys(a.extra, ["name", "version"]) || a.extra.name !== "USD Coin" || a.extra.version !== "2") refuse("challenge_terms_mismatch");
  if (!isAddress(pins?.[rail])) refuse("recipient_pin_required");
  if (!sameAddress(a.payTo, pins[rail])) refuse("recipient_pin_mismatch");
  return { rail, accepted: { scheme: "exact", network: NETWORK, amount: ATOMIC, asset: ASSET, payTo: pins[rail], maxTimeoutSeconds: a.maxTimeoutSeconds, extra: { name: "USD Coin", version: "2" } } };
}

/** In-memory policy + signer. Caps live in this process, so the MCP process cannot bypass them. */
export function createSignerCore({ privateKey, pins, now = Date.now }) {
  let account = null;
  if (privateKey !== undefined && privateKey !== null && privateKey !== "") {
    const k = String(privateKey).trim();
    if (!/^(0x)?[0-9a-fA-F]{64}$/.test(k)) throw new Error("invalid_payer_key");
    account = privateKeyToAccount(k.startsWith("0x") ? k : "0x" + k);
  }
  const seenIntents = new Set();
  const seenOperations = new Set();
  const railsSigned = new Set();
  let signatures = 0, spentMicroUsd = 0, refused = 0;

  async function sign(quote) {
    try {
      if (!account) refuse("signer_has_no_key");
      const { rail, accepted } = validateQuote(quote, pins, now());
      if (seenIntents.has(quote.intent_id)) refuse("duplicate_intent_id");
      const operation = rail + ":" + stable(quote.body);
      if (seenOperations.has(operation)) refuse("duplicate_business_operation");
      if (railsSigned.has(rail)) refuse("rail_already_purchased");
      if (signatures + 1 > MAX_SIGNATURES || spentMicroUsd + PRICE_MICRO_USD > CAP_MICRO_USD) refuse("aggregate_spend_cap_reached");
      // Reserve synchronously, before signing. Never released: no retries.
      seenIntents.add(quote.intent_id);
      seenOperations.add(operation);
      railsSigned.add(rail);
      signatures += 1;
      spentMicroUsd += PRICE_MICRO_USD;
      const seconds = Math.floor(now() / 1000);
      const validBefore = String(Math.min(seconds + accepted.maxTimeoutSeconds, Math.floor(quote.expires_at / 1000) + 5));
      const authorization = { from: account.address, to: accepted.payTo, value: ATOMIC, validAfter: "0", validBefore, nonce: "0x" + randomBytes(32).toString("hex") };
      const signature = await account.signTypedData({
        domain: { name: "USD Coin", version: "2", chainId: CHAIN_ID, verifyingContract: ASSET },
        types: { TransferWithAuthorization: [
          { name: "from", type: "address" }, { name: "to", type: "address" }, { name: "value", type: "uint256" },
          { name: "validAfter", type: "uint256" }, { name: "validBefore", type: "uint256" }, { name: "nonce", type: "bytes32" }] },
        primaryType: "TransferWithAuthorization",
        message: { from: authorization.from, to: authorization.to, value: BigInt(ATOMIC), validAfter: 0n, validBefore: BigInt(validBefore), nonce: authorization.nonce },
      });
      return { ok: true, payload: { x402Version: 2, payload: { authorization, signature }, resource: { url: RAILS[rail], mimeType: "application/json" }, accepted } };
    } catch (e) {
      refused += 1;
      return { ok: false, code: e instanceof SignerRefusal ? e.message : "signing_failed" };
    }
  }
  const status = () => ({ ok: true, has_key: !!account, payer_address: account?.address ?? null,
    usage: { signatures, refused, spent_micro_usd: spentMicroUsd, cap_micro_usd: CAP_MICRO_USD, max_signatures: MAX_SIGNATURES, rails_signed: [...railsSigned].sort() } });
  return { sign, status };
}

function tokenMatches(given, expected) {
  if (typeof given !== "string") return false;
  const a = Buffer.from(given, "utf8"), b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

export function startSignerServer({ socketPath, token, core }) {
  if (typeof token !== "string" || token.length < 32) throw new Error("signer_token_required");
  mkdirSync(dirname(socketPath), { recursive: true, mode: 0o700 });
  chmodSync(dirname(socketPath), 0o700);
  // Only remove a stale socket. Never unlink a regular file or follow/remove a symlink at this path.
  let existing = null;
  try { existing = lstatSync(socketPath); } catch (e) { if (e.code !== "ENOENT") throw e; }
  if (existing) {
    if (!existing.isSocket()) throw new Error("signer_socket_path_not_a_socket");
    unlinkSync(socketPath);
  }
  const server = createServer((sock) => {
    let buf = "";
    sock.setTimeout(30_000, () => sock.destroy());
    sock.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.length > 65_536) { sock.destroy(); return; }
      const nl = buf.indexOf("\n");
      if (nl === -1) return;
      const line = buf.slice(0, nl);
      buf = "";
      (async () => {
        let reply;
        let req;
        try { req = JSON.parse(line); } catch { req = null; }
        if (!req || !tokenMatches(req.token, token)) reply = { ok: false, code: "unauthorized" };
        else if (req.op === "status") reply = core.status();
        else if (req.op === "sign") reply = await core.sign(req.quote);
        else reply = { ok: false, code: "unknown_op" };
        sock.end(JSON.stringify(reply) + "\n");
      })().catch(() => sock.destroy());
    });
    sock.on("error", () => {});
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => { chmodSync(socketPath, 0o600); resolve(server); });
  });
}

async function readStdinBounded(limit) {
  const chunks = []; let n = 0;
  for await (const c of process.stdin) { n += c.length; if (n > limit) throw new Error("signer_key_input_too_large"); chunks.push(c); }
  return Buffer.concat(chunks).toString("utf8");
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  try {
    const env = process.env;
    const socketPath = env.CDM_SIGNER_SOCKET, token = env.CDM_SIGNER_TOKEN;
    const pins = { direct: env.CDM_DIRECT_PAYTO, stripe: env.CDM_STRIPE_PAYTO };
    if (!socketPath || !token) throw new Error("signer_configuration_required");
    // The key is accepted ONLY over stdin (--key-stdin). Refuse it in the environment, so it can never
    // appear in /proc/<signer_pid>/environ.
    if ("RIG_PAYER_PRIVATE_KEY" in env) throw new Error("signer_key_in_env_refused");
    let key = null;
    if (process.argv.includes("--key-stdin")) {
      key = (await readStdinBounded(4096)).trim() || null;
      if (!key) throw new Error("signer_key_missing_on_stdin");
    }
    const core = createSignerCore({ privateKey: key, pins });
    key = null;
    await startSignerServer({ socketPath, token, core });
    console.error("[isolated-signer] ready; key loaded: " + core.status().has_key);
    process.on("SIGTERM", () => process.exit(0));
  } catch {
    console.error("[isolated-signer] startup failed");
    process.exit(1);
  }
}
