// Opt-in external-signer mode for the CDMCP v2 stdio CLI, plus the buyer-side building blocks
// it uses. NOT an MCP tool and never loaded unless the operator sets CDM_ENABLE_EXTERNAL_SIGNER=1.
//
// Non-custodial boundary:
//   - No private key is read, accepted or stored by this process. There is no private-key env
//     var, flag or MCP parameter. Signing happens only in the buyer's own local signer daemon,
//     reached over loopback HTTP (127.0.0.1 / [::1]) or a Unix domain socket.
//   - Spending limits live in a private, durable, file-backed ledger owned by the buyer, so
//     restarting the CLI cannot reset the cap or replay an intent_id.
//   - Every missing, invalid, unsafe or mismatched input fails closed.
import {
  openSync, closeSync, fstatSync, lstatSync, readSync, writeSync, fsyncSync,
  mkdirSync, rmdirSync, renameSync, unlinkSync, constants as FS,
} from "node:fs";
import { request as httpRequest } from "node:http";
import { randomBytes, createHash } from "node:crypto";
import { dirname, isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { createWalletAdapter, PRICE_MICRO_USD } from "./wallet-adapter.mjs";
import { RAILS, ASSET, NETWORK, ATOMIC } from "./commerce.mjs";

export const ENABLE_FLAG = "CDM_ENABLE_EXTERNAL_SIGNER";
export const REQUIRED_VARS = Object.freeze([
  "CDM_EXTERNAL_SIGNER_URL", "CDM_SPEND_LEDGER_FILE", "CDM_MAX_TOTAL_MICRO_USD", "CDM_MAX_ATTEMPTS",
  "CDM_TRUSTED_KEYS_FILE", "CDM_DIRECT_PAYTO", "CDM_STRIPE_PAYTO",
]);
export const SIGNER_PATH = "/authorize-and-sign";
export const LEDGER_SCHEMA = "cdm-mcp.spend-ledger.v2";
const SIGNER_TIMEOUT_MS = 10_000;
const MAX_SIGNER_RESPONSE = 65_536;
const MAX_LEDGER_BYTES = 4_194_304;
const MAX_TOKEN_BYTES = 4_096;
const MAX_KEY_SNAPSHOT_BYTES = 262_144;
const LOCK_WAIT_MS = 5_000;
const UID = typeof process.getuid === "function" ? process.getuid() : undefined;

const fail = code => { throw new Error(code); };
const obj = x => x !== null && typeof x === "object" && !Array.isArray(x);
const address = x => typeof x === "string" && /^0x[0-9a-f]{40}$/i.test(x) && !/^0x0{40}$/i.test(x);
const sameAddress = (a, b) => address(a) && address(b) && a.toLowerCase() === b.toLowerCase();
const intentId = x => typeof x === "string" && /^[0-9a-f]{32}$/.test(x);
const operationId = x => typeof x === "string" && /^[0-9a-f]{64}$/.test(x);
const hex64 = x => typeof x === "string" && /^[0-9a-f]{64}$/.test(x);

// Persistent business-operation ID: SHA-256 over the canonical JSON of
// { rail, kind, sha256, parent_record_sha256s (sorted) }. Stable across fresh 402 quotes, so a new
// intent_id for the same artifact on the same rail maps to the same operation and is refused as a
// duplicate until the earlier attempt is reconciled (or was released before any submission).
export function deriveOperationId({ rail, kind, sha256: subject, parent_record_sha256s = [] }) {
  if (!Object.hasOwn(RAILS, rail) || typeof kind !== "string" || !hex64(subject) || !Array.isArray(parent_record_sha256s) || !parent_record_sha256s.every(hex64)) fail("invalid_operation_descriptor");
  return sha256(stable({ rail, kind, sha256: subject, parent_record_sha256s: [...parent_record_sha256s].sort() }));
}
const sha256 = x => createHash("sha256").update(x).digest("hex");
const stable = x => Array.isArray(x) ? "[" + x.map(stable).join(",") + "]" : obj(x) ? "{" + Object.keys(x).sort().map(k => JSON.stringify(k) + ":" + stable(x[k])).join(",") + "}" : JSON.stringify(x);

// ---------------------------------------------------------------- private files
// A buyer-private regular file: absolute path, not a symlink, owned by this user, no group/other
// permission bits (0600 or 0400). Opened with O_NOFOLLOW and checked again on the descriptor.
function checkPrivateStat(st, maxBytes, code) {
  if (!st.isFile() || st.size > maxBytes) fail(code);
  if ((st.mode & 0o077) !== 0) fail(code);
  if (UID !== undefined && st.uid !== UID) fail(code);
}
export function readPrivateFile(path, maxBytes, code = "unsafe_private_file") {
  if (typeof path !== "string" || !isAbsolute(path)) fail(code);
  let lst;
  try { lst = lstatSync(path); } catch { fail(code); }
  if (lst.isSymbolicLink() || !lst.isFile()) fail(code);
  let fd;
  try { fd = openSync(path, FS.O_RDONLY | (FS.O_NOFOLLOW ?? 0)); } catch { fail(code); }
  try {
    const st = fstatSync(fd);
    if (st.ino !== lst.ino || st.dev !== lst.dev) fail(code);
    checkPrivateStat(st, maxBytes, code);
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < buf.length) { const n = readSync(fd, buf, off, buf.length - off, off); if (n <= 0) break; off += n; }
    if (off !== buf.length || fstatSync(fd).size !== st.size) fail(code);
    return buf;
  } finally { closeSync(fd); }
}
function privateJson(path, maxBytes, code) {
  const bytes = readPrivateFile(path, maxBytes, code);
  try { return JSON.parse(bytes.toString("utf8")); } catch { fail(code); }
}

// ---------------------------------------------------------------- signer target
// Accepts only http://127.0.0.1[:port][/authorize-and-sign], http://[::1][:port][/authorize-and-sign]
// or unix:/absolute/path. Anything else (localhost, other hosts, https, credentials, query) fails.
export function parseSignerTarget(raw) {
  if (typeof raw !== "string" || !raw || raw.length > 1024 || /[\s\0]/.test(raw)) fail("external_signer_target_invalid");
  if (raw.startsWith("unix:")) {
    const socketPath = raw.slice(5);
    if (!isAbsolute(socketPath) || socketPath.includes("..")) fail("external_signer_target_invalid");
    return Object.freeze({ kind: "unix", socketPath, path: SIGNER_PATH });
  }
  const m = /^http:\/\/(127\.0\.0\.1|\[::1\])(?::(\d{1,5}))?(\/authorize-and-sign)?$/.exec(raw);
  if (!m) fail("external_signer_not_loopback");
  const port = m[2] === undefined ? 80 : Number(m[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) fail("external_signer_target_invalid");
  return Object.freeze({ kind: "tcp", host: m[1] === "[::1]" ? "::1" : "127.0.0.1", port, hostHeader: m[1] + (m[2] ? ":" + m[2] : ""), path: SIGNER_PATH });
}
function checkUnixSocket(socketPath) {
  let st, dir;
  try { st = lstatSync(socketPath); dir = lstatSync(dirname(socketPath)); } catch { fail("external_signer_socket_unavailable"); }
  if (!st.isSocket()) fail("external_signer_socket_unavailable");
  if (UID !== undefined && st.uid !== UID) fail("external_signer_socket_unsafe");
  if ((st.mode & 0o077) !== 0) fail("external_signer_socket_unsafe");
  if (!dir.isDirectory() || (dir.mode & 0o077) !== 0 || (UID !== undefined && dir.uid !== UID)) fail("external_signer_socket_unsafe");
}

// ---------------------------------------------------------------- signer transport
function postSigner(target, body, token, timeoutMs) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(body), "utf8");
    const options = {
      method: "POST", path: target.path,
      headers: { "content-type": "application/json", accept: "application/json", "content-length": payload.length,
        ...(token ? { authorization: "Bearer " + token } : {}) },
    };
    if (target.kind === "unix") { options.socketPath = target.socketPath; options.headers.host = "localhost"; }
    else { options.host = target.host; options.port = target.port; options.headers.host = target.hostHeader; }
    let settled = false;
    const done = (err, value) => { if (settled) return; settled = true; clearTimeout(timer); err ? reject(new Error(err)) : resolve(value); };
    const req = httpRequest(options, res => {
      // Redirects are never followed; any non-200 fails closed.
      if (res.statusCode !== 200) { res.resume(); done("external_signer_rejected_request"); return; }
      if (!/^application\/json\b/i.test(String(res.headers["content-type"] ?? ""))) { res.resume(); done("external_signer_invalid_response"); return; }
      const chunks = []; let n = 0;
      res.on("data", c => { n += c.length; if (n > MAX_SIGNER_RESPONSE) { done("external_signer_response_too_large"); req.destroy(); res.destroy(); } else chunks.push(c); });
      res.on("end", () => { try { done(null, JSON.parse(Buffer.concat(chunks).toString("utf8"))); } catch { done("external_signer_invalid_response"); } });
      res.on("error", () => done("external_signer_unavailable"));
    });
    const timer = setTimeout(() => { done("external_signer_timeout"); req.destroy(); }, timeoutMs);
    req.on("error", () => done("external_signer_unavailable"));
    req.end(payload);
  });
}

// ---------------------------------------------------------------- persistent ledger
function ledgerDirOk(path) {
  let dir;
  try { dir = lstatSync(dirname(path)); } catch { fail("spend_ledger_unsafe"); }
  if (!dir.isDirectory() || (dir.mode & 0o077) !== 0 || (UID !== undefined && dir.uid !== UID)) fail("spend_ledger_unsafe");
}
function validateLedger(l) {
  if (!obj(l) || l.schema !== LEDGER_SCHEMA || !obj(l.intents) || !obj(l.operations) || !Number.isSafeInteger(l.spent_micro_usd) || l.spent_micro_usd < 0 ||
      !Number.isSafeInteger(l.attempts) || l.attempts < 0) fail("spend_ledger_corrupt");
  let spent = 0, attempts = 0;
  for (const [id, e] of Object.entries(l.intents)) {
    if (!intentId(id) || !obj(e) || !["reserved", "signed", "released"].includes(e.state) || !Object.hasOwn(RAILS, e.rail) ||
        !operationId(e.operation_id)) fail("spend_ledger_corrupt");
    // Every non-released intent must be the active holder of its operation, and vice versa.
    if (e.state !== "released" && l.operations[e.operation_id] !== id) fail("spend_ledger_corrupt");
    if (e.state !== "released") { spent += PRICE_MICRO_USD; attempts += 1; }
    if (e.state === "signed" && (typeof e.payment_signature !== "string" || !obj(e.request))) fail("spend_ledger_corrupt");
  }
  for (const [op, id] of Object.entries(l.operations)) {
    const e = typeof id === "string" ? l.intents[id] : undefined;
    if (!operationId(op) || !e || e.operation_id !== op || e.state === "released") fail("spend_ledger_corrupt");
  }
  if (spent !== l.spent_micro_usd || attempts !== l.attempts) fail("spend_ledger_corrupt");
  return l;
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

export function createSpendLedger({ path, maxTotalMicroUsd, maxAttempts, now = Date.now }) {
  if (typeof path !== "string" || !isAbsolute(path)) fail("spend_ledger_path_invalid");
  if (!Number.isSafeInteger(maxTotalMicroUsd) || maxTotalMicroUsd < 0) fail("invalid_max_total_micro_usd");
  if (!Number.isSafeInteger(maxAttempts) || maxAttempts < 0) fail("invalid_max_attempts");
  ledgerDirOk(path);
  const lockDir = path + ".lock";

  function readLedger() {
    ledgerDirOk(path);
    let lst;
    try { lst = lstatSync(path); } catch (e) { if (e?.code === "ENOENT") return null; fail("spend_ledger_unsafe"); }
    if (lst.isSymbolicLink() || !lst.isFile()) fail("spend_ledger_unsafe");
    return validateLedger(privateJson(path, MAX_LEDGER_BYTES, "spend_ledger_unsafe"));
  }
  function writeLedger(ledger) {
    ledgerDirOk(path);
    const tmp = path + ".tmp-" + randomBytes(6).toString("hex");
    const fd = openSync(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | (FS.O_NOFOLLOW ?? 0), 0o600);
    try { const b = Buffer.from(JSON.stringify(ledger), "utf8"); let off = 0; while (off < b.length) off += writeSync(fd, b, off); fsyncSync(fd); }
    finally { closeSync(fd); }
    try {
      // Never replace a symlink or non-private file that appeared meanwhile.
      try { const st = lstatSync(path); if (st.isSymbolicLink() || !st.isFile() || (st.mode & 0o077) !== 0) fail("spend_ledger_unsafe"); } catch (e) { if (e?.code !== "ENOENT") throw e; }
      renameSync(tmp, path);
    } catch (e) { try { unlinkSync(tmp); } catch {} throw e; }
    const dfd = openSync(dirname(path), FS.O_RDONLY);
    try { fsyncSync(dfd); } finally { closeSync(dfd); }
  }
  async function withLock(fn) {
    const start = Date.now();
    for (;;) {
      try { mkdirSync(lockDir, { mode: 0o700 }); break; }
      catch (e) {
        if (e?.code !== "EEXIST") fail("spend_ledger_unavailable");
        if (Date.now() - start > LOCK_WAIT_MS) fail("spend_ledger_locked");
        await sleep(15 + Math.floor(Math.random() * 20));
      }
    }
    try { return fn(); } finally { try { rmdirSync(lockDir); } catch {} }
  }
  const fresh = () => ({ schema: LEDGER_SCHEMA, spent_micro_usd: 0, attempts: 0, intents: {}, operations: {} });
  // The ledger is never created implicitly. It must be created once with initSpendLedger()
  // (explicit buyer approval). A missing ledger at startup or later fails closed instead of
  // silently starting from zero, which would reset the buyer's caps and forget used operations.
  const existing = () => { const l = readLedger(); if (l === null) fail("spend_ledger_missing"); return l; };

  return Object.freeze({
    // Startup check: the ledger must already exist and be valid. Never creates it.
    initialize: () => withLock(() => { existing(); return true; }),
    // Atomic: duplicate intent, duplicate operation, caps, reservation and counters in one locked durable write.
    reserve: (intent_id, rail, operation_id) => withLock(() => {
      if (!intentId(intent_id) || !Object.hasOwn(RAILS, rail) || !operationId(operation_id)) fail("invalid_reservation_request");
      const l = existing();
      if (Object.hasOwn(l.intents, intent_id)) return { approved: false, duplicate: true };
      if (Object.hasOwn(l.operations, operation_id)) return { approved: false, duplicate: true, duplicate_operation: true };
      if (l.spent_micro_usd + PRICE_MICRO_USD > maxTotalMicroUsd || l.attempts + 1 > maxAttempts) return { approved: false, cap: true };
      l.intents[intent_id] = { state: "reserved", rail, operation_id, reserved_at: now() };
      l.operations[operation_id] = intent_id;
      l.spent_micro_usd += PRICE_MICRO_USD; l.attempts += 1;
      writeLedger(l);
      return { approved: true, operation_id: l.intents[intent_id].operation_id };
    }),
    persist: (intent_id, record) => withLock(() => {
      const l = existing();
      const e = l.intents[intent_id];
      if (!e || e.state !== "reserved") return false;
      e.state = "signed"; e.signed_at = now();
      e.request = { url: record.url, method: record.method, body: record.body };
      e.payment_signature = record.payment_signature;
      writeLedger(l);
      return true;
    }),
    // Only a reservation that was never submitted is released. Signed records are kept for recovery.
    release: intent_id => withLock(() => {
      const l = readLedger();
      const e = l?.intents?.[intent_id];
      if (!e || e.state !== "reserved") return false;
      e.state = "released"; e.released_at = now();
      // Released before submission: the operation may be attempted again with a fresh quote.
      if (l.operations[e.operation_id] === intent_id) delete l.operations[e.operation_id];
      l.spent_micro_usd -= PRICE_MICRO_USD; l.attempts -= 1;
      writeLedger(l);
      return true;
    }),
    // Buyer-side private recovery material for ambiguous deliveries. Never exposed through MCP.
    readForRecovery: intent_id => { const e = readLedger()?.intents?.[intent_id]; return e?.state === "signed" ? structuredClone({ request: e.request, payment_signature: e.payment_signature }) : null; },
    snapshot: () => { const l = existing(); return { spent_micro_usd: l.spent_micro_usd, attempts: l.attempts, intents: Object.fromEntries(Object.entries(l.intents).map(([k, v]) => [k, v.state])), operations: { ...l.operations } }; },
  });
}

// Explicit one-time ledger creation. Refuses to overwrite an existing file, symlink or ledger.
export async function initSpendLedger(path) {
  if (typeof path !== "string" || !isAbsolute(path)) fail("spend_ledger_path_invalid");
  ledgerDirOk(path);
  const lockDir = path + ".lock";
  try { mkdirSync(lockDir, { mode: 0o700 }); } catch { fail("spend_ledger_locked_or_unavailable"); }
  try {
    try { lstatSync(path); fail("spend_ledger_already_exists"); } catch (e) { if (e?.code !== "ENOENT") throw e; }
    const fd = openSync(path, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | (FS.O_NOFOLLOW ?? 0), 0o600);
    try { const b = Buffer.from(JSON.stringify(freshLedger()), "utf8"); let off = 0; while (off < b.length) off += writeSync(fd, b, off); fsyncSync(fd); }
    finally { closeSync(fd); }
    const dfd = openSync(dirname(path), FS.O_RDONLY);
    try { fsyncSync(dfd); } finally { closeSync(dfd); }
  } finally { try { rmdirSync(lockDir); } catch {} }
  return true;
}
const freshLedger = () => ({ schema: LEDGER_SCHEMA, spent_micro_usd: 0, attempts: 0, intents: {}, operations: {} });

// ---------------------------------------------------------------- quote binding
function bindQuote(quote, pins) {
  if (!obj(quote) || !intentId(quote.intent_id) || !Object.hasOwn(RAILS, quote.rail) || quote.method !== "POST" ||
      quote.url !== RAILS[quote.rail] || !obj(quote.body) || typeof quote.body.kind !== "string" ||
      !Number.isSafeInteger(quote.expires_at) || quote.price_usd !== "0.01") fail("external_signer_quote_invalid");
  const a = quote.required?.accepts?.[0];
  if (quote.required?.x402Version !== 2 || !Array.isArray(quote.required.accepts) || quote.required.accepts.length !== 1 ||
      a.scheme !== "exact" || a.network !== NETWORK || a.amount !== ATOMIC || !sameAddress(a.asset, ASSET) ||
      !sameAddress(a.payTo, pins[quote.rail]) || quote.required.resource?.url !== RAILS[quote.rail]) fail("external_signer_quote_invalid");
  return Object.freeze({
    intent_id: quote.intent_id, rail: quote.rail, kind: quote.body.kind, amount_micro_usd: PRICE_MICRO_USD,
    asset: ASSET, network: NETWORK, pay_to: a.payTo, resource: quote.url, expires_at: quote.expires_at,
    sha256: quote.body.sha256, parent_record_sha256s: [...(quote.body.parent_record_sha256s ?? [])].sort(),
    operation_id: deriveOperationId({ rail: quote.rail, kind: quote.body.kind, sha256: quote.body.sha256, parent_record_sha256s: quote.body.parent_record_sha256s ?? [] }),
  });
}
const RESPONSE_KEYS = ["authorized", "intent_id", "operation_id", "rail", "pay_to", "amount", "network", "asset", "payment_payload"];
function checkSignerResponse(res, binding, required) {
  if (!obj(res) || res.authorized !== true) fail("external_signer_not_authorized");
  if (Object.keys(res).some(k => !RESPONSE_KEYS.includes(k)) || !RESPONSE_KEYS.every(k => Object.hasOwn(res, k))) fail("external_signer_response_mismatch");
  if (res.intent_id !== binding.intent_id || res.operation_id !== binding.operation_id || res.rail !== binding.rail || !sameAddress(res.pay_to, binding.pay_to) ||
      res.amount !== ATOMIC || res.network !== binding.network || !sameAddress(res.asset, binding.asset)) fail("external_signer_response_mismatch");
  const p = res.payment_payload;
  if (!obj(p) || !obj(p.payload) || !obj(p.payload.authorization)) fail("external_signer_response_mismatch");
  // The signed payment must carry the exact prepared terms and pay the pinned recipient.
  if (p.x402Version !== 2 || stable(p.accepted) !== stable(required.accepts[0]) ||
      (p.resource !== undefined && p.resource?.url !== binding.resource) ||
      !sameAddress(p.payload.authorization.to, binding.pay_to) || p.payload.authorization.value !== ATOMIC) fail("external_signer_response_mismatch");
  return p;
}

// ---------------------------------------------------------------- adapter
export function createExternalSignerAdapter({ target, token, ledger, pins, timeoutMs = SIGNER_TIMEOUT_MS, now = Date.now }) {
  const bindings = new Map(); // intent_id -> {binding, required}; in-process only
  // createWalletAdapter calls reserve, then createPaymentPayload(required), then persist, in order.
  // Serializing whole adapter calls keeps that pairing exact even when the MCP host issues
  // concurrent cdm_issue_evidence calls for different intents with identical terms.
  let tail = Promise.resolve();
  const serial = fn => { const run = tail.then(fn, fn); tail = run.then(() => {}, () => {}); return run; };
  let current = null; // intent reserved by the adapter call in progress
  const adapter = createWalletAdapter({
    reserveAuthorizedIntent: async quote => {
      const binding = bindQuote(quote, pins);
      if (binding.expires_at <= now()) return { approved: false };
      const r = await ledger.reserve(binding.intent_id, binding.rail, binding.operation_id);
      if (r.approved !== true) return { approved: false, duplicate: r.duplicate === true };
      bindings.set(binding.intent_id, { binding, required: structuredClone(quote.required) });
      current = binding.intent_id;
      return { approved: true, reserved: true, intent_id: binding.intent_id, operation_id: r.operation_id };
    },
    createPaymentPayload: async required => {
      const id = current; current = null;
      const entry = id === null ? undefined : bindings.get(id);
      if (!entry || stable(entry.required) !== stable(required)) fail("external_signer_quote_invalid");
      if (entry.binding.expires_at <= now()) fail("intent_expired_no_submission");
      if (target.kind === "unix") checkUnixSocket(target.socketPath);
      const res = await postSigner(target, { ...entry.binding, required: entry.required }, token, timeoutMs);
      bindings.delete(id); // consumed; release notifications for unknown bindings are harmless
      return checkSignerResponse(res, entry.binding, entry.required);
    },
    persistOriginalAuthorization: async record => ledger.persist(record.intent_id, record),
    releaseUnusedReservation: async info => { if (intentId(info?.intent_id)) { await ledger.release(info.intent_id); bindings.delete(info.intent_id); } },
  });
  const wrapped = quote => serial(() => { current = null; return adapter(quote); });
  wrapped.releaseUnusedReservation = info => serial(() => adapter.releaseUnusedReservation(info));
  wrapped.sessionUsage = adapter.sessionUsage;
  return wrapped;
}

// ---------------------------------------------------------------- CLI configuration
const intString = (v, code) => { if (typeof v !== "string" || !/^\d{1,15}$/.test(v)) fail(code); const n = Number(v); if (!Number.isSafeInteger(n)) fail(code); return n; };

// Returns null when the operator did not opt in (stock prepare/verify behavior).
// Throws a fixed code when opted in but anything is missing, invalid or unsafe (startup fails closed).
export async function configureExternalSignerFromEnv(env = process.env) {
  const flag = env[ENABLE_FLAG];
  if (flag === undefined || flag === "" || flag === "0") return null;
  if (flag !== "1") fail("external_signer_enable_flag_invalid");
  for (const name of REQUIRED_VARS) if (typeof env[name] !== "string" || env[name] === "") fail("external_signer_configuration_incomplete");
  const target = parseSignerTarget(env.CDM_EXTERNAL_SIGNER_URL);
  if (target.kind === "unix") checkUnixSocket(target.socketPath);
  const pins = {};
  for (const rail of Object.keys(RAILS)) {
    const pin = env[rail === "direct" ? "CDM_DIRECT_PAYTO" : "CDM_STRIPE_PAYTO"];
    if (!address(pin)) fail("invalid_configured_recipient");
    pins[rail] = pin;
  }
  const keys = privateJson(env.CDM_TRUSTED_KEYS_FILE, MAX_KEY_SNAPSHOT_BYTES, "trusted_key_snapshot_unsafe");
  let token;
  // Loopback TCP is reachable by any local process, so a bearer token is mandatory there.
  // A Unix socket relies on 0600 socket permissions; a token is optional but used if configured.
  const tokenConfigured = env.CDM_EXTERNAL_SIGNER_TOKEN_FILE !== undefined;
  if (target.kind === "tcp" && (!tokenConfigured || env.CDM_EXTERNAL_SIGNER_TOKEN_FILE === "")) fail("external_signer_token_required_for_tcp");
  if (tokenConfigured) {
    if (env.CDM_EXTERNAL_SIGNER_TOKEN_FILE === "") fail("external_signer_token_invalid");
    token = readPrivateFile(env.CDM_EXTERNAL_SIGNER_TOKEN_FILE, MAX_TOKEN_BYTES, "external_signer_token_file_unsafe").toString("utf8").trim();
    if (!/^[\x21-\x7e]{16,1024}$/.test(token)) fail("external_signer_token_invalid");
  }
  const timeoutMs = env.CDM_EXTERNAL_SIGNER_TIMEOUT_MS === undefined || env.CDM_EXTERNAL_SIGNER_TIMEOUT_MS === "" ? SIGNER_TIMEOUT_MS
    : intString(env.CDM_EXTERNAL_SIGNER_TIMEOUT_MS, "external_signer_timeout_invalid");
  if (timeoutMs < 100 || timeoutMs > 30_000) fail("external_signer_timeout_invalid");
  const ledger = createSpendLedger({
    path: env.CDM_SPEND_LEDGER_FILE,
    maxTotalMicroUsd: intString(env.CDM_MAX_TOTAL_MICRO_USD, "invalid_max_total_micro_usd"),
    maxAttempts: intString(env.CDM_MAX_ATTEMPTS, "invalid_max_attempts"),
  });
  await ledger.initialize();
  const authorizeAndSign = createExternalSignerAdapter({ target, token, ledger, pins, timeoutMs });
  return Object.freeze({ authorizeAndSign, pins: Object.freeze(pins), keys, ledger });
}

// CLI: node src/external-signer.mjs --init-ledger /absolute/path/ledger.json
// Creates a new empty ledger once, in an existing 0700 directory owned by the buyer. Never overwrites.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [flag, path, ...rest] = process.argv.slice(2);
  if (flag !== "--init-ledger" || !path || rest.length) {
    console.error("Usage: node src/external-signer.mjs --init-ledger /absolute/path/ledger.json");
    process.exitCode = 2;
  } else {
    try { await initSpendLedger(path); console.error("[cdm-mcp-v2] spend ledger initialized"); }
    catch (e) { console.error("[cdm-mcp-v2] ledger initialization refused: " + (/^[a-z_]+$/.test(String(e?.message)) ? e.message : "error")); process.exitCode = 1; }
  }
}
