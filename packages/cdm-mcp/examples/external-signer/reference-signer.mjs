// Buyer-owned reference external signer for @certifieddata/cdm-mcp (opt-in external signer mode).
//
// Runs as a SEPARATE process controlled by the buyer. The buyer's EVM private key is read here,
// from a buyer-private file, and never leaves this process: it is never sent to the MCP server,
// the model, MCP tool parameters, or CertifiedData. The signer listens only on loopback
// (127.0.0.1) or a Unix domain socket and signs only the exact one-cent Base USDC EIP-3009
// authorization for the pinned recipient of the requested rail.
//
// No dependencies: EIP-712 hashing and secp256k1 signing use node:crypto only.
import { createServer } from "node:http";
import { createPrivateKey, createPublicKey, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, unlinkSync, lstatSync } from "node:fs";
import { dirname, isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { readPrivateFile, createSpendLedger, initSpendLedger, deriveOperationId } from "../../src/external-signer.mjs";

export const NETWORK = "eip155:8453";
export const CHAIN_ID = 8453n;
export const ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"; // USDC on Base
export const ATOMIC = "10000"; // $0.01
export const RAILS = Object.freeze({ direct: "https://certifieddata.io/api/cdm/evidence", stripe: "https://certifieddata.io/api/cdm/stripe/evidence" });
const KINDS = ["research_report","generated_dataset","prediction","purchased_artifact","executed_task","delivered_document","ai_decision"];

// ---------------------------------------------------------------- keccak-256
const RC = [1n,0x8082n,0x800000000000808an,0x8000000080008000n,0x808bn,0x80000001n,0x8000000080008081n,0x8000000000008009n,0x8an,0x88n,0x80008009n,0x8000000an,0x8000808bn,0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,0x8000000000000080n,0x800an,0x800000008000000an,0x8000000080008081n,0x8000000000008080n,0x80000001n,0x8000000080008008n];
const ROT = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]];
const M64 = (1n << 64n) - 1n;
const rotl = (x, n) => n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64;
export function keccak256(input) {
  const rate = 136, msg = Buffer.from(input), padLen = rate - (msg.length % rate);
  const p = Buffer.concat([msg, Buffer.alloc(padLen)]);
  p[msg.length] ^= 0x01; p[p.length - 1] ^= 0x80;
  const s = new Array(25).fill(0n);
  for (let off = 0; off < p.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) s[i] ^= p.readBigUInt64LE(off + i * 8);
    for (const rc of RC) {
      const c = [0,1,2,3,4].map(x => s[x] ^ s[x+5] ^ s[x+10] ^ s[x+15] ^ s[x+20]);
      const d = [0,1,2,3,4].map(x => c[(x+4)%5] ^ rotl(c[(x+1)%5], 1));
      for (let i = 0; i < 25; i++) s[i] ^= d[i % 5];
      const b = new Array(25);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5*((2*x + 3*y) % 5)] = rotl(s[x + 5*y], ROT[x][y]);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) s[x + 5*y] = b[x + 5*y] ^ ((~b[(x+1)%5 + 5*y] & M64) & b[(x+2)%5 + 5*y]);
      s[0] ^= rc;
    }
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(s[i], i * 8);
  return out;
}

// ---------------------------------------------------------------- secp256k1 / EIP-3009
const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
const mod = (a, m = P) => ((a % m) + m) % m;
function inv(a, m) { let [r0, r1] = [mod(a, m), m], [s0, s1] = [1n, 0n]; while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; } return mod(s0, m); }
function add(p1, p2) {
  if (!p1) return p2; if (!p2) return p1;
  if (p1[0] === p2[0] && mod(-p1[1]) === p2[1]) return null;
  const l = p1[0] === p2[0] && p1[1] === p2[1] ? mod(3n * p1[0] * p1[0] * inv(2n * p1[1], P)) : mod((p2[1] - p1[1]) * inv(p2[0] - p1[0], P));
  const x = mod(l * l - p1[0] - p2[0]); return [x, mod(l * (p1[0] - x) - p1[1])];
}
function mul(k, pt) { let r = null, a = pt; while (k > 0n) { if (k & 1n) r = add(r, a); a = add(a, a); k >>= 1n; } return r; }
const hex32 = n => n.toString(16).padStart(64, "0");
const addrBuf = a => { if (!/^0x[0-9a-f]{40}$/i.test(String(a))) throw Error("invalid_address"); return Buffer.from(a.slice(2), "hex"); };
const uintBuf = v => { const n = BigInt(v); if (n < 0n) throw Error("invalid_uint"); return Buffer.from(hex32(n), "hex"); };

export function addressFromPublicKey(uncompressed) { // 0x04 || x || y
  return "0x" + keccak256(uncompressed.subarray(1)).subarray(12).toString("hex");
}
export function loadBuyerKey(path) {
  const raw = readPrivateFile(path, 256, "buyer_key_file_unsafe").toString("utf8").trim();
  const hex = raw.startsWith("0x") ? raw.slice(2) : raw;
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw Error("buyer_key_invalid");
  const der = Buffer.concat([Buffer.from("302e0201010420", "hex"), Buffer.from(hex, "hex"), Buffer.from("a00706052b8104000a", "hex")]);
  const privateKey = createPrivateKey({ key: der, format: "der", type: "sec1" });
  const jwk = createPublicKey(privateKey).export({ format: "jwk" });
  const pub = Buffer.concat([Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
  return { privateKey, publicKey: createPublicKey(privateKey), address: addressFromPublicKey(Buffer.concat([Buffer.from([4]), pub])) };
}

const DOMAIN_TYPEHASH = keccak256(Buffer.from("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"));
const AUTH_TYPEHASH = keccak256(Buffer.from("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"));
export function eip3009Digest(a) {
  const domain = keccak256(Buffer.concat([DOMAIN_TYPEHASH, keccak256(Buffer.from("USD Coin")), keccak256(Buffer.from("2")), uintBuf(CHAIN_ID), Buffer.concat([Buffer.alloc(12), addrBuf(ASSET)])]));
  const struct = keccak256(Buffer.concat([AUTH_TYPEHASH, Buffer.concat([Buffer.alloc(12), addrBuf(a.from)]), Buffer.concat([Buffer.alloc(12), addrBuf(a.to)]), uintBuf(a.value), uintBuf(a.validAfter), uintBuf(a.validBefore), Buffer.from(a.nonce.slice(2), "hex")]));
  return keccak256(Buffer.concat([Buffer.from("1901", "hex"), domain, struct]));
}
function recover(digest, r, s, recid) {
  const x = r + (recid >= 2 ? N : 0n); if (x >= P) return null;
  const y2 = mod(x * x * x + 7n); let y = powMod(y2, (P + 1n) / 4n); if (mod(y * y) !== y2) return null;
  if ((y & 1n) !== BigInt(recid & 1)) y = P - y;
  const R = [x, y], e = BigInt("0x" + digest.toString("hex"));
  const rInv = inv(r, N);
  const q = add(mul(mod(s * rInv, N), R), mul(mod(-e * rInv, N), G));
  return q;
}
function powMod(b, e, m = P) { let r = 1n; b = mod(b, m); while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; }

// RFC 6979 deterministic ECDSA nonce (HMAC-SHA256), computed locally in the buyer's signer.
function rfc6979(priv, digest) {
  const bx = Buffer.from(hex32(priv), "hex"), bh = Buffer.from(hex32(BigInt("0x" + digest.toString("hex")) % N), "hex");
  let v = Buffer.alloc(32, 1), k = Buffer.alloc(32, 0);
  const hm = (...parts) => createHmac("sha256", k).update(Buffer.concat(parts)).digest();
  k = hm(v, Buffer.from([0]), bx, bh); v = hm(v);
  k = hm(v, Buffer.from([1]), bx, bh); v = hm(v);
  for (;;) {
    v = hm(v);
    const t = BigInt("0x" + v.toString("hex"));
    if (t >= 1n && t < N) return t;
    k = hm(v, Buffer.from([0])); v = hm(v);
  }
}
export function signDigest(key, digest) {
  const jwk = key.privateKey.export({ format: "jwk" });
  const priv = BigInt("0x" + Buffer.from(jwk.d, "base64url").toString("hex"));
  const e = BigInt("0x" + digest.toString("hex"));
  for (let attempt = 0; attempt < 8; attempt++) {
    const nonce = rfc6979(priv, attempt === 0 ? digest : keccak256(Buffer.concat([digest, Buffer.from([attempt])])));
    const R = mul(nonce, G);
    const rr = R[0] % N; if (rr === 0n) continue;
    let ss = mod(inv(nonce, N) * (e + rr * priv), N); if (ss === 0n) continue;
    let recid = Number(R[1] & 1n) | (R[0] >= N ? 2 : 0);
    if (ss > N / 2n) { ss = N - ss; recid ^= 1; } // low-s
    const sig = "0x" + hex32(rr) + hex32(ss) + (27 + recid).toString(16);
    const q = recover(digest, rr, ss, recid);
    if (q && addressFromPublicKey(Buffer.concat([Buffer.from([4]), Buffer.from(hex32(q[0]), "hex"), Buffer.from(hex32(q[1]), "hex")])) === key.address) return sig;
  }
  throw Error("signature_recovery_failed");
}

// ---------------------------------------------------------------- request policy
const fail = code => { const e = new Error(code); e.code = code; throw e; };
const sameAddress = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const REQ_KEYS = ["intent_id","operation_id","rail","kind","sha256","parent_record_sha256s","amount_micro_usd","asset","network","pay_to","resource","expires_at","required"];

export function checkRequest(body, pins, now) {
  if (!body || typeof body !== "object" || Array.isArray(body) || Object.keys(body).some(k => !REQ_KEYS.includes(k)) || !REQ_KEYS.every(k => Object.hasOwn(body, k))) fail("invalid_request");
  if (!/^[0-9a-f]{32}$/.test(String(body.intent_id)) || !Object.hasOwn(RAILS, body.rail) || !KINDS.includes(body.kind)) fail("invalid_request");
  if (body.amount_micro_usd !== 10000 || body.network !== NETWORK || !sameAddress(body.asset, ASSET)) fail("terms_not_allowed");
  if (!sameAddress(body.pay_to, pins[body.rail]) || body.resource !== RAILS[body.rail]) fail("recipient_or_resource_not_pinned");
  if (!Number.isSafeInteger(body.expires_at) || body.expires_at <= now || body.expires_at > now + 60_000 ||
      Math.floor(body.expires_at / 1000) <= Math.floor(now / 1000)) fail("intent_expired_or_invalid");
  // The operation id must be exactly the canonical derivation from the artifact descriptor, so a
  // caller cannot dodge duplicate detection by inventing a fresh operation_id.
  if (!/^[0-9a-f]{64}$/.test(String(body.sha256)) || !Array.isArray(body.parent_record_sha256s) || body.parent_record_sha256s.length > 4 ||
      !body.parent_record_sha256s.every(x => /^[0-9a-f]{64}$/.test(String(x)))) fail("invalid_request");
  let expected;
  try { expected = deriveOperationId({ rail: body.rail, kind: body.kind, sha256: body.sha256, parent_record_sha256s: body.parent_record_sha256s }); } catch { fail("invalid_request"); }
  if (body.operation_id !== expected) fail("operation_id_mismatch");
  const req = body.required, a = req?.accepts?.[0];
  if (req?.x402Version !== 2 || !Array.isArray(req.accepts) || req.accepts.length !== 1 || req.resource?.url !== RAILS[body.rail] ||
      a?.scheme !== "exact" || a.network !== NETWORK || a.amount !== ATOMIC || !sameAddress(a.asset, ASSET) || !sameAddress(a.payTo, pins[body.rail]) ||
      !Number.isInteger(a.maxTimeoutSeconds) || a.maxTimeoutSeconds < 1 || a.maxTimeoutSeconds > 60 ||
      a.extra?.name !== "USD Coin" || a.extra?.version !== "2" || Object.keys(a.extra).length !== 2) fail("terms_not_allowed");
  return a;
}

export function createReferenceSigner({ keyFile, pins, token, ledgerFile, maxTotalMicroUsd, maxAttempts, transport = "tcp", host = "127.0.0.1", now = Date.now, log = () => {} }) {
  if (!["tcp", "unix"].includes(transport)) throw Error("invalid_transport");
  // Loopback TCP is reachable by any local process: bearer authentication is mandatory.
  if (transport === "tcp" && (typeof token !== "string" || token === "")) throw Error("signer_token_required_for_tcp");
  if (token !== undefined && (typeof token !== "string" || !/^[\x21-\x7e]{16,1024}$/.test(token))) throw Error("signer_token_invalid");
  if (!["127.0.0.1", "::1"].includes(host)) throw Error("signer_host_not_loopback");
  // Durable caps and duplicate protection inside the signer, independent of the MCP ledger.
  const ledger = createSpendLedger({ path: ledgerFile, maxTotalMicroUsd, maxAttempts, now });
  const key = loadBuyerKey(keyFile);
  for (const rail of ["direct", "stripe"]) if (!/^0x[0-9a-f]{40}$/i.test(String(pins?.[rail]))) throw Error("recipient_pins_required");
  const server = createServer((req, res) => {
    const reply = (status, obj) => { res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" }); res.end(JSON.stringify(obj)); };
    if (req.method !== "POST" || req.url !== "/authorize-and-sign") return reply(404, { authorized: false });
    // Only JSON bodies.
    const mediaType = String(req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
    if (mediaType !== "application/json") return reply(415, { authorized: false });
    if (transport === "tcp") {
      // Exact Host match for the bound loopback address and port (DNS rebinding defense).
      const port = req.socket.localPort;
      const expectedHost = (host === "::1" ? "[::1]" : "127.0.0.1") + ":" + port;
      if (req.headers.host !== expectedHost) return reply(421, { authorized: false });
    }
    if (token) {
      const got = Buffer.from(String(req.headers.authorization ?? "")), want = Buffer.from("Bearer " + token);
      if (got.length !== want.length || !timingSafeEqual(got, want)) return reply(401, { authorized: false });
    }
    const chunks = []; let n = 0;
    req.on("data", c => { n += c.length; if (n > 16384) { reply(413, { authorized: false }); req.destroy(); } else chunks.push(c); });
    req.on("end", async () => {
      if (res.writableEnded) return;
      let reserved = null;
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        const a = checkRequest(body, pins, now());
        const claim = await ledger.reserve(body.intent_id, body.rail, body.operation_id);
        if (claim.approved !== true) fail(claim.duplicate ? "duplicate_intent_or_operation" : "signer_spend_cap_reached");
        reserved = body.intent_id;
        const sec = Math.floor(now() / 1000);
        const validBefore = Math.min(sec + a.maxTimeoutSeconds, Math.floor(body.expires_at / 1000));
        const authorization = { from: key.address, to: a.payTo, value: ATOMIC, validAfter: String(sec - 5), validBefore: String(validBefore), nonce: "0x" + randomBytes(32).toString("hex") };
        const signature = signDigest(key, eip3009Digest(authorization));
        // Record the signed authorization durably before returning it; the operation stays blocked
        // until the buyer reconciles it.
        const payment_signature = Buffer.from(JSON.stringify({ signature, authorization }), "utf8").toString("base64");
        if (await ledger.persist(body.intent_id, { url: RAILS[body.rail], method: "POST", body: { operation_id: body.operation_id }, payment_signature }) !== true) fail("signer_ledger_persist_failed");
        reserved = null;
        log("[reference-signer] authorized intent " + body.intent_id + " rail " + body.rail);
        reply(200, { authorized: true, intent_id: body.intent_id, operation_id: body.operation_id, rail: body.rail, pay_to: body.pay_to, amount: ATOMIC, network: NETWORK, asset: ASSET,
          payment_payload: { x402Version: 2, resource: { url: RAILS[body.rail], mimeType: "application/json" }, accepted: a, payload: { signature, authorization } } });
      } catch (e) {
        if (reserved !== null) { try { await ledger.release(reserved); } catch {} }
        log("[reference-signer] refused: " + (typeof e.code === "string" ? e.code : typeof e.message === "string" && /^[a-z_]+$/.test(e.message) ? e.message : "invalid_request"));
        reply(403, { authorized: false });
      }
    });
  });
  server.requestTimeout = 5000;
  server.headersTimeout = 5000;
  return { server, address: key.address, ledger, ready: ledger.initialize() };
}

// Validate the Unix socket location before binding: absolute path without "..", parent directory
// 0700 and owned by this user. Remove an existing path only if it is a socket; never unlink a
// regular file or symlink.
export function prepareSocketPath(socketPath) {
  if (typeof socketPath !== "string" || !isAbsolute(socketPath) || socketPath.split("/").includes("..")) throw Error("signer_socket_path_invalid");
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  let dir;
  try { dir = lstatSync(dirname(socketPath)); } catch { throw Error("signer_socket_dir_unavailable"); }
  if (!dir.isDirectory() || (dir.mode & 0o077) !== 0 || (uid !== undefined && dir.uid !== uid)) throw Error("signer_socket_dir_unsafe");
  let st = null;
  try { st = lstatSync(socketPath); } catch (e) { if (e?.code !== "ENOENT") throw Error("signer_socket_path_invalid"); }
  if (st) {
    if (!st.isSocket()) throw Error("signer_socket_path_not_a_socket");
    unlinkSync(socketPath);
  }
  return socketPath;
}

// CLI: node reference-signer.mjs
//   SIGNER_KEY_FILE=/abs/buyer.key (0600)  SIGNER_DIRECT_PAYTO=0x..  SIGNER_STRIPE_PAYTO=0x..
//   SIGNER_PORT=8402 (loopback TCP; SIGNER_TOKEN_FILE required)  or SIGNER_SOCKET_PATH=/abs/dir/signer.sock (dir 0700)
//   SIGNER_TOKEN_FILE=/abs/token (0600; mandatory for TCP, optional for Unix socket)
//   SIGNER_SPEND_LEDGER_FILE=/abs/dir/signer-ledger.json (existing, initialized once)  or --ledger <path>
//   SIGNER_MAX_TOTAL_MICRO_USD=...  SIGNER_MAX_ATTEMPTS=...
// One-time ledger creation (explicit buyer action):
//   node reference-signer.mjs --init-ledger /abs/dir/signer-ledger.json
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const env = process.env;
  if (args[0] === "--init-ledger") {
    try {
      if (args.length !== 2) throw Error("usage");
      await initSpendLedger(args[1]);
      console.error("[reference-signer] spend ledger initialized");
    } catch (e) {
      console.error("[reference-signer] ledger initialization refused: " + (/^[a-z_]+$/.test(String(e?.message)) ? e.message : "error"));
      process.exitCode = 1;
    }
  } else try {
    const unix = !!env.SIGNER_SOCKET_PATH;
    if (!unix && !env.SIGNER_TOKEN_FILE) throw Error("signer_token_required_for_tcp");
    const token = env.SIGNER_TOKEN_FILE !== undefined ? readPrivateFile(env.SIGNER_TOKEN_FILE, 4096, "token_file_unsafe").toString("utf8").trim() : undefined;
    if (token !== undefined && !/^[\x21-\x7e]{16,1024}$/.test(token)) throw Error("signer_token_invalid");
    let ledgerFile = env.SIGNER_SPEND_LEDGER_FILE;
    if (args[0] === "--ledger" && args[1] && args.length === 2) ledgerFile = args[1];
    else if (args.length) throw Error("usage");
    const intEnv = (v) => (typeof v === "string" && /^\d{1,15}$/.test(v) ? Number(v) : NaN);
    const ref = createReferenceSigner({ keyFile: env.SIGNER_KEY_FILE, pins: { direct: env.SIGNER_DIRECT_PAYTO, stripe: env.SIGNER_STRIPE_PAYTO }, token,
      ledgerFile, maxTotalMicroUsd: intEnv(env.SIGNER_MAX_TOTAL_MICRO_USD), maxAttempts: intEnv(env.SIGNER_MAX_ATTEMPTS), transport: unix ? "unix" : "tcp",
      log: m => console.error(m) });
    await ref.ready; // fails closed if the ledger is missing, unsafe or corrupt; never creates it
    const { server, address } = ref;
    if (unix) {
      prepareSocketPath(env.SIGNER_SOCKET_PATH);
      server.listen(env.SIGNER_SOCKET_PATH, () => { chmodSync(env.SIGNER_SOCKET_PATH, 0o600); console.error("[reference-signer] listening on unix socket; payer " + address); });
    } else {
      const rawPort = env.SIGNER_PORT ?? "8402";
      if (!/^\d{1,5}$/.test(rawPort) || Number(rawPort) < 1 || Number(rawPort) > 65535) throw Error("signer_port_invalid");
      const port = Number(rawPort);
      server.listen(port, "127.0.0.1", () => console.error("[reference-signer] listening on 127.0.0.1:" + port + " (bearer token required); payer " + address));
    }
  } catch {
    console.error("[reference-signer] startup failed; check key file, pins, TCP token file, and that the spend ledger exists and is private.");
    process.exitCode = 1;
  }
}
