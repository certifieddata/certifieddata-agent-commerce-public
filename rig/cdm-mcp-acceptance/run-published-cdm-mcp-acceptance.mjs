#!/usr/bin/env node
// Funded acceptance test of the PUBLISHED npm package @certifieddata/cdm-mcp@0.2.0.
//
//   CDM_ACCEPTANCE_MODE=dry_run (default)  discovery, quotes, verification wiring; never signs or pays
//   CDM_ACCEPTANCE_MODE=pay               1 x $0.01 direct x402 + 1 x $0.01 Stripe stablecoin, $0.02 cap
//
// Started ONLY by launch-acceptance.mjs, which gives this process an explicit clean environment that never
// contains RIG_PAYER_PRIVATE_KEY (deleting it from process.env would not scrub /proc/self/environ on Linux).
// The launcher owns the isolated signer; this process only receives:
//   CDM_ACCEPTANCE_MODE          dry_run (default) | pay
//   CDM_ACCEPTANCE_INSTALL_DIR   clean install dir (outside the repo) holding node_modules/@certifieddata/cdm-mcp
//   CDM_ACCEPTANCE_SOCKET_PATH   0600 Unix socket of the isolated signer started by the launcher
//   CDM_ACCEPTANCE_TOKEN_FILE    0600 file holding the random per-run signer bearer token
//   CDM_ACCEPTANCE_SUMMARY_OUT   directory for the sanitized summary JSON
// The host wallet adapter (authorizeAndSign) reaches the signer over the socket; the key never enters here.
import { createHash, randomBytes, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { sanitize, assertSanitized, redactString, txRef, addressSuffix } from "./sanitize.mjs";

const here = dirname(fileURLToPath(import.meta.url));
export const PACKAGE = "@certifieddata/cdm-mcp";
export const VERSION = "0.2.0";
export const EXPECTED_SHA1 = "a3167c9e5cc64447fba5130c338109c2c211b1d0";
export const EXPECTED_INTEGRITY = "sha512-PNHbY4ZS8XMC6qDsozeJVMbZwcDAIRAXugqyTbEAet5yCm0pw4Gxl6awpWBTn0sruOmSoMiyaBpusTB0Vnr3GQ==";
export const PINS = Object.freeze({ direct: "0xf643f75b1c7cf5ddb2fc673ce9e938072d47be35", stripe: "0xd0434c08757fff48b8aee902d1863da4340eebb8" });
export const CAP_MICRO_USD = 20_000;
export const MAX_SESSION_ATTEMPTS = 2;
const ORIGIN = "https://certifieddata.io";
const KEYS_URL = ORIGIN + "/.well-known/signing-keys.json";
const USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const BASE_RPC_URL = process.env.BASE_RPC_URL || "https://mainnet.base.org";
const PRICE_ATOMIC = 10_000n;

const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sameAddr = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();

// ---------------------------------------------------------------- isolated signer client
export function signerRequest(socketPath, message, timeoutMs = 30_000) {
  return new Promise((resolve, reject) => {
    const sock = connect(socketPath);
    let buf = "";
    const timer = setTimeout(() => { sock.destroy(); reject(new Error("signer_timeout")); }, timeoutMs);
    sock.on("connect", () => sock.write(JSON.stringify(message) + "\n"));
    sock.on("data", (c) => { buf += c.toString("utf8"); });
    sock.on("end", () => { clearTimeout(timer); try { resolve(JSON.parse(buf)); } catch { reject(new Error("signer_bad_reply")); } });
    sock.on("error", (e) => { clearTimeout(timer); reject(new Error("signer_unavailable:" + e.code)); });
  });
}

/** Attach to the isolated signer that launch-acceptance.mjs started. Never spawns a signer or touches a key. */
export function connectIsolatedSigner({ socketPath, tokenFile }) {
  if (!socketPath || !tokenFile) throw new Error("launcher_signer_connection_required");
  const st = statSync(socketPath);
  if (!st.isSocket()) throw new Error("signer_socket_invalid");
  const token = readFileSync(tokenFile, "utf8").trim();
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error("signer_token_invalid");
  return { socketPath, token, socketMode: st.mode & 0o777, call: (msg) => signerRequest(socketPath, { token, ...msg }) };
}

/** Inspect this process's own initial environment as the kernel recorded it (/proc/self/environ on Linux). */
export function inspectOwnEnviron() {
  const inProcessEnv = "RIG_PAYER_PRIVATE_KEY" in process.env;
  let procfs = null;
  try { procfs = readFileSync("/proc/self/environ", "utf8").split("\0").some((e) => e.startsWith("RIG_PAYER_PRIVATE_KEY=")); } catch { procfs = null; }
  return { pid: process.pid, key_in_process_env: inProcessEnv, key_in_procfs_environ: procfs };
}

// ---------------------------------------------------------------- published package
export function inspectPublishedInstall(dir) {
  const pkgDir = join(dir, "node_modules", "@certifieddata", "cdm-mcp");
  const pkg = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8"));
  if (pkg.name !== PACKAGE || pkg.version !== VERSION) throw new Error("published_package_version_mismatch");
  const files = {};
  for (const f of ["src/server.mjs", "src/commerce.mjs", "src/wallet-adapter.mjs", "src/vendor/custody.mjs", "src/vendor/verify.mjs"]) {
    files[f] = "sha256:" + sha256(readFileSync(join(pkgDir, f)));
  }
  return { pkgDir, name: pkg.name, version: pkg.version, file_sha256: files };
}

export async function loadPublished(pkgDir) {
  const imp = (p) => import(pathToFileURL(join(pkgDir, p)).href);
  const sdkRoot = join(pkgDir, "..", "..", "@modelcontextprotocol", "sdk", "dist", "esm");
  return {
    server: await imp("src/server.mjs"),
    wallet: await imp("src/wallet-adapter.mjs"),
    custody: await imp("src/vendor/custody.mjs"),
    Client: (await import(pathToFileURL(join(sdkRoot, "client", "index.js")).href)).Client,
    InMemoryTransport: (await import(pathToFileURL(join(sdkRoot, "inMemory.js")).href)).InMemoryTransport,
  };
}

async function fetchJson(url) {
  const r = await fetch(url, { redirect: "error", cache: "no-store", signal: AbortSignal.timeout(30_000), headers: { accept: "application/json" } });
  if (r.status !== 200) throw new Error("fetch_failed_" + r.status);
  return r.json();
}

// ---------------------------------------------------------------- on-chain (Base)
async function rpc(method, params) {
  const r = await fetch(BASE_RPC_URL, { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(30_000) });
  const j = await r.json();
  if (j.error) throw new Error("rpc_error");
  return j.result;
}
async function usdcBalance(addr) {
  return BigInt(await rpc("eth_call", [{ to: USDC, data: "0x70a08231" + addr.toLowerCase().slice(2).padStart(64, "0") }, "latest"]));
}
async function receiptFor(tx) {
  for (let i = 0; i < 20; i++) {
    const r = await rpc("eth_getTransactionReceipt", [tx]).catch(() => null);
    if (r) return r;
    await sleep(3000);
  }
  return null;
}
const usdcTransfers = (receipt) => (receipt?.logs ?? [])
  .filter((l) => l.address?.toLowerCase() === USDC && l.topics?.[0] === TRANSFER_TOPIC && l.topics.length === 3)
  .map((l) => ({ from: "0x" + l.topics[1].slice(-40), to: "0x" + l.topics[2].slice(-40), value: BigInt(l.data) }));

// Exercise modified custody using actual local bytes, not placeholder digests. No payment tools are called.
export async function checkModifiedCustody({ custody, keys, call, evidence, originalBytes }) {
  const original = sha256(originalBytes);
  const patch = Buffer.from("\nlocal custody acceptance modification", "utf8");
  const modifiedBytes = Buffer.concat([originalBytes, patch]);
  const modified = sha256(modifiedBytes);
  const patchDigest = sha256(patch);
  const agent = () => generateKeyPairSync("ed25519");
  const [A, B, C, outsider] = [agent(), agent(), agent(), agent()];
  const root = custody.initCustody(evidence, keys);
  const ab = custody.acceptHandoff(root, custody.proposeHandoff(root, keys, original, A.privateKey, B.publicKey), keys, original, B.privateKey);
  const proposal = custody.proposeHandoff(ab, keys, modified, B.privateKey, C.publicKey, { patchSha256: patchDigest });
  const abc = custody.acceptHandoff(ab, proposal, keys, modified, C.privateKey);
  const pin = abc.entries[1].link_sha256;
  const verify = (chain, current = modified, originalDigest = original) =>
    call("cdm_verify_custody", { chain, current_sha256: current, original_sha256: originalDigest, expected_tip: pin });
  const rejected = (r) => r.isError === true || r.json?.verified === false;
  const throws = (fn, message) => {
    try { fn(); return false; } catch (e) { return e?.message === message; }
  };

  const v = await verify(abc);
  const entry = v.json?.entries?.[1];
  const originalEvidence = await call("cdm_verify_evidence", { evidence, artifact_sha256: original });
  const changedEvidence = await call("cdm_verify_evidence", { evidence, artifact_sha256: modified });
  const wrongCurrent = await verify(abc, original);
  const wrongOriginal = await verify(abc, modified, modified);
  const tampered = structuredClone(abc);
  tampered.entries[1].payload.patch_sha256 = sha256(Buffer.concat([patch, Buffer.from("tampered")]));
  const wrongPatch = await verify(tampered);
  const truncated = await verify(ab, original);

  return {
    lineage: !v.isError && v.json?.verified === true && v.json?.handoffs === 2 && v.json?.changes === 1 &&
      v.json?.issuer_signature_verified === true && v.json?.root_artifact_bytes_verified === true &&
      v.json?.current_artifact_bytes_verified === true && v.json?.tip_pinned === true &&
      v.json?.entries?.[0]?.relation === "unchanged" && entry?.relation === "modified" &&
      entry.before_sha256 === original && entry.after_sha256 === modified && v.json?.tip_sha256 === pin &&
      original !== modified && ab.entries.length === 1 && root.entries.length === 0,
    // A verifier checks the signed patch commitment, not the patch bytes or semantic correctness.
    // Here the owner independently hashes the actual patch bytes and compares the signed commitment.
    patch_commitment: entry?.patch_sha256 === sha256(patch) && entry?.patch_bytes_verified === false &&
      entry.patch_sha256 !== sha256(Buffer.concat([patch, Buffer.from("tampered")])) && rejected(wrongPatch),
    digest_binding: originalEvidence.json?.verified === true && !originalEvidence.isError &&
      rejected(changedEvidence) && rejected(wrongCurrent) && rejected(wrongOriginal),
    unauthorized_rejected: throws(() => custody.proposeHandoff(ab, keys, modified, outsider.privateKey, C.publicKey), "Sender is not prior recipient") &&
      throws(() => custody.acceptHandoff(ab, proposal, keys, modified, outsider.privateKey), "Not the intended recipient key") &&
      throws(() => custody.acceptHandoff(ab, proposal, keys, original, C.privateKey), "Received artifact bytes do not match proposal") &&
      rejected(truncated),
  };
}

// ---------------------------------------------------------------- main
export async function runAcceptance({ mode = "dry_run", publishedDir, resultsDir, signerConnection, env = process.env, fetchKeys = () => fetchJson(KEYS_URL) } = {}) {
  const checks = [];
  const secrets = [];
  // Every console line goes through redactString, so error details can never leak a secret to stdout/job logs.
  const add = (id, name, status, detail = "") => {
    const safeName = redactString(String(name), secrets), safeDetail = redactString(String(detail ?? ""), secrets);
    checks.push({ id, name: safeName, status, detail: safeDetail });
    console.log(redactString((status === "pass" ? "PASS " : status === "fail" ? "FAIL " : "SKIP ") + id + " - " + safeName + (safeDetail ? "  [" + safeDetail + "]" : ""), secrets));
  };
  const purchases = [];
  const summary = { schema: "cdm-mcp-published-acceptance.v1", package: PACKAGE + "@" + VERSION, mode, started_at: new Date().toISOString(),
    framing: "Internal self-test by CertifiedData against its own live endpoint with its own test wallet. Not independent adoption and not Transaction Zero." };

  // 1. This process must never have had the payer key in its environment (checked against process.env and
  //    the kernel's record in /proc/self/environ). If it did, refuse before doing anything else.
  const own = inspectOwnEnviron();
  const keyEverPresent = own.key_in_process_env || own.key_in_procfs_environ === true;

  let signer = null;
  try {
    if (!["dry_run", "pay"].includes(mode)) throw new Error("invalid_mode");
    if (keyEverPresent) { add("isolation.harness_env", "Payer key never present in the harness/MCP process environment", "fail", "RIG_PAYER_PRIVATE_KEY found in this process"); throw new Error("payer_key_in_harness_environment"); }
    if (env.CDM_ACCEPTANCE_TEST_THROW) throw new Error("test_error " + env.CDM_ACCEPTANCE_TEST_THROW);

    // 2. Published package identity (the workflow verified tarball SHA-1/SHA-512 before any secret existed).
    const info = inspectPublishedInstall(publishedDir);
    const record = join(publishedDir, "tarball-integrity.json");
    const tarball = existsSync(record) ? JSON.parse(readFileSync(record, "utf8")) : null;
    const tarballOk = tarball ? tarball.sha1 === EXPECTED_SHA1 && tarball.integrity === EXPECTED_INTEGRITY : null;
    summary.published_package = { name: info.name, version: info.version, expected_sha1: EXPECTED_SHA1, expected_integrity: EXPECTED_INTEGRITY,
      tarball_verified_before_secrets: tarballOk, file_sha256: info.file_sha256 };
    add("package.installed", "Installed package is " + PACKAGE + "@" + VERSION, "pass", "version " + info.version);
    add("package.tarball", "Tarball SHA-1 and SHA-512 match the published 0.2.0",
      tarballOk === true ? "pass" : tarballOk === false ? "fail" : "skip",
      tarballOk === true ? "verified in the workflow before secrets" : tarballOk === false ? "recorded tarball hashes differ" : "no workflow tarball record (local run)");
    add("isolation.harness_env", "Payer key never present in the harness/MCP process environment (process.env and /proc/self/environ)", "pass",
      "process.env clean, /proc/self/environ " + (own.key_in_procfs_environ === null ? "unavailable" : "clean"));

    // 3. Attach to the isolated signer started by the launcher (the only process that holds the key).
    signer = connectIsolatedSigner(signerConnection ?? { socketPath: env.CDM_ACCEPTANCE_SOCKET_PATH, tokenFile: env.CDM_ACCEPTANCE_TOKEN_FILE });
    secrets.push(signer.token);
    add("isolation.socket_mode", "Signer Unix socket is mode 0600", signer.socketMode === 0o600 ? "pass" : "fail", "mode " + signer.socketMode.toString(8));
    const bad = await signerRequest(signer.socketPath, { token: "wrong" + "0".repeat(32), op: "status" });
    add("isolation.token", "Signer rejects requests without the per-run bearer token", bad?.ok === false && bad.code === "unauthorized" ? "pass" : "fail");
    const st = await signer.call({ op: "status" });
    const payer = st?.payer_address ?? null;
    if (mode === "pay") add("signer.key", "Isolated signer holds the payer key; harness never had it",
      st?.has_key === true && !keyEverPresent ? "pass" : "fail",
      payer ? "payer ..." + payer.slice(-4) : "no payer");

    // 4. Load the published package only now.
    const keys = await fetchKeys();
    const pub = await loadPublished(info.pkgDir);
    const counters = { reserve_calls: 0, signer_sign_requests: 0, signer_signed: 0 };
    const authorizedIntents = new Set();
    const settlements = []; // {rail, status, tx, replayed}; private to this process
    let merchantFetchCalls = 0;
    const observedFetch = async (url, init) => {
      merchantFetchCalls += 1;
      const res = await fetch(url, init);
      const h = init?.headers ?? {};
      if (init?.method === "POST" && (h["PAYMENT-SIGNATURE"] || h["payment-signature"])) {
        let tx = null, replayed = null;
        try { const j = await res.clone().json(); tx = j?.payment?.transaction ?? null; replayed = j?.payment?.replayed ?? null; } catch { /* recorded as missing */ }
        settlements.push({ url: String(url), status: res.status, tx, replayed });
      }
      return res;
    };

    const config = { pins: { ...PINS }, keys, fetchImpl: observedFetch };
    let adapter = null;
    if (mode === "pay" && st?.has_key) {
      let pendingQuote = null;
      const persisted = new Map();
      adapter = pub.wallet.createWalletAdapter({
        maxSessionMicroUsd: CAP_MICRO_USD,
        maxSessionAttempts: MAX_SESSION_ATTEMPTS,
        reserveAuthorizedIntent: async (quote) => {
          counters.reserve_calls += 1;
          if (authorizedIntents.has(quote.intent_id)) return { approved: false };
          authorizedIntents.add(quote.intent_id);
          pendingQuote = quote;
          return { approved: true, reserved: true, intent_id: quote.intent_id, operation_id: "acceptance-" + quote.rail + "-" + quote.body.sha256 };
        },
        createPaymentPayload: async (required) => {
          const quote = pendingQuote;
          pendingQuote = null;
          if (!quote || JSON.stringify(quote.required) !== JSON.stringify(required)) throw new Error("quote_context_missing");
          counters.signer_sign_requests += 1;
          const res = await signer.call({ op: "sign", quote });
          if (!res?.ok) throw new Error(typeof res?.code === "string" ? res.code : "signer_refused");
          counters.signer_signed += 1;
          return res.payload;
        },
        persistOriginalAuthorization: async (rec) => { persisted.set(rec.intent_id, true); return true; }, // memory only, never exported
      });
      config.authorizeAndSign = adapter;
    }

    const server = pub.server.createServer(config);
    const client = new pub.Client({ name: "cdm-mcp-published-acceptance", version: "1.0.0" });
    const [ta, tb] = pub.InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(ta), client.connect(tb)]);
    const call = async (name, args = {}) => {
      const r = await client.callTool({ name, arguments: args });
      let json = null;
      try { json = JSON.parse(r.content?.[0]?.text ?? "null"); } catch { /* non-json */ }
      return { isError: r.isError === true, json };
    };
    const tools = (await client.listTools()).tools.map((t) => t.name).sort();
    summary.tools = tools;
    const issueEnabled = tools.includes("cdm_issue_evidence");
    if (mode === "dry_run") add("tools.default_off", "Payment tool is not registered in dry run", issueEnabled ? "fail" : "pass", tools.join(","));
    else add("tools.host_enabled", "Payment tool registered only because the host injected authorizeAndSign", issueEnabled ? "pass" : "fail", tools.join(","));

    // 5. Discovery and quotes on both rails.
    const disc = await call("cdm_discover");
    for (const rail of ["direct", "stripe"]) {
      const r = (disc.json?.rails ?? []).find((x) => x.rail === rail);
      add("discover." + rail, "cdm_discover lists " + rail + " payable at $0.01 with the recipient pin configured",
        !disc.isError && r?.payable === true && r?.price_usd === "0.01" && r?.recipient_pin_configured === true ? "pass" : "fail",
        "payable " + r?.payable + ", price " + r?.price_usd + ", pin configured " + r?.recipient_pin_configured);
    }
    const artifacts = { direct: randomBytes(32), stripe: randomBytes(32), third: randomBytes(32) };
    const digests = Object.fromEntries(Object.entries(artifacts).map(([rail, bytes]) => [rail, sha256(bytes)]));
    if (digests.direct === digests.stripe) throw new Error("digest_collision");
    const quotes = {};
    for (const rail of ["direct", "stripe"]) {
      const q = await call("cdm_prepare_evidence", { rail, kind: "executed_task", sha256: digests[rail] });
      quotes[rail] = q.json;
      const payTo = q.json?.required?.accepts?.[0]?.payTo;
      add("prepare." + rail, "cdm_prepare_evidence returns an unsigned $0.01 quote for " + rail + " to the pinned recipient",
        !q.isError && q.json?.status === "unsigned_intent" && q.json?.price_usd === "0.01" && sameAddr(payTo, PINS[rail]) ? "pass" : "fail",
        "status " + (q.json?.status ?? q.json?.code) + ", payee " + (addressSuffix(payTo) ?? "missing") + " (expected ..." + PINS[rail].slice(-4) + ")");
    }

    if (mode === "dry_run") {
      for (const rail of ["direct", "stripe"]) add("purchase." + rail, "Funded $0.01 purchase on " + rail, "skip", "dry run: nothing signed or paid");
      add("spend.zero", "Dry run made no signer calls", counters.signer_sign_requests === 0 ? "pass" : "fail");
    } else if (!issueEnabled) {
      add("purchase.direct", "Funded purchases", "fail", "payment tool unavailable");
    } else {
      // 6. Funded purchases: one per rail, zero automatic retries.
      const balanceBefore = payer ? await usdcBalance(payer).catch(() => null) : null;
      for (const rail of ["direct", "stripe"]) {
        const before = (await signer.call({ op: "status" })).usage;
        const sIdx = settlements.length;
        const res = await call("cdm_issue_evidence", { intent_id: quotes[rail]?.intent_id });
        const after = (await signer.call({ op: "status" })).usage;
        const j = res.json ?? {};
        const ok = !res.isError && j.status === "verified_delivery" && j.rail === rail && j.replayed === false;
        const s = settlements.slice(sIdx).find((x) => x.status === 200) ?? null;
        purchases.push({ rail, intent_id: quotes[rail]?.intent_id, digest: digests[rail], status: j.status ?? j.code ?? "error",
          evidence: ok ? j.evidence : null, tx: ok ? s?.tx ?? null : null, signatures_before: before.signatures, signatures_after: after.signatures });
        add("purchase." + rail, "One $0.01 purchase on " + rail + " via published cdm_issue_evidence; evidence delivered and verified by the package",
          ok ? "pass" : "fail", "status " + (j.status ?? j.code ?? "error") + ", signer signatures " + before.signatures + " -> " + after.signatures);
        if (!ok) break; // never retry a payment automatically
      }
      const delivered = purchases.filter((p) => p.evidence);

      // 7. Settlement per rail, from the merchant response and the Base receipt.
      for (const p of delivered) {
        const txOk = typeof p.tx === "string" && /^0x[0-9a-fA-F]{64}$/.test(p.tx);
        const receipt = txOk ? await receiptFor(p.tx) : null;
        const t = usdcTransfers(receipt);
        const match = t.filter((x) => sameAddr(x.from, payer) && sameAddr(x.to, PINS[p.rail]) && x.value === PRICE_ATOMIC);
        const ok = txOk && receipt?.status === "0x1" && t.length === 1 && match.length === 1;
        p.settlement_tx_ref = txRef(p.tx);
        p.onchain_settled = ok;
        add("settlement." + p.rail, "The " + p.rail + " payment settled on Base: exactly $0.01 USDC from the payer to the pinned " + p.rail + " recipient",
          ok ? "pass" : "fail", "tx " + (p.settlement_tx_ref ?? "missing") + ", receipt " + (receipt?.status ?? "missing") + ", USDC transfers " + t.length + ", matching " + match.length +
          (p.rail === "stripe" ? "; on-chain amount received by the Stripe rail recipient is the full $0.01" : ""));
      }
      if (delivered.length === 2) {
        add("settlement.distinct_transactions", "The two rails settled in two distinct transactions", purchases[0].tx && purchases[1].tx && purchases[0].tx !== purchases[1].tx ? "pass" : "fail");
        const balanceAfter = payer ? await usdcBalance(payer).catch(() => null) : null;
        add("settlement.balance", "Payer USDC balance fell by exactly $0.02 across both rails",
          balanceBefore !== null && balanceAfter !== null && balanceBefore - balanceAfter === 2n * PRICE_ATOMIC ? "pass" : "fail",
          "delta atomic " + (balanceBefore !== null && balanceAfter !== null ? String(balanceBefore - balanceAfter) : "unavailable"));
      }

      // 8. Offline verification of delivered evidence.
      for (const p of delivered) {
        const v = await call("cdm_verify_evidence", { evidence: p.evidence, artifact_sha256: p.digest });
        const wrong = await call("cdm_verify_evidence", { evidence: p.evidence, artifact_sha256: sha256("wrong-" + p.digest) });
        const wrongRejected = wrong.isError || wrong.json?.verified === false;
        const verified = !v.isError && v.json?.verified !== false;
        add("verify." + p.rail, "Delivered " + p.rail + " evidence verifies offline with cdm_verify_evidence against /.well-known/signing-keys.json; wrong digest rejected",
          verified && wrongRejected ? "pass" : "fail", "verified " + verified + ", wrong digest rejected " + wrongRejected);
      }

      // 9. Duplicate-charge prevention: replay each paid intent.
      for (const p of delivered) {
        const before = (await signer.call({ op: "status" })).usage;
        const sIdx = settlements.length;
        const bal = payer ? await usdcBalance(payer).catch(() => null) : null;
        const r = await call("cdm_issue_evidence", { intent_id: p.intent_id });
        const after = (await signer.call({ op: "status" })).usage;
        const balAfter = payer ? await usdcBalance(payer).catch(() => null) : null;
        add("duplicate.paid_intent." + p.rail, "Replaying the already-paid " + p.rail + " intent_id is rejected with no signer call and no second charge",
          r.isError && after.signatures === before.signatures && settlements.length === sIdx && (bal === null || balAfter === null || bal === balAfter) ? "pass" : "fail",
          "code " + (r.json?.code ?? "none") + ", signatures " + before.signatures + " -> " + after.signatures + ", paid requests sent " + (settlements.length - sIdx));
      }

      // 10. Hard $0.02 cap: a third purchase attempt must be blocked before signing.
      if (delivered.length === 2) {
        const q3 = await call("cdm_prepare_evidence", { rail: "direct", kind: "executed_task", sha256: digests.third });
        const before = (await signer.call({ op: "status" })).usage;
        const sIdx = settlements.length;
        const bal = payer ? await usdcBalance(payer).catch(() => null) : null;
        const r3 = q3.json?.intent_id ? await call("cdm_issue_evidence", { intent_id: q3.json.intent_id }) : { isError: true, json: q3.json };
        const after = (await signer.call({ op: "status" })).usage;
        const balAfter = payer ? await usdcBalance(payer).catch(() => null) : null;
        const usage = adapter.sessionUsage();
        add("cap.third_attempt", "A third purchase is blocked by the $0.02 / 2-attempt session cap before signing or sending",
          r3.isError && after.signatures === before.signatures && after.signatures === 2 && settlements.length === sIdx && (bal === null || balAfter === null || bal === balAfter) ? "pass" : "fail",
          "code " + (r3.json?.code ?? "none") + ", signatures " + before.signatures + " -> " + after.signatures + ", adapter spent micro-USD " + usage.spent_micro_usd + ", attempts " + usage.attempts);
        // Defense in depth: the isolated signer itself refuses a third signature even if asked directly.
        const direct = await signer.call({ op: "sign", quote: { ...(q3.json ?? {}), intent_id: randomBytes(16).toString("hex"), expires_at: Date.now() + 30_000 } });
        add("cap.signer_independent", "The isolated signer independently refuses any signature beyond the $0.02 cap",
          direct?.ok === false ? "pass" : "fail", "signer code " + (direct?.code ?? "signed"));
      } else add("cap.third_attempt", "A third purchase is blocked by the $0.02 / 2-attempt session cap before signing or sending", "skip", "both purchases did not deliver");

      // 11. Offline Agent A -> B -> C custody on one newly issued evidence record.
      const root = delivered[0];
      if (root) {
        try {
          const agent = () => { const kp = generateKeyPairSync("ed25519"); return { priv: kp.privateKey, pub: kp.publicKey.export({ type: "spki", format: "pem" }) }; };
          const [A, B, C] = [agent(), agent(), agent()];
          const c0 = pub.custody.initCustody(root.evidence, keys);
          const c1 = pub.custody.acceptHandoff(c0, pub.custody.proposeHandoff(c0, keys, root.digest, A.priv, B.pub), keys, root.digest, B.priv);
          const c2 = pub.custody.acceptHandoff(c1, pub.custody.proposeHandoff(c1, keys, root.digest, B.priv, C.pub), keys, root.digest, C.priv);
          const v = await call("cdm_verify_custody", { chain: c2, current_sha256: root.digest, original_sha256: root.digest });
          const tampered = structuredClone(c2);
          tampered.entries[1].payload.claimed_at = new Date(Date.parse(tampered.entries[1].payload.claimed_at) + 1000).toISOString();
          const t = await call("cdm_verify_custody", { chain: tampered, current_sha256: root.digest });
          const tamperRejected = t.isError || t.json?.verified === false;
          add("custody.a_b_c", "Offline Agent A -> B -> C custody chain on newly issued " + root.rail + " evidence verifies with published custody.mjs + cdm_verify_custody ($0.00); tampered entry rejected",
            !v.isError && v.json?.verified === true && v.json?.handoffs === 2 && tamperRejected ? "pass" : "fail",
            "verified " + v.json?.verified + ", handoffs " + v.json?.handoffs + ", tamper rejected " + tamperRejected);
        } catch (e) {
          add("custody.a_b_c", "Offline Agent A -> B -> C custody chain", "fail", "error " + redactString(String(e?.message ?? e), secrets).slice(0, 120));
        }
      } else add("custody.a_b_c", "Offline Agent A -> B -> C custody chain", "skip", "no evidence delivered");

      // 12. Modified handoffs must remain entirely local, even after the paid budget is exhausted.
      if (root) {
        const before = { signer: (await signer.call({ op: "status" })).usage, adapter: adapter.sessionUsage(),
          counters: { ...counters }, paid: settlements.length, fetches: merchantFetchCalls };
        try {
          const results = await checkModifiedCustody({ custody: pub.custody, keys, call, evidence: root.evidence, originalBytes: artifacts[root.rail] });
          add("custody.modified.lineage", "Modified A -> B -> C preserves original signed evidence and verifies original/current digests and pinned tip", results.lineage ? "pass" : "fail");
          add("custody.modified.patch", "Signed patch commitment matches locally hashed patch bytes; tampering rejected (verifier does not verify patch contents)", results.patch_commitment ? "pass" : "fail");
          add("custody.modified.digest", "Original evidence cannot certify changed bytes; wrong root and current digests rejected", results.digest_binding ? "pass" : "fail");
          add("custody.modified.authorization", "Wrong sender, wrong recipient, substituted bytes and truncation rejected", results.unauthorized_rejected ? "pass" : "fail");
        } catch (e) {
          add("custody.modified.error", "Modified custody checks completed", "fail", redactString(String(e?.message ?? e), secrets).slice(0, 120));
        }
        const after = { signer: (await signer.call({ op: "status" })).usage, adapter: adapter.sessionUsage(),
          counters: { ...counters }, paid: settlements.length, fetches: merchantFetchCalls };
        add("custody.modified.free", "Modified custody and verification incur $0.00: no new wallet calls, payment submissions, or merchant requests",
          JSON.stringify(before) === JSON.stringify(after) ? "pass" : "fail");
      } else add("custody.modified.lineage", "Modified custody test requires delivered evidence", "fail", "no evidence delivered");

      summary.signer_usage = (await signer.call({ op: "status" })).usage;
      summary.adapter_session_usage = adapter.sessionUsage();
    }
    summary.signer_requests = counters;
    await client.close();
    await server.close();
  } catch (e) {
    add("run.error", "Acceptance run completed without unexpected errors", "fail", "error " + redactString(String(e?.message ?? e), secrets).slice(0, 160));
  } finally {
    // The launcher owns and stops the signer.
  }

  summary.purchases = purchases.map((p) => ({ rail: p.rail, status: p.status, evidence_delivered: !!p.evidence,
    settlement_tx_ref: p.settlement_tx_ref ?? null, onchain_settled: p.onchain_settled ?? null,
    signer_signatures_before: p.signatures_before, signer_signatures_after: p.signatures_after }));
  summary.checks = checks;
  summary.finished_at = new Date().toISOString();
  summary.overall = checks.some((c) => c.status === "fail") ? "fail" : "pass";
  const clean = sanitize(summary, secrets);
  const text = JSON.stringify(clean, null, 2) + "\n";
  assertSanitized(text, secrets);
  mkdirSync(resultsDir, { recursive: true });
  const out = join(resultsDir, "cdm-mcp-published-acceptance-summary.json");
  writeFileSync(out, text, { mode: 0o644 });
  console.log(redactString("Sanitized summary written. Overall: " + clean.overall, secrets));
  return { summary: clean, path: out };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  try {
    if (!process.env.CDM_ACCEPTANCE_INSTALL_DIR) { console.error("CDM_ACCEPTANCE_INSTALL_DIR is required; start this harness through launch-acceptance.mjs"); process.exit(2); }
    if (!process.env.CDM_ACCEPTANCE_SOCKET_PATH || !process.env.CDM_ACCEPTANCE_TOKEN_FILE) { console.error("signer connection missing; start this harness through launch-acceptance.mjs"); process.exit(2); }
    // Test-only: announce readiness and wait, so a unit test can inspect this exact process via /proc/<pid>/environ.
    if (process.env.CDM_ACCEPTANCE_TEST_HOLD_FILE) {
      const hold = process.env.CDM_ACCEPTANCE_TEST_HOLD_FILE;
      writeFileSync(hold + ".ready", String(process.pid));
      for (let i = 0; i < 600 && !existsSync(hold + ".go"); i++) await new Promise((r) => setTimeout(r, 50));
    }
    const { summary } = await runAcceptance({ mode: process.env.CDM_ACCEPTANCE_MODE || "dry_run",
      publishedDir: resolve(process.env.CDM_ACCEPTANCE_INSTALL_DIR),
      resultsDir: resolve(process.env.CDM_ACCEPTANCE_SUMMARY_OUT || "cdm-mcp-published-acceptance") });
    process.exit(summary.overall === "pass" ? 0 : 1);
  } catch (e) {
    console.error(redactString("[harness] failed: " + String(e?.message ?? e), []));
    process.exit(1);
  }
}
