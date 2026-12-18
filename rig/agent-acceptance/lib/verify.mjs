import { spawnCredentialFreeNode } from "./credential-free-node.mjs";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { createRequire } from "node:module";
import { createPublicKey, verify as edVerify } from "node:crypto";
import { check, fetchWithTimeout, sha256Hex } from "./util.mjs";

// The package's exports map hides package.json, so find it next to its main entry.
const require = createRequire(import.meta.url);
function findPkgDir() {
  let d = dirname(require.resolve("@certifieddata/verify"));
  while (!existsSync(join(d, "package.json")) || JSON.parse(readFileSync(join(d, "package.json"), "utf8")).name !== "@certifieddata/verify") {
    const up = dirname(d);
    if (up === d) throw new Error("@certifieddata/verify not found");
    d = up;
  }
  return d;
}
const pkgDir = findPkgDir();
const pkgBins = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8")).bin;
const BIN = (name) => join(pkgDir, pkgBins[name]);

/** Fetch public inputs first, so the verification itself can run with --offline. */
export async function fetchJson(url) {
  const res = await fetchWithTimeout(url, { redirect: "follow" });
  if (!res.ok) throw new Error(url + " HTTP " + res.status);
  return res.json();
}
export async function fetchText(url) {
  const res = await fetchWithTimeout(url, { redirect: "follow" });
  if (!res.ok) throw new Error(url + " HTTP " + res.status);
  return res.text();
}

/** Run cdr-verify --offline on a record (and its files when given). Returns { verdict, exit, out }. */
export function verifyOffline({ record, keys, files }) {
  const dir = mkdtempSync(join(tmpdir(), "rig-verify-"));
  try {
    writeFileSync(join(dir, "record.cdr.json"), JSON.stringify(record));
    writeFileSync(join(dir, "keys.json"), JSON.stringify(keys));
    const args = [BIN("cdr-verify"), join(dir, "record.cdr.json"), "--keys", join(dir, "keys.json")];
    if (files) {
      const data = join(dir, "data");
      for (const f of files) {
        const p = join(data, f.path);
        if (!p.startsWith(data + "/")) throw new Error("unsafe path in delivery");
        mkdirSync(dirname(p), { recursive: true });
        writeFileSync(p, f.bytes);
      }
      args.push("--dir", data, "--strict");
    } else {
      args.push("--record-only");
    }
    args.push("--offline", "--json");
    const r = spawnCredentialFreeNode(args, { timeout: 60000 });
    const out = (r.stdout || "") + (r.stderr || "");
    const m = out.match(/\b(VALID|INVALID|DATASET_MISMATCH|UNKNOWN_KEY|MALFORMED)\b/);
    return { verdict: m ? m[1] : "NO_VERDICT", exit: r.status, out: out.slice(0, 2000) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Ed25519 check of the delivery receipt against the published public key (PEM). */
export function verifyReceipt(receipt, publicKeyPem, cdrInfo) {
  const rows = [];
  const canonical = Buffer.from(receipt.canonical_payload ?? "", "utf8");
  const hashOk = ("sha256:" + sha256Hex(canonical)) === receipt.record_hash;
  let sigOk = false;
  try {
    sigOk = receipt.signature_alg === "Ed25519" &&
      edVerify(null, canonical, createPublicKey(publicKeyPem), Buffer.from(receipt.signature, "base64"));
  } catch { sigOk = false; }
  rows.push(check("receipt.signature", "Receipt signature verifies (Ed25519, offline)", hashOk && sigOk ? "pass" : "fail",
    (hashOk ? "hash ok" : "hash mismatch") + ", " + (sigOk ? "signature ok" : "signature bad") + ", key " + receipt.key_id));
  let payload = null;
  try { payload = JSON.parse(canonical.toString("utf8")); } catch { /* reported below */ }
  const normSha256 = (v) => {
    if (typeof v !== "string") return null;
    const m = v.trim().match(/^(?:sha256:)?([0-9a-f]{64})$/i);
    return m ? m[1].toLowerCase() : null;
  };
  const bound = payload?.delivered?.cdr;
  const boundRecord = normSha256(bound?.record_sha256);
  const advRecord = normSha256(cdrInfo?.record_sha256);
  const boundManifest = normSha256(bound?.manifest_sha256);
  const advManifest = normSha256(cdrInfo?.manifest_sha256);
  const bindOk = Boolean(boundRecord && advRecord && boundManifest && advManifest && boundRecord === advRecord && boundManifest === advManifest);
  rows.push(check("receipt.binding", "Receipt names the same record the 402 advertised", bindOk ? "pass" : "fail",
    bindOk ? "record " + advRecord.slice(0, 12) + "…" : "record or manifest hash differs"));
  return { rows, payload };
}

/** The CDR v1 conformance suite shipped inside @certifieddata/verify, against its own cdr-verify. */
export function runConformance() {
  const cmd = process.execPath + " " + BIN("cdr-verify") + " {record} --keys {keys} {dir} {strict} --offline";
  const r = spawnCredentialFreeNode([BIN("cdr-conformance"), "--json", "--cmd", cmd], { timeout: 300000 });
  try {
    const j = JSON.parse(r.stdout);
    return check("conformance.cdr-v1", "CDR v1 conformance suite (" + j.total + " cases)", j.passed === j.total && j.crashed === 0 ? "pass" : "fail",
      j.passed + "/" + j.total + " pass, " + j.crashed + " crashed");
  } catch {
    return check("conformance.cdr-v1", "CDR v1 conformance suite", "fail", "runner output unreadable, exit " + r.status);
  }
}
