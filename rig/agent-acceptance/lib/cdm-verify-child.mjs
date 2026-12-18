import { spawnCredentialFreeNode } from "./credential-free-node.mjs";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// The executable and both modules are pinned by the repository commit. Only
// evidence and public keys are parsed; never download executable verifier code.
const worker = fileURLToPath(new URL("./verify-cdm-worker.mjs", import.meta.url));
export const CDM_VERIFIER_SHA256 = "054f9fa069b8870357323653107b8f11ba9d5c6c4791b4ed08f2b4e243384575";
const verifierUrl = new URL("./vendor/evidence-v1-verify.mjs", import.meta.url);

export function isPinnedCdmVerifier(bytes) {
  return createHash("sha256").update(bytes).digest("hex") === CDM_VERIFIER_SHA256;
}

export function hasPinnedCdmVerifier() {
  try { return isPinnedCdmVerifier(readFileSync(verifierUrl)); } catch { return false; }
}

export function verifyCdmInChild(evidence, keys, digest) {
  if (!hasPinnedCdmVerifier()) return { verified: false };
  const input = JSON.stringify({ evidence, keys, digest });
  if (Buffer.byteLength(input) > 350000) return { verified: false };
  const child = spawnCredentialFreeNode([worker], { input, timeout: 5000, maxBuffer: 16384 });
  if (child.error || child.status !== 0) return { verified: false };
  try { return JSON.parse(child.stdout); } catch { return { verified: false }; }
}

// Fetch only bounded public JSON, never executable code. Reject redirects.
export async function readCdmKeys(url, fetchImpl = fetch) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetchImpl(url, { redirect: "error", signal: controller.signal });
    if (!response.ok || !response.body) throw new Error("key registry unavailable");
    const reader = response.body.getReader();
    const chunks = []; let n = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        n += value.length;
        if (n > 262144) { await reader.cancel(); throw new Error("key registry too large"); }
        chunks.push(Buffer.from(value));
      }
    } finally { reader.releaseLock(); }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } finally { clearTimeout(timer); }
}
