import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

// The executable and both modules are pinned by the repository commit. Only
// evidence and public keys are parsed; never download executable verifier code.
const worker = fileURLToPath(new URL("./verify-cdm-worker.mjs", import.meta.url));
export function verifyCdmInChild(evidence, keys, digest) {
  const input = JSON.stringify({ evidence, keys, digest });
  if (Buffer.byteLength(input) > 350000) return { verified: false };
  const child = spawnSync(process.execPath, [worker], {
    input, encoding: "utf8", env: {}, timeout: 5000, maxBuffer: 16384,
    windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
  });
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
