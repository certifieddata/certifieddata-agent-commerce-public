import { createHash } from "node:crypto";

export const sha256Hex = (data) => createHash("sha256").update(data).digest("hex");

/** Deterministic JSON (sorted keys) so a result's hash does not depend on key order. */
export function stableStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(stableStringify).join(",") + "]";
  return "{" + Object.keys(value).filter((k) => value[k] !== undefined).sort()
    .map((k) => JSON.stringify(k) + ":" + stableStringify(value[k])).join(",") + "}";
}

export function b64json(header) {
  return JSON.parse(Buffer.from(header, "base64").toString("utf8"));
}

/** A check row. status: pass | fail | skip. Never throw out of a check; record it. */
export function check(id, name, status, detail) {
  return { id, name, status, ...(detail ? { detail: String(detail).slice(0, 400) } : {}) };
}

export async function fetchWithTimeout(url, init = {}, ms = 20000) {
  return fetch(url, { redirect: "error", ...init, signal: AbortSignal.timeout(ms) });
}

const REDELIVERY_TOKEN_GLOBAL_RE = /cdm_rdl_[0-9a-f]{64}/gi;

/**
 * Remove the merchant's receiving address and any x402 redelivery tokens from anything the rig
 * writes. The merchant address is public onchain, but the rig's own files never repeat it (house
 * rule); redelivery tokens (cdm_rdl_<64 hex>) are bearer credentials and must never be persisted
 * or logged anywhere.
 */
export function redact(value, secrets = []) {
  const needles = [];
  for (const s of secrets.filter(Boolean)) {
    const hex = s.toLowerCase().replace(/^0x/, "");
    needles.push(hex);
  }
  const walk = (v) => {
    if (typeof v === "string") {
      let out = v.replace(REDELIVERY_TOKEN_GLOBAL_RE, "[redelivery-token]");
      for (const n of needles) {
        let lower = out.toLowerCase();
        let i = lower.indexOf(n);
        while (i >= 0) {
          const start = i >= 2 && lower.slice(i - 2, i) === "0x" ? i - 2 : i;
          out = out.slice(0, start) + "[merchant-address]" + out.slice(i + n.length);
          lower = out.toLowerCase();
          i = lower.indexOf(n);
        }
      }
      return out;
    }
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === "object") {
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [
        k,
        k === "redelivery_token" && typeof x === "string" && x.length > 0 ? "[redelivery-token]" : walk(x),
      ]));
    }
    return v;
  };
  return walk(value);
}

/** Small logger that also records timing for the terminal recording (asciicast). */
export function makeLog() {
  const t0 = Date.now();
  const lines = [];
  const log = (msg) => {
    const line = String(msg);
    lines.push([(Date.now() - t0) / 1000, line]);
    process.stdout.write(line + "\n");
  };
  return { log, lines };
}
