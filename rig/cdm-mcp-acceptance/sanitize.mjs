// Output sanitization for the published cdm-mcp acceptance run.
// The uploaded summary must never contain private keys, full wallet addresses, bearer tokens,
// or raw payment authorizations (PAYMENT-SIGNATURE / X-PAYMENT headers, EIP-3009 signatures).
import { createHash } from "node:crypto";

export const txRef = (tx) => typeof tx === "string" && /^0x[0-9a-fA-F]{64}$/.test(tx) ? "sha256:" + createHash("sha256").update(tx.toLowerCase()).digest("hex").slice(0, 16) : null;
export const addressSuffix = (a) => typeof a === "string" && /^0[xX][0-9a-fA-F]{40}$/.test(a) ? "..." + a.slice(-4).toLowerCase() : null;

const RULES = [
  // raw payment headers / fields
  [/(payment-signature|x-payment|payment_signature|payment-response)\s*[:=]\s*[^\s,;"'}]+/gi, "$1: [redacted]"],
  // long base64 blobs (encoded payment payloads)
  [/(?<!sha512-)(?<!sha256:)[A-Za-z0-9+/]{80,}={0,2}/g, "[redacted-base64]"],
  // 65-byte ECDSA signatures and 32-byte hex secrets / nonces
  [/0[xX][0-9a-fA-F]{130}\b/g, "[redacted-signature]"],
  [/\b(0[xX])?[0-9a-fA-F]{64}\b/g, "[redacted-hex32]"],
  // 64-hex keys split by whitespace (e.g. "0xabcd... ef01..." or wrapped lines)
  [/\b(0[xX])?[0-9a-fA-F]{8,}(?:\s+[0-9a-fA-F]{4,})+\b/g, (m) => m.replace(/\s+/g, "").replace(/^0[xX]/, "").length === 64 ? "[redacted-hex32]" : m],
  // 32-byte secrets encoded as base64 / base64url (43 chars + optional padding)
  [/(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{43}=?(?![A-Za-z0-9+/=_-])/g, "[redacted-base64-32]"],
  // full EVM addresses -> last 4 only
  [/0[xX][0-9a-fA-F]{40}\b/g, (m) => "..." + m.slice(-4).toLowerCase()],
  // bearer tokens / JWTs
  [/\bbearer\s+(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{16,}/gi, "Bearer [redacted]"],
  [/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[redacted-jwt]"],
];
const DROP_KEYS = /^(private_?key|secret|token|bearer|authorization|payment_signature|payment_header|x_payment|signature|nonce|payer_address|from|pay_?to)$/i;

export function redactString(s, extraSecrets = []) {
  let out = String(s);
  // Public package digests are kept for auditability: sha512-<base64> integrity and sha256:<64 hex> file digests.
  const kept = [];
  out = out.replace(/sha512-[A-Za-z0-9+/]{86}==|sha256:[0-9a-f]{64}\b/g, (m) => { kept.push(m); return "\u0000KEEP" + (kept.length - 1) + "\u0000"; });
  for (const secret of extraSecrets) {
    if (typeof secret === "string" && secret.length >= 8) out = out.split(secret).join("[redacted-secret]");
  }
  for (const [re, rep] of RULES) out = out.replace(re, rep);
  return out.replace(/\u0000KEEP(\d+)\u0000/g, (_, i) => kept[Number(i)]);
}

export function sanitize(value, extraSecrets = []) {
  if (typeof value === "string") return redactString(value, extraSecrets);
  if (typeof value === "number" || typeof value === "boolean" || value === null || value === undefined) return value ?? null;
  if (Array.isArray(value)) return value.map((v) => sanitize(v, extraSecrets));
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (DROP_KEYS.test(k)) continue;
      out[k] = sanitize(v, extraSecrets);
    }
    return out;
  }
  return String(value);
}

/** Throws if a serialized summary still contains anything sensitive. Used before writing the artifact. */
export function assertSanitized(text, extraSecrets = []) {
  const problems = [];
  text = String(text).replace(/sha512-[A-Za-z0-9+/]{86}==|sha256:[0-9a-f]{64}\b/g, "[public-digest]");
  const collapsed = text.replace(/\b(0[xX])?[0-9a-fA-F]{8,}(?:\s+[0-9a-fA-F]{4,})+\b/g, (m) => m.replace(/\s+/g, ""));
  for (const secret of extraSecrets) if (typeof secret === "string" && secret.length >= 8 && text.includes(secret)) problems.push("known_secret_present");
  if (/0[xX][0-9a-fA-F]{40}\b/.test(text)) problems.push("full_address_present");
  if (/\b(0[xX])?[0-9a-fA-F]{64}\b/.test(text) || /\b(0[xX])?[0-9a-fA-F]{64}\b/.test(collapsed)) problems.push("hex32_present");
  if (/0[xX][0-9a-fA-F]{130}\b/.test(text)) problems.push("signature_present");
  if (/(?<![A-Za-z0-9+/=_-])(?=[A-Za-z0-9+/_-]*[0-9])(?=[A-Za-z0-9+/_-]*[A-Za-z])[A-Za-z0-9+/_-]{43}=?(?![A-Za-z0-9+/=_-])/.test(text)) problems.push("base64_32_present");
  if (/(?<!sha512-)(?<!sha256:)[A-Za-z0-9+/]{80,}={0,2}/.test(text)) problems.push("base64_blob_present");
  if (/(payment-signature|x-payment)\s*[:=]\s*(?!\s*\[redacted\])/i.test(text)) problems.push("payment_header_present");
  if (problems.length) throw new Error("sanitization_failed:" + problems.join(","));
  return true;
}
