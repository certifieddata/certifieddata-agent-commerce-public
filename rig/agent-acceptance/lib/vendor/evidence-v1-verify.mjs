// Portable evidence v1 reference verifier. No network, third-party packages, or account.
// Permission to use, copy, modify, and distribute this verifier is granted without fee.
// PROVIDED AS IS, WITHOUT WARRANTY.
import { createHash, createPublicKey, verify } from "node:crypto";
import { createReadStream } from "node:fs";
import { open } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
const kinds = ["research_report","generated_dataset","prediction","purchased_artifact","executed_task","delivered_document","ai_decision"];
const sha = s => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
const digest = b => createHash("sha256").update(b).digest("hex");
const fail = m => { throw new Error(m); };
const object = x => x !== null && typeof x === "object" && !Array.isArray(x);
const fields = (x, required, optional = []) => object(x) && required.every(k => Object.hasOwn(x,k)) && Object.keys(x).every(k => required.includes(k) || optional.includes(k));
const canon = x => Array.isArray(x) ? "[" + x.map(canon).join(",") + "]" : object(x) ? "{" + Object.keys(x).sort().map(k => JSON.stringify(k)+":"+canon(x[k])).join(",") + "}" : JSON.stringify(x);
function safeOrigin(s) { const u = new URL(s); if (u.protocol !== "https:" || u.origin !== s) fail("Invalid issuer origin"); return u.origin; }
function statuses(x) { if (!Array.isArray(x)) fail("Key status list missing"); return x.map(k => { const id = typeof k === "string" ? k : k?.key_id; if (typeof id !== "string" || !id) fail("Invalid key status"); return id; }); }
function pemBody(pem) { return String(pem || "").replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""); }
function spkiFp(pem) { try { const der = createPublicKey(String(pem).replace(/\\n/g, "\n")).export({ type: "spki", format: "der" }); return createHash("sha256").update(der).digest("hex"); } catch { return null; } }
function keyObjects(list) { return Array.isArray(list) ? list.filter(k => k && typeof k === "object" && typeof k.key_id === "string") : []; }
function resolveEvidenceKey(trustedKeys, keyId) {
  if (statuses(trustedKeys.revoked).includes(keyId)) fail("Signing key revoked");
  const retired = statuses(trustedKeys.retired).includes(keyId);
  const pool = [...keyObjects(trustedKeys.keys), ...keyObjects(trustedKeys.active), ...keyObjects(trustedKeys.retired)].filter(k => k.key_id === keyId);
  if (!pool.length) fail("Untrusted or ambiguous signing key");
  const bodies = new Set(pool.map(k => pemBody(k.public_key_pem)));
  if (bodies.size !== 1 || bodies.has("")) fail("Untrusted or ambiguous signing key");
  if (pool.some(k => k.algorithm && k.algorithm !== "Ed25519")) fail("Untrusted or ambiguous signing key");
  const pem = pool.find(k => typeof k.public_key_pem === "string").public_key_pem;
  const fp = spkiFp(pem);
  if (fp && keyObjects(trustedKeys.revoked).some(k => spkiFp(k.public_key_pem) === fp)) fail("Signing key revoked");
  // Key scope. A key id that starts with cdm-evidence- is a portable-evidence
  // key whatever products a registry copy lists for it, so an older saved copy
  // of the registry still verifies. Any other entry that lists products must
  // list portable_evidence. An entry with no products list is not scoped
  // (other issuers may not publish one).
  if (!keyId.toLowerCase().startsWith("cdm-evidence-") && pool.some(k => Array.isArray(k.products) && !k.products.includes("portable_evidence"))) fail("Signing key is not scoped for portable evidence");
  return { pem, retired };
}
export function verifyPassport(e, trustedKeys, artifactSha256) {
  if (!fields(e, ["payload","canonical_payload","record_sha256","signature","signature_alg"])) fail("Invalid evidence envelope");
  const p = e.payload;
  if (!fields(p, ["schema_version","spec_url","record_id","issuer_origin","keys_url","key_id","observed_at","kind","subject_sha256","parent_record_sha256s","assertion"], ["cdr_record_sha256"])) fail("Invalid evidence payload");
  if (p.spec_url !== "https://certifieddata.io/spec/evidence/v1/README.md" || p.schema_version !== "certifieddata.portable_evidence.v1" || !sha(p.record_id) || !sha(p.subject_sha256) || !sha(e.record_sha256) || !sha(artifactSha256) || (Object.hasOwn(p,"cdr_record_sha256") && !sha(p.cdr_record_sha256))) fail("Invalid schema or digest");
  if (!kinds.includes(p.kind) || !["submitted_digest","issuer_generated_bytes"].includes(p.assertion) || (p.assertion === "issuer_generated_bytes" && p.kind !== "generated_dataset")) fail("Invalid assertion");
  if (typeof p.observed_at !== "string" || Number.isNaN(Date.parse(p.observed_at)) || new Date(p.observed_at).toISOString() !== p.observed_at) fail("Invalid observation time");
  if (typeof p.key_id !== "string" || !p.key_id || p.key_id.length > 256) fail("Invalid key id");
  if (!Array.isArray(p.parent_record_sha256s) || p.parent_record_sha256s.length > 4 || !p.parent_record_sha256s.every(sha) || new Set(p.parent_record_sha256s).size !== p.parent_record_sha256s.length || canon([...p.parent_record_sha256s].sort()) !== canon(p.parent_record_sha256s)) fail("Invalid parent references");
  const origin = safeOrigin(p.issuer_origin);
  if (typeof p.keys_url !== "string" || new URL(p.keys_url).origin !== origin || new URL(p.keys_url).username || new URL(p.keys_url).password) fail("Invalid keys URL");
  if (trustedKeys?.schema !== "signing-keys.v1" || trustedKeys.issuer_url !== origin || !Array.isArray(trustedKeys.keys)) fail("Trusted issuer key document mismatch");
  // Active material is keys[] (some copies use active[]). Rotation moves the
  // object into retired[] and removes it from keys[]. A retired key still
  // verifies. revoked[] does not, including the same SPKI under another id.
  const resolved = resolveEvidenceKey(trustedKeys, p.key_id);
  const retired = resolved.retired;
  const key = createPublicKey(resolved.pem);
  if (key.asymmetricKeyType !== "ed25519") fail("Wrong key algorithm");
  const canonical = canon(p);
  if (canonical !== e.canonical_payload || digest(Buffer.from(canonical,"utf8")) !== e.record_sha256) fail("Canonical payload / record digest mismatch");
  if (e.signature_alg !== "Ed25519" || typeof e.signature !== "string" || !/^[A-Za-z0-9+/]{86}==$/.test(e.signature)) fail("Invalid signature format");
  const sig = Buffer.from(e.signature,"base64");
  if (sig.length !== 64 || sig.toString("base64") !== e.signature || !verify(null,Buffer.from(canonical,"utf8"),key,sig)) fail("Signature invalid");
  if (artifactSha256 !== p.subject_sha256) fail("Artifact bytes do not match");
  return { verified:true, signature_verified:true, artifact_bytes_verified:true, issuer_origin:origin, key_id:p.key_id, key_retired:retired, observed_at:p.observed_at, kind:p.kind, assertion:p.assertion, record_sha256:e.record_sha256, parent_references_verified:p.parent_record_sha256s.length ? false : null, status_as_of:"supplied trusted key snapshot", limitation:"Signature and byte match only; no independent proof of underlying event, accuracy, authorship, or compliance." };
}
async function readJson(path,max) {
  const fd=await open(path,"r"); try { const b=Buffer.alloc(max+1); let n=0; while(n<b.length){const r=await fd.read(b,n,b.length-n,null); if(!r.bytesRead) break; n+=r.bytesRead;} if(n>max) fail("JSON file too large"); return JSON.parse(b.subarray(0,n).toString("utf8")); } finally { await fd.close(); }
}
async function hashFile(path) {const h=createHash("sha256"); for await(const chunk of createReadStream(path)) h.update(chunk); return h.digest("hex");}
if(process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { if(process.argv.length !== 5) fail("Usage: node verify.mjs evidence.json artifact.bin trusted-issuer.keys.json"); const [e,a,k]=process.argv.slice(2); console.log(JSON.stringify(verifyPassport(await readJson(e,65536),await readJson(k,262144),await hashFile(a)),null,2)); }
  catch(err) { console.error(JSON.stringify({verified:false,error:err.message})); process.exitCode=1; }
}
