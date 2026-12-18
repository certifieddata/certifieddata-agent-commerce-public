import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { verifyCdmInChild, readCdmKeys } from "../lib/cdm-verify-child.mjs";

const canon = x => Array.isArray(x) ? "[" + x.map(canon).join(",") + "]" : x && typeof x === "object" ? "{" + Object.keys(x).sort().map(k => JSON.stringify(k)+":"+canon(x[k])).join(",") + "}" : JSON.stringify(x);
const sha = x => createHash("sha256").update(x).digest("hex");
test("locally pinned verifier verifies evidence without inheriting credentials, rejects tampering", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const digest = sha("fixture");
  const payload = { schema_version:"certifieddata.portable_evidence.v1", spec_url:"https://certifieddata.io/spec/evidence/v1/README.md", record_id:sha("record"), issuer_origin:"https://certifieddata.io", keys_url:"https://certifieddata.io/.well-known/signing-keys.json", key_id:"cdm-evidence-fixture", observed_at:"2026-12-18T00:00:00.000Z", kind:"delivered_document", subject_sha256:digest, parent_record_sha256s:[], assertion:"submitted_digest" };
  const canonical = canon(payload);
  const evidence = { payload, canonical_payload:canonical, record_sha256:sha(canonical), signature:sign(null, Buffer.from(canonical), privateKey).toString("base64"), signature_alg:"Ed25519" };
  const keys = { schema:"signing-keys.v1", issuer_url:payload.issuer_origin, keys:[{ key_id:payload.key_id, public_key_pem: publicKey.export({type:"spki",format:"pem"}).toString(), algorithm:"Ed25519" }], revoked:[], retired:[] };
  process.env.RIG_PAYER_PRIVATE_KEY = "synthetic-not-a-key";
  process.env.GITHUB_TOKEN = "synthetic-not-a-token";
  try {
    assert.equal(verifyCdmInChild(evidence, keys, digest).verified,true);
    assert.equal(verifyCdmInChild(evidence, keys, sha("changed")).verified,false);
    assert.equal(verifyCdmInChild({...evidence, signature:"invalid"}, keys, digest).verified,false);
  } finally { delete process.env.RIG_PAYER_PRIVATE_KEY; delete process.env.GITHUB_TOKEN; }
});
test("registry is bounded data only and does not follow redirects", async () => {
  const data = await readCdmKeys("https://example.com/keys", async (_, opts) => {
    assert.equal(opts.redirect, "error"); return new Response(JSON.stringify({keys:[]}));
  });
  assert.deepEqual(data,{keys:[]});
  await assert.rejects(readCdmKeys("https://example.com/keys", async () => new Response("x".repeat(262145))), /too large/);
  await assert.rejects(readCdmKeys("https://example.com/keys", async () => new Response("export default 1")), SyntaxError);
});
