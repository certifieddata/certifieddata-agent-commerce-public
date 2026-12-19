// Offline convenience helper: hash exact file bytes, or extract only portable evidence.
// No network, no private key, no wallet, no payment. Permission to use/copy/modify/distribute without fee; provided as is.
import {createHash} from "node:crypto";
import {createReadStream} from "node:fs";
import {open} from "node:fs/promises";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
const KINDS=["research_report","generated_dataset","prediction","purchased_artifact","executed_task","delivered_document","ai_decision"];
const hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
async function hashFile(path){const h=createHash("sha256");for await(const c of createReadStream(path))h.update(c);return h.digest("hex");}
async function readLimited(path){const f=await open(path,"r");try{const b=Buffer.alloc(262145);let n=0;while(n<b.length){const r=await f.read(b,n,b.length-n,null);if(!r.bytesRead)break;n+=r.bytesRead;}if(n===b.length)throw Error("Response too large; extract response.evidence manually.");return JSON.parse(b.subarray(0,n).toString("utf8"));}finally{await f.close();}}
function exact(obj,allowed,required){return !!obj&&typeof obj==="object"&&!Array.isArray(obj)&&Object.keys(obj).every(k=>allowed.includes(k))&&required.every(k=>Object.hasOwn(obj,k));}
const SPEC="https://certifieddata.io/spec/evidence/v1";
export function buildSharePack(evidence){
  const required=["schema_version","spec_url","record_id","issuer_origin","keys_url","key_id","observed_at","kind","subject_sha256","parent_record_sha256s","assertion"];
  if(!exact(evidence,["payload","canonical_payload","record_sha256","signature","signature_alg"],["payload","canonical_payload","record_sha256","signature","signature_alg"])||!exact(evidence.payload,[...required,"cdr_record_sha256"],required))throw Error("No recognized portable evidence.");
  // Packaging is not verification, but the pack contains HTML and Markdown that people paste into pages.
  // Every value that reaches it is checked here, so an unverified or crafted file cannot inject markup or a link.
  const p=evidence.payload;
  let originOk=false,keysOk=false;
  try{const o=new URL(p.issuer_origin);originOk=o.protocol==="https:"&&o.origin===p.issuer_origin;const k=new URL(p.keys_url);keysOk=k.protocol==="https:"&&k.origin===o.origin&&!k.username&&!k.password;}catch{}
  if(p.spec_url!==SPEC+"/README.md"||!originOk||!keysOk||!hex(p.subject_sha256)||!hex(evidence.record_sha256)||typeof p.key_id!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/.test(p.key_id)||
     !Array.isArray(p.parent_record_sha256s)||p.parent_record_sha256s.length>4||!p.parent_record_sha256s.every(hex))throw Error("No recognized portable evidence.");
  const fingerprint=evidence.payload.subject_sha256;
  const alt="Evidence attached for artifact "+fingerprint+". This image does not mean the record has been checked.";
  const badge=SPEC+"/evidence-attached.svg";
  return {
    artifact_sha256:fingerprint,
    record_sha256:evidence.record_sha256,
    issuer:{origin:evidence.payload.issuer_origin,key_id:evidence.payload.key_id,keys_url:evidence.payload.keys_url},
    parent_record_sha256s:[...evidence.payload.parent_record_sha256s],
    verification:{command:"node verify.mjs evidence.json artifact.bin issuer.keys.json",price_usd:"0.00",account_required:false},
    discovery:{spec_url:evidence.payload.spec_url,verifier_url:SPEC+"/verify.mjs",schema_url:SPEC+"/schema.json",keys_url:evidence.payload.keys_url,badge_url:badge},
    badge:{html:`<a href="${SPEC}/README.md"><img src="${badge}" alt="${alt}"></a>`,markdown:`[![${alt}](${badge})](${SPEC}/README.md)`},
    description:"Portable evidence is a signed record that an issuer accepted a digest at a stated time. The signature and the artifact bytes can be checked locally with the published verifier and a trusted key list. An unchanged record can travel with the artifact without an account or another purchase.",
  };
}
if(process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) try{
  const [cmd,...args]=process.argv.slice(2);
  if(cmd==="prepare"){
    const [kind,file,...parents]=args;
    if(!KINDS.includes(kind)||!file||parents.length>4||!parents.every(hex)||new Set(parents).size!==parents.length)throw Error("Usage: node prepare.mjs prepare KIND ARTIFACT [PARENT_RECORD_SHA256 ...]");
    console.log(JSON.stringify({kind,sha256:await hashFile(file),parent_record_sha256s:parents.sort()}));
  }else if(cmd==="extract"&&args.length===1){
    const e=(await readLimited(args[0])).evidence;
    const envelope=["payload","canonical_payload","record_sha256","signature","signature_alg"];
    const required=["schema_version","spec_url","record_id","issuer_origin","keys_url","key_id","observed_at","kind","subject_sha256","parent_record_sha256s","assertion"];
    if(!exact(e,envelope,envelope)||!exact(e.payload,[...required,"cdr_record_sha256"],required)||e.payload.schema_version!=="certifieddata.portable_evidence.v1"||e.payload.spec_url!=="https://certifieddata.io/spec/evidence/v1/README.md")throw Error("No recognized portable evidence; do not forward full response.");
    // Extraction is not verification. Canonical payload must be reconstructed from the allowed fields;
    // this prevents an unrelated response field from hitchhiking inside canonical_payload.
    const canonical=x=>Array.isArray(x)?"["+x.map(canonical).join(",")+"]":x!==null&&typeof x==="object"?"{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+canonical(x[k])).join(",")+"}":JSON.stringify(x);
    if(e.canonical_payload!==canonical(e.payload)||createHash("sha256").update(e.canonical_payload).digest("hex")!==e.record_sha256)throw Error("Invalid canonical evidence; do not forward.");
    console.log(JSON.stringify(e,null,2));
  }else if(cmd==="package"&&args.length===1){
    const pack=buildSharePack(await readLimited(args[0]));
    if(JSON.stringify(pack).match(/payment|transaction|authorization|secret/i))throw Error("Share pack must not carry payment material.");
    console.log(JSON.stringify(pack,null,2));
  }else throw Error("Usage: node prepare.mjs prepare KIND ARTIFACT [PARENT_RECORD_SHA256 ...] OR node prepare.mjs extract RESPONSE.json OR node prepare.mjs package EVIDENCE.json");
}catch(err){console.error(err.message);process.exitCode=1;}
