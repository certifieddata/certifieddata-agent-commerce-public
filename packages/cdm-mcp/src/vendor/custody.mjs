// CertifiedData portable custody v1, offline reference implementation.
// Permission to use, copy, modify, and distribute without fee. Provided as is.
import {createHash,createPrivateKey,createPublicKey,sign,verify} from "node:crypto";
import {createReadStream} from "node:fs";
import {open} from "node:fs/promises";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {verifyPassport} from "./verify.mjs";
const V="certifieddata.portable_custody.v1";
const MAX=128;
const fail=m=>{throw new Error(m)};
const hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
const obj=x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
const fields=(x,keys)=>obj(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const canonical=x=>Array.isArray(x)?"["+x.map(canonical).join(",")+"]":obj(x)?"{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+canonical(x[k])).join(",")+"}":JSON.stringify(x);
const hash=x=>createHash("sha256").update(x).digest("hex");
const jsonHash=x=>hash(Buffer.from(canonical(x),"utf8"));
const strictB64=(x,n)=>typeof x==="string"&&Buffer.from(x,"base64").length===n&&Buffer.from(x,"base64").toString("base64")===x;
const domain=(role,p)=>Buffer.from(V+"\n"+role+"\n"+canonical(p),"utf8");
function publicIdentity(key) {
  const k=key?.type==="public"?key:createPublicKey(key);
  if(k.asymmetricKeyType!=="ed25519")fail("Expected Ed25519 key");
  const der=k.export({type:"spki",format:"der"});
  return {key_id:hash(der),public_key_spki_b64:der.toString("base64")};
}
function readIdentity(i) {
  if(!fields(i,["key_id","public_key_spki_b64"])||!hex(i.key_id)||!strictB64(i.public_key_spki_b64,44))fail("Invalid agent public identity");
  const der=Buffer.from(i.public_key_spki_b64,"base64");
  const k=createPublicKey({key:der,format:"der",type:"spki"});
  if(k.asymmetricKeyType!=="ed25519"||hash(der)!==i.key_id||!k.export({format:"der",type:"spki"}).equals(der))fail("Agent public key fingerprint mismatch");
  return k;
}
function privateKey(pem){const k=pem?.type==="private"?pem:createPrivateKey(pem);if(k.asymmetricKeyType!=="ed25519")fail("Expected private Ed25519 key");return k;}
function checkSig(role,p,s,k){if(!strictB64(s,64)||!verify(null,domain(role,p),k,Buffer.from(s,"base64")))fail("Invalid "+role+" signature");}
function ts(x){return typeof x==="string"&&!Number.isNaN(Date.parse(x))&&new Date(x).toISOString()===x;}
function checkPayload(p,head){
  if(!fields(p,["schema_version","root_record_sha256","sequence","previous_link_sha256","previous_artifact_sha256","artifact_sha256","relation","sender","recipient","claimed_at","patch_sha256"]))fail("Invalid custody payload");
  if(p.schema_version!==V||p.root_record_sha256!==head.root||p.sequence!==head.count+1||p.previous_link_sha256!==head.tip||p.previous_artifact_sha256!==head.artifact||!hex(p.artifact_sha256)||!ts(p.claimed_at)||!(p.patch_sha256===null||hex(p.patch_sha256)))fail("Invalid link, root, sequence or digest");
  if(p.relation!==(p.artifact_sha256===p.previous_artifact_sha256?"unchanged":"modified")||(p.relation==="unchanged"&&p.patch_sha256!==null))fail("Incorrect modification declaration");
  const sender=readIdentity(p.sender),recipient=readIdentity(p.recipient);
  if(p.sender.key_id===p.recipient.key_id)fail("Sender and recipient must differ");
  if(head.holder&&head.holder!==p.sender.key_id)fail("Sender is not prior recipient");
  return {sender,recipient};
}
function headFor(chain,keys){
  if(!fields(chain,["schema_version","root","entries"])||chain.schema_version!==V||!Array.isArray(chain.entries)||chain.entries.length>MAX)fail("Invalid custody chain");
  // Only the issuer signature/commitment is checked here; actual bytes are compared separately below.
  verifyPassport(chain.root,keys,chain.root?.payload?.subject_sha256);
  let head={root:chain.root.record_sha256,tip:chain.root.record_sha256,artifact:chain.root.payload.subject_sha256,count:0,holder:null};
  for(const e of chain.entries){
    if(!fields(e,["payload","sender_signature","recipient_signature","link_sha256"]))fail("Invalid accepted entry");
    const {sender,recipient}=checkPayload(e.payload,head);
    checkSig("send",e.payload,e.sender_signature,sender);
    checkSig("receive",e.payload,e.recipient_signature,recipient);
    if(e.link_sha256!==jsonHash({payload:e.payload,sender_signature:e.sender_signature,recipient_signature:e.recipient_signature}))fail("Link hash mismatch");
    head={...head,tip:e.link_sha256,artifact:e.payload.artifact_sha256,count:e.payload.sequence,holder:e.payload.recipient.key_id};
  }
  return head;
}
export function initCustody(evidence,issuerKeys){
  const chain={schema_version:V,root:evidence,entries:[]};
  headFor(chain,issuerKeys);
  return chain;
}
export function proposeHandoff(chain,issuerKeys,newArtifactSha256,senderPrivate,recipientPublic,{claimedAt=new Date().toISOString(),patchSha256=null}={}){
  const head=headFor(chain,issuerKeys); if(head.count>=MAX)fail("Chain limit reached; preserve this chain and create a new independently linked evidence root");
  if(!hex(newArtifactSha256))fail("Expected artifact SHA-256");
  const key=privateKey(senderPrivate);
  const p={schema_version:V,root_record_sha256:head.root,sequence:head.count+1,previous_link_sha256:head.tip,previous_artifact_sha256:head.artifact,artifact_sha256:newArtifactSha256,relation:newArtifactSha256===head.artifact?"unchanged":"modified",sender:publicIdentity(key),recipient:publicIdentity(typeof recipientPublic==="string"||Buffer.isBuffer(recipientPublic)?createPublicKey(recipientPublic):recipientPublic),claimed_at:claimedAt,patch_sha256:patchSha256};
  checkPayload(p,head);
  return {payload:p,sender_signature:sign(null,domain("send",p),key).toString("base64")};
}
export function acceptHandoff(chain,proposal,issuerKeys,receivedArtifactSha256,recipientPrivate){
  const head=headFor(chain,issuerKeys);if(head.count>=MAX)fail("Chain limit reached");
  if(!fields(proposal,["payload","sender_signature"]))fail("Invalid handoff proposal");
  const p=proposal.payload,{sender}=checkPayload(p,head);
  checkSig("send",p,proposal.sender_signature,sender);
  if(receivedArtifactSha256!==p.artifact_sha256)fail("Received artifact bytes do not match proposal");
  const key=privateKey(recipientPrivate);
  if(publicIdentity(key).key_id!==p.recipient.key_id)fail("Not the intended recipient key");
  const entry={payload:p,sender_signature:proposal.sender_signature,recipient_signature:sign(null,domain("receive",p),key).toString("base64")};
  return {...chain,entries:[...chain.entries,{...entry,link_sha256:jsonHash(entry)}]};
}
export function verifyCustody(chain,issuerKeys,currentArtifactSha256,{expectedTip=null,originalArtifactSha256=null,trustedAgentKeyIds=[]}={}){
  const head=headFor(chain,issuerKeys);
  if(!hex(currentArtifactSha256)||head.artifact!==currentArtifactSha256)fail("Current artifact bytes do not match chain tip");
  if(expectedTip!==null&&expectedTip!==head.tip)fail("Unexpected chain tip (possible alternate or truncated chain)");
  if(originalArtifactSha256!==null&&originalArtifactSha256!==chain.root.payload.subject_sha256)fail("Original artifact bytes do not match root");
  if(!Array.isArray(trustedAgentKeyIds)||!trustedAgentKeyIds.every(hex))fail("Invalid pinned key IDs");
  const known=new Set(trustedAgentKeyIds);
  return {verified:true,issuer_signature_verified:true,current_artifact_bytes_verified:true,root_artifact_bytes_verified:originalArtifactSha256!==null||head.artifact===chain.root.payload.subject_sha256,root_record_sha256:head.root,tip_sha256:head.tip,tip_pinned:expectedTip!==null,current_artifact_sha256:head.artifact,handoffs:head.count,changes:chain.entries.filter(x=>x.payload.relation==="modified").length,current_holder_key_id:head.holder,entries:chain.entries.map(e=>({sequence:e.payload.sequence,relation:e.payload.relation,before_sha256:e.payload.previous_artifact_sha256,after_sha256:e.payload.artifact_sha256,sender_key_id:e.payload.sender.key_id,recipient_key_id:e.payload.recipient.key_id,sender_key_pinned:known.has(e.payload.sender.key_id),recipient_key_pinned:known.has(e.payload.recipient.key_id),claimed_at:e.payload.claimed_at,patch_sha256:e.payload.patch_sha256,patch_bytes_verified:false})),limitations:["Both signatures and digest continuity verified, not real-world identity or delivery beyond the parties' signed assertions.","The first sender is not identity-bound to the issuer's root record; self-certifying keys are pseudonyms until independently trusted.","No global uniqueness, exclusive possession, trusted clock, fork prevention or completeness. An independently pinned tip detects truncation/alternate branches.","Intermediate bytes and optional patch contents are not independently verified by this command. Supply historical files to check their hashes."]};
}
async function readJson(path,max){const f=await open(path,"r");try{const b=Buffer.alloc(max+1);let n=0;while(n<b.length){const r=await f.read(b,n,b.length-n,null);if(!r.bytesRead)break;n+=r.bytesRead;}if(n>max)fail("JSON exceeds limit");return JSON.parse(b.subarray(0,n).toString("utf8"));}finally{await f.close();}}
async function hashFile(p){const h=createHash("sha256");for await(const c of createReadStream(p))h.update(c);return h.digest("hex");}
// Offset-wise comparison, not a minimal insertion/deletion edit script. No bytes disclosed.
export function compareByteRanges(before,after,maxRanges=128){
  if(!Buffer.isBuffer(before)||!Buffer.isBuffer(after)||!Number.isInteger(maxRanges)||maxRanges<1||maxRanges>128)fail("Invalid byte comparison");
  let differing=0,rangeCount=0,start=-1,ranges=[];
  for(let i=0;i<Math.max(before.length,after.length);i++){
    const different=before[i]!==after[i];
    if(different){differing++;if(start===-1)start=i;}
    if(start!==-1&&(!different||i===Math.max(before.length,after.length)-1)){
      const end=different?i+1:i;rangeCount++;if(ranges.length<maxRanges)ranges.push({start_offset:start,end_offset_exclusive:end});start=-1;
    }
  }
  return {schema_version:"certifieddata.byte_comparison.v1",before_sha256:hash(before),after_sha256:hash(after),before_bytes:before.length,after_bytes:after.length,differing_aligned_offsets:differing,range_count:rangeCount,ranges_truncated:rangeCount>ranges.length,ranges,method:"aligned offsets, not minimal edit script"};
}
async function boundedArtifact(path,max=8*1024*1024){const f=await open(path,"r");try{const b=Buffer.alloc(max+1);let n=0;while(n<b.length){const r=await f.read(b,n,b.length-n,null);if(!r.bytesRead)break;n+=r.bytesRead;}if(n>max)fail("Comparison limited to 8 MiB per file; use your own local diff and sign its digest as patch");return b.subarray(0,n);}finally{await f.close();}}
async function keyFile(p){const f=await open(p,"r");try{const b=Buffer.alloc(8193);let n=0;while(n<b.length){const r=await f.read(b,n,b.length-n,null);if(!r.bytesRead)break;n+=r.bytesRead;}if(n>8192)fail("Key file too large");return b.subarray(0,n);}finally{await f.close();}}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  try{
    const [cmd,...a]=process.argv.slice(2);const chain=p=>readJson(p,524288);const keys=p=>readJson(p,262144);
    let result;
    if(cmd==="init"&&a.length===2)result=initCustody(await readJson(a[0],65536),await keys(a[1]));
    else if(cmd==="propose"&&(a.length===5||a.length===6))result=proposeHandoff(await chain(a[0]),await keys(a[1]),await hashFile(a[2]),await keyFile(a[3]),await keyFile(a[4]),{patchSha256:a[5]?await hashFile(a[5]):null});
    else if(cmd==="accept"&&a.length===5)result=acceptHandoff(await chain(a[0]),await readJson(a[1],16384),await keys(a[2]),await hashFile(a[3]),await keyFile(a[4]));
    else if(cmd==="verify"&&(a.length===3||a.length===4))result=verifyCustody(await chain(a[0]),await keys(a[1]),await hashFile(a[2]),{expectedTip:a[3]??null});
    else if(cmd==="compare"&&a.length===2)result=compareByteRanges(await boundedArtifact(a[0]),await boundedArtifact(a[1]));
    else fail("Usage: custody.mjs init EVIDENCE KEYS | propose CHAIN KEYS ARTIFACT SENDER_PRIVATE RECIPIENT_PUBLIC [PATCH] | accept CHAIN PROPOSAL KEYS ARTIFACT RECIPIENT_PRIVATE | verify CHAIN KEYS ARTIFACT [EXPECTED_TIP_SHA256] | compare BEFORE AFTER");
    console.log(JSON.stringify(result,null,2));
  }catch(e){console.error(JSON.stringify({verified:false,error:e.message}));process.exitCode=1;}
}
