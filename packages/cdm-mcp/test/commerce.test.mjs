import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createCommerce, KINDS, ORIGIN, CATALOG, RAILS, ASSET, NETWORK, ATOMIC, PRODUCT } from "../src/commerce.mjs";
import { initCustody, proposeHandoff, acceptHandoff, verifyCustody } from "../src/vendor/custody.mjs";
const pins={direct:"0x"+"1".repeat(40),stripe:"0x"+"2".repeat(40)};
const buyer="0x"+"3".repeat(40),tx="0x"+"4".repeat(64);
const digest="a".repeat(64),parents=["c".repeat(64),"b".repeat(64)];
const baseInput={rail:"direct",kind:"research_report",sha256:digest,parent_record_sha256s:parents};
const version=()=>2;
const signKey=generateKeyPairSync("ed25519");
const keys={schema:"signing-keys.v1",issuer_url:ORIGIN,keys:[{key_id:"local-test-evidence-only",products:["portable_evidence"],algorithm:"Ed25519",public_key_pem:signKey.publicKey.export({type:"spki",format:"pem"})}],revoked:[],retired:[]};
const hash=x=>createHash("sha256").update(x).digest("hex");
const canon=x=>Array.isArray(x)?"["+x.map(canon).join(",")+"]":x!==null&&typeof x==="object"?"{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+canon(x[k])).join(",")+"}":JSON.stringify(x);
const header=x=>Buffer.from(JSON.stringify(x)).toString("base64");
const fakeSignature="0x"+"5".repeat(130);
let fakeTime=Date.parse("2026-12-18T23:00:00Z");
function localEvidence(body,mutate=x=>x){
  const payload=mutate({schema_version:"certifieddata.portable_evidence.v1",spec_url:ORIGIN+"/spec/evidence/v1/README.md",record_id:"d".repeat(64),issuer_origin:ORIGIN,keys_url:ORIGIN+"/.well-known/signing-keys.json",key_id:"local-test-evidence-only",observed_at:new Date(fakeTime).toISOString(),kind:body.kind,subject_sha256:body.sha256,parent_record_sha256s:body.parent_record_sha256s,assertion:"submitted_digest"});
  const canonical_payload=canon(payload);
  return {payload,canonical_payload,record_sha256:hash(canonical_payload),signature:sign(null,Buffer.from(canonical_payload),signKey.privateKey).toString("base64"),signature_alg:"Ed25519"};
}
function cat(){return {cdm:{payment:{protocol:"x402 v2",asset:"USDC",network:"Base",micro_payable:true,direct_payable:true,stripe_payable:true},consequential_evidence:{product_id:PRODUCT,method:"POST",direct_url:RAILS.direct,stripe_url:RAILS.stripe,direct_price_usd:"0.01",stripe_price_usd:"0.01",direct_payable:true,stripe_payable:true}}};}
function challenge(rail){return {x402Version:version(),resource:{url:RAILS[rail]},accepts:[{scheme:"exact",network:NETWORK,asset:ASSET,amount:ATOMIC,payTo:pins[rail],maxTimeoutSeconds:60,extra:{name:"USD Coin",version:"2"}}]};}
function authorization(quote,mutate=x=>x){
  const a=quote.required.accepts[0],sec=Math.floor(fakeTime/1000);
  const signed=mutate({x402Version:2,resource:quote.required.resource,accepted:a,payload:{signature:fakeSignature,authorization:{from:buyer,to:a.payTo,value:a.amount,validAfter:String(sec-1),validBefore:String(sec+30),nonce:"0x"+"6".repeat(64)}}});
  return {approved:true,intent_id:quote.intent_id,persisted:true,payment_signature:header(signed)};
}
function mock({catalogMutate=x=>x,challengeMutate=x=>x,deliveryMutate=x=>x,deliveryStatus=200,throwPaid=false,signer=authorization,config={}}={}){
  const calls=[],walletCalls=[];
  const fetchImpl=async (url,init)=>{
    const body=init.body?JSON.parse(init.body):null;
    const paid=!!init.headers["PAYMENT-SIGNATURE"];
    calls.push({url,method:init.method,paid,body,redirect:init.redirect});
    if(url===CATALOG)return Response.json(catalogMutate(cat()));
    assert(Object.values(RAILS).includes(url));
    const rail=url===RAILS.direct?"direct":"stripe";
    if(!paid)return Response.json({}, { status:402, headers:{"PAYMENT-REQUIRED":header(challengeMutate(challenge(rail)))} });
    if(throwPaid)throw Error("secret should never be exposed");
    return Response.json(deliveryMutate({ok:true,product:PRODUCT,evidence:localEvidence(body),receipt:{private:"never-echo"},payment:{amount_usd:"0.01",network:NETWORK,destination:rail,transaction:tx,replayed:false}}),{status:deliveryStatus});
  };
  const commerce=createCommerce({pins,keys,fetchImpl,now:()=>fakeTime,authorizeAndSign:async q=>{walletCalls.push(q);return signer(q);},...config});
  return {commerce,calls,walletCalls};
}
function paid(calls){return calls.filter(c=>c.paid);}
test("both rails and all seven kinds: one approved submission, correct digest, shareable evidence only",async()=>{
  for(const rail of Object.keys(RAILS))for(const kind of KINDS){
    const {commerce,calls,walletCalls}=mock();
    const discovery=await commerce.discover();
    assert.equal(discovery.rails.every(r=>r.payable),true);
    const q=await commerce.prepare({...baseInput,rail,kind});
    assert.equal(q.status,"unsigned_intent");
    assert.equal(paid(calls).length,0);assert.equal(walletCalls.length,0);
    assert.deepEqual(q.body.parent_record_sha256s,[...parents].sort());
    const r=await commerce.execute(q.intent_id);
    assert.equal(r.status,"verified_delivery");assert.equal(r.evidence.payload.kind,kind);
    assert.equal(r.parent_references_verified,false);assert.equal(paid(calls).length,1);
    assert.equal(walletCalls.length,1);assert.equal(paid(calls)[0].url,RAILS[rail]);
    assert.equal(JSON.stringify(r).includes("never-echo"),false);
    assert.equal(JSON.stringify(r).includes(tx),false);
    assert.equal(JSON.stringify(r).includes(fakeSignature),false);
    assert(calls.every(c=>c.redirect==="error"));
    await assert.rejects(commerce.execute(q.intent_id),/consumed/);
    assert.equal(paid(calls).length,1);
  }
});
test("explicit independently configured payee pin required; no auto execution if no wallet",async()=>{
  const missing=mock({config:{pins:{}}});await assert.rejects(missing.commerce.prepare(baseInput),/recipient_pin/);assert.equal(missing.calls.length,0);
  const noWallet=mock({config:{authorizeAndSign:undefined}});const q=await noWallet.commerce.prepare(baseInput);assert.equal(q.wallet_execution_configured,false);
  await assert.rejects(noWallet.commerce.execute(q.intent_id),/trusted_wallet_adapter/);assert.equal(paid(noWallet.calls).length,0);
});
test("paused or changed catalog does not even request challenge",async()=>{
  for(const change of [
    c=>{c.cdm.consequential_evidence.direct_payable=false;return c;},
    c=>{c.cdm.payment.direct_payable=false;return c;},
    c=>{c.cdm.consequential_evidence.direct_price_usd="0.02";return c;},
    c=>{c.cdm.consequential_evidence.direct_url="https://attacker.invalid";return c;}
  ]){
    const m=mock({catalogMutate:change});
    await assert.rejects(m.commerce.prepare(baseInput),/rail_not_payable/);
    assert.equal(m.calls.length,1);assert.equal(m.walletCalls.length,0);
  }
});
test("wrong recipient, network, amount, asset, EIP-712 domain or challenge resource cannot reach signer",async()=>{
  for(const change of [
    c=>{c.accepts[0].payTo=pins.stripe;return c;},c=>{c.accepts[0].network="eip155:84532";return c;},
    c=>{c.accepts[0].amount="20000";return c;},c=>{c.accepts[0].asset=pins.stripe;return c;},
    c=>{c.accepts[0].extra.name="Other Token";return c;},c=>{c.resource.url=RAILS.stripe;return c;},
    c=>{c.accepts.push(c.accepts[0]);return c;},c=>{c.x402Version=1;return c;},
    c=>{c.accepts[0].maxTimeoutSeconds=600;return c;}
  ]){
    const m=mock({challengeMutate:change});await assert.rejects(m.commerce.prepare(baseInput),/challenge_terms_mismatch/);
    assert.equal(m.walletCalls.length,0);assert.equal(paid(m.calls).length,0);
  }
});
test("exact digest-only descriptor, unique sorted parents and fixed rail",async()=>{
  const m=mock();for(const input of [{...baseInput,content:"private text"},{...baseInput,sha256:"abc"},{...baseInput,parent_record_sha256s:[parents[0],parents[0]]},{...baseInput,rail:"https://attacker.invalid"},{...baseInput,kind:"bogus"}])await assert.rejects(m.commerce.prepare(input));
  assert.equal(m.calls.length,0);
});
test("wallet denial, absent persisted authorization, mutated signed amount and wrong route never submit",async()=>{
  for(const signer of [
    q=>({...authorization(q),approved:false}),q=>({...authorization(q),persisted:false}),
    q=>({...authorization(q),intent_id:"other"}),
    q=>authorization(q,p=>{p.payload.authorization.value="20000";return p;}),
    q=>authorization(q,p=>{p.payload.authorization.to=pins.stripe;return p;}),
    q=>authorization(q,p=>{p.resource.url=RAILS.stripe;return p;}),
    q=>authorization(q,p=>{p.payload.authorization.validBefore="1";return p;})
  ]){
    const m=mock({signer}),q=await m.commerce.prepare(baseInput);
    await assert.rejects(m.commerce.execute(q.intent_id));assert.equal(paid(m.calls).length,0);
  }
});
test("concurrent attempts consume the same quote only once",async()=>{
  const m=mock(),q=await m.commerce.prepare(baseInput);
  const results=await Promise.allSettled([m.commerce.execute(q.intent_id),m.commerce.execute(q.intent_id)]);
  assert.equal(results.filter(r=>r.status==="fulfilled").length,1);assert.equal(paid(m.calls).length,1);assert.equal(m.walletCalls.length,1);
});
test("expired quote and price changed just before execution fail closed",async()=>{
  const before=fakeTime;const m=mock(),q=await m.commerce.prepare(baseInput);
  fakeTime+=60_000;try{await assert.rejects(m.commerce.execute(q.intent_id),/expired/);assert.equal(m.walletCalls.length,0);}finally{fakeTime=before;}
  let reads=0;const n=mock({catalogMutate:c=>{if(++reads>1)c.cdm.consequential_evidence.direct_price_usd="0.02";return c;}});
  const q2=await n.commerce.prepare(baseInput);
  await assert.rejects(n.commerce.execute(q2.intent_id),/rail_not_payable/);assert.equal(n.walletCalls.length,0);
});
test("missing, invalid or revoked trusted issuer snapshot prevents payment",async()=>{
  for(const snapshot of [undefined,{...keys,revoked:[keys.keys[0].key_id]},{...keys,retired:[keys.keys[0].key_id]},{...keys,keys:[{...keys.keys[0],public_key_pem:"not a public key"}]}]){
    const m=mock({config:{keys:snapshot}}),q=await m.commerce.prepare(baseInput);
    await assert.rejects(m.commerce.execute(q.intent_id),/trusted_production_key/);
    assert.equal(m.walletCalls.length,0);assert.equal(paid(m.calls).length,0);
  }
});
test("ambiguous settlement or altered delivery never prompts another charge and returns no private proof",async()=>{
  for(const options of [{throwPaid:true},{deliveryStatus:503},{deliveryStatus:402},{deliveryMutate:r=>({...r,payment:{...r.payment,amount_usd:"0.02"}})},{deliveryMutate:r=>({...r,evidence:{...r.evidence,signature:"invalid"}})},{deliveryMutate:r=>({...r,evidence:localEvidence(baseInput,p=>({...p,kind:"prediction",parent_record_sha256s:[...parents].sort()}))})}]){
    const m=mock(options),q=await m.commerce.prepare(baseInput);
    const r=await m.commerce.execute(q.intent_id);
    assert.equal(r.status,"delivery_unconfirmed");assert.match(r.recovery,/Do not pay again/);
    assert.equal(paid(m.calls).length,1);
    assert(!JSON.stringify(r).includes(fakeSignature));assert(!JSON.stringify(r).includes("secret should never"));
    await assert.rejects(m.commerce.execute(q.intent_id),/consumed/);
    assert.equal(paid(m.calls).length,1);
  }
});
test("pinned local custody verifier supports free unchanged and modified A-B-C handoffs",()=>{
  const e=localEvidence({...baseInput,parent_record_sha256s:[...parents].sort()}),a=generateKeyPairSync("ed25519"),b=generateKeyPairSync("ed25519"),c=generateKeyPairSync("ed25519");
  const root=initCustody(e,keys);
  const ab=acceptHandoff(root,proposeHandoff(root,keys,digest,a.privateKey,b.publicKey),keys,digest,b.privateKey);
  const changed="e".repeat(64);
  const abc=acceptHandoff(ab,proposeHandoff(ab,keys,changed,b.privateKey,c.publicKey),keys,changed,c.privateKey);
  const result=verifyCustody(abc,keys,changed,{originalArtifactSha256:digest});
  assert.equal(result.handoffs,2);assert.equal(result.changes,1);
  assert.throws(()=>verifyCustody(abc,keys,digest));
});

test("HTTP 200 with invalid evidence reports a distinct reason, cancels nothing twice and never re-pays",async()=>{
  for(const options of [{deliveryMutate:r=>({...r,evidence:{...r.evidence,signature:"invalid"}})},{deliveryMutate:r=>({...r,payment:{...r.payment,amount_usd:"0.02"}})}]){
    const m=mock(options),q=await m.commerce.prepare(baseInput);
    const r=await m.commerce.execute(q.intent_id);
    assert.equal(r.status,"delivery_unconfirmed");assert.equal(r.reason,"delivered_evidence_verification_failed");assert.match(r.recovery,/Do not pay again/);
    assert.equal(paid(m.calls).length,1);
    await assert.rejects(m.commerce.execute(q.intent_id),/consumed/);assert.equal(paid(m.calls).length,1);
  }
  for(const options of [{throwPaid:true},{deliveryStatus:503},{deliveryStatus:402}]){
    const m=mock(options),q=await m.commerce.prepare(baseInput);
    const r=await m.commerce.execute(q.intent_id);
    assert.equal(r.status,"delivery_unconfirmed");assert.equal(r.reason,"delivery_unconfirmed");assert.equal(paid(m.calls).length,1);
  }
});
test("signed payment resource accepts standard x402 ResourceInfo fields and rejects unknown keys",async()=>{
  const ok=mock({signer:q=>authorization(q,p=>{p.resource={...p.resource,description:"Signed Action Attestation",mimeType:"application/json"};return p;})});
  const q1=await ok.commerce.prepare(baseInput);assert.equal((await ok.commerce.execute(q1.intent_id)).status,"verified_delivery");
  for(const mutate of [p=>{p.resource={...p.resource,callback:"https://attacker.invalid"};return p;},p=>{p.resource={mimeType:"application/json"};return p;},p=>{p.resource="https://certifieddata.io";return p;}]){
    const m=mock({signer:q=>authorization(q,mutate)}),q=await m.commerce.prepare(baseInput);
    await assert.rejects(m.commerce.execute(q.intent_id),/unsupported_signed_payment_shape/);assert.equal(paid(m.calls).length,0);
  }
});

// Optional unused-reservation release and session spend cap (host wallet adapter).
import { createWalletAdapter } from "../src/wallet-adapter.mjs";
function releaseRecorder({throws=false}={}){
  const released=[];
  return {released,fn:async info=>{released.push(info);if(throws)throw Error("release store down");}};
}
function hostAdapter({released,maxSessionMicroUsd,maxSessionAttempts,log=[]}={}){
  return createWalletAdapter({
    reserveAuthorizedIntent:async r=>{log.push("reserve:"+r.intent_id);return {approved:true,reserved:true,intent_id:r.intent_id,operation_id:"op-"+r.intent_id};},
    createPaymentPayload:async required=>{log.push("sign");const a=required.accepts[0],sec=Math.floor(fakeTime/1000);
      return {x402Version:2,resource:{url:required.resource.url},accepted:a,payload:{signature:fakeSignature,authorization:{from:buyer,to:a.payTo,value:a.amount,validAfter:String(sec-1),validBefore:String(sec+30),nonce:"0x"+"6".repeat(64)}}};},
    persistOriginalAuthorization:async()=>{log.push("persist");return true;},
    releaseUnusedReservation:released?.fn,maxSessionMicroUsd,maxSessionAttempts,
  });
}
test("pre-send abort after durable reservation releases the unused reservation exactly once",async()=>{
  const before=fakeTime;
  // invalid signed header (amount mutated), unsupported shape, expired after authorization
  for(const [signer,pattern] of [
    [q=>authorization(q,p=>{p.payload.authorization.value="20000";return p;}),/signed_authorization_mismatch/],
    [q=>authorization(q,p=>{p.resource={...p.resource,callback:"https://attacker.invalid"};return p;}),/unsupported_signed_payment_shape/],
    [q=>{const a=authorization(q);fakeTime+=60_000;return a;},/intent_expired_no_submission/],
    [q=>({...authorization(q),approved:false}),/wallet_denied_or_not_durably_reserved/],
  ]){
    const rec=releaseRecorder(),m=mock({signer,config:{releaseUnusedReservation:rec.fn}}),q=await m.commerce.prepare(baseInput);
    try{await assert.rejects(m.commerce.execute(q.intent_id),pattern);}finally{fakeTime=before;}
    assert.equal(paid(m.calls).length,0);
    assert.equal(rec.released.length,1);assert.equal(rec.released[0].intent_id,q.intent_id);assert.equal(rec.released[0].submitted,false);
    assert.match(rec.released[0].reason,/^[a-z][a-z_]{2,80}$/);
    assert.equal(JSON.stringify(rec.released).includes(fakeSignature),false);
  }
});
test("wallet denial without persisted authorization does not release anything",async()=>{
  for(const signer of [q=>({...authorization(q),approved:false,persisted:false}),q=>({approved:false}),async()=>{throw Error("signer secret");}]){
    const rec=releaseRecorder(),m=mock({signer,config:{releaseUnusedReservation:rec.fn}}),q=await m.commerce.prepare(baseInput);
    await assert.rejects(m.commerce.execute(q.intent_id));assert.equal(paid(m.calls).length,0);
    assert.equal(rec.released.length,typeof signer==="function" && signer.constructor.name==="AsyncFunction"?1:0);
  }
});
test("release is never invoked once the payment request was sent, including ambiguous or failed delivery",async()=>{
  for(const options of [{},{throwPaid:true},{deliveryStatus:503},{deliveryStatus:402},{deliveryMutate:r=>({...r,evidence:{...r.evidence,signature:"invalid"}})}]){
    const rec=releaseRecorder(),m=mock({...options,config:{releaseUnusedReservation:rec.fn}}),q=await m.commerce.prepare(baseInput);
    await m.commerce.execute(q.intent_id);
    assert.equal(paid(m.calls).length,1);assert.equal(rec.released.length,0);
  }
});
test("a throwing release callback never masks the original fail-closed error",async()=>{
  const rec=releaseRecorder({throws:true});
  const m=mock({signer:q=>authorization(q,p=>{p.payload.authorization.value="20000";return p;}),config:{releaseUnusedReservation:rec.fn}});
  const q=await m.commerce.prepare(baseInput);
  await assert.rejects(m.commerce.execute(q.intent_id),/^Error: signed_authorization_mismatch$/);
  assert.equal(rec.released.length,1);assert.equal(paid(m.calls).length,0);
  assert.throws(()=>createCommerce({pins,keys,releaseUnusedReservation:true}),/invalid_release_unused_reservation_callback/);
});
test("createWalletAdapter session cap via authorizeAndSign blocks fresh intents without signing or paying",async()=>{
  const rec=releaseRecorder(),log=[];
  const adapter=hostAdapter({released:rec,maxSessionMicroUsd:10_000,log});
  const m=mock({config:{authorizeAndSign:adapter}});
  const q1=await m.commerce.prepare(baseInput);
  assert.equal((await m.commerce.execute(q1.intent_id)).status,"verified_delivery");
  const q2=await m.commerce.prepare({...baseInput,rail:"stripe"});
  await assert.rejects(m.commerce.execute(q2.intent_id),/wallet_denied_or_not_durably_reserved/);
  assert.equal(paid(m.calls).length,1);
  assert.equal(log.filter(x=>x==="sign").length,1);
  assert.deepEqual(rec.released.map(r=>[r.intent_id,r.reason]),[[q2.intent_id,"session_spend_cap_reached"]]);
  assert.equal(adapter.sessionUsage().spent_micro_usd,10_000);
});
test("createWalletAdapter release is picked up automatically and restores the session budget after a pre-send abort",async()=>{
  const rec=releaseRecorder(),log=[];
  const adapter=hostAdapter({released:rec,maxSessionAttempts:1,log});
  let corrupt=true;
  const signer=async q=>{const a=await adapter(q);if(corrupt&&a.approved){corrupt=false;const p=JSON.parse(Buffer.from(a.payment_signature,"base64"));p.payload.authorization.value="20000";return {...a,payment_signature:header(p)};}return a;};
  signer.releaseUnusedReservation=info=>adapter.releaseUnusedReservation(info);
  const m=mock({config:{authorizeAndSign:signer}});
  const q1=await m.commerce.prepare(baseInput);
  await assert.rejects(m.commerce.execute(q1.intent_id),/signed_authorization_mismatch/);
  assert.equal(paid(m.calls).length,0);
  assert.deepEqual(rec.released.map(r=>[r.intent_id,r.reason]),[[q1.intent_id,"signed_authorization_mismatch"]]);
  assert.equal(adapter.sessionUsage().attempts,0);
  const q2=await m.commerce.prepare(baseInput);
  assert.equal((await m.commerce.execute(q2.intent_id)).status,"verified_delivery");
  assert.equal(rec.released.length,1);assert.equal(paid(m.calls).length,1);
});
