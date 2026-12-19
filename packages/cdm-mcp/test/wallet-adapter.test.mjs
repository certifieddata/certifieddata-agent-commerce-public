import { test } from "node:test";
import assert from "node:assert/strict";
import { createWalletAdapter, PRICE_MICRO_USD } from "../src/wallet-adapter.mjs";
const q={intent_id:"test-intent",url:"https://certifieddata.io/api/cdm/evidence",method:"POST",body:{kind:"research_report",sha256:"a".repeat(64),parent_record_sha256s:[]},required:{x402Version:2,accepts:[]},price_usd:"0.01"};
const fresh=(id)=>({...q,intent_id:id});
test("reserve then sign then persist exact request before returning private authorization",async()=>{
  const log=[];
  const adapter=createWalletAdapter({reserveAuthorizedIntent:async r=>{log.push("reserve");assert.deepEqual(r,q);return {approved:true,reserved:true,intent_id:q.intent_id,operation_id:"host-op"};},
    createPaymentPayload:async r=>{log.push("sign");assert.deepEqual(r,q.required);return {test:"fictional-payment"};},
    persistOriginalAuthorization:async r=>{log.push("persist");assert.equal(r.operation_id,"host-op");assert.deepEqual(r.body,q.body);assert.equal(r.url,q.url);assert.deepEqual(JSON.parse(Buffer.from(r.payment_signature,"base64")),{test:"fictional-payment"});return true;}});
  assert.equal((await adapter(q)).persisted,true);assert.deepEqual(log,["reserve","sign","persist"]);
});
test("denied or duplicate host operation does not invoke signer",async()=>{
  for(const claim of [{approved:false},{approved:true,reserved:true,intent_id:q.intent_id,operation_id:"op",duplicate:true},{approved:true,reserved:false,intent_id:q.intent_id,operation_id:"op"}]){
    const adapter=createWalletAdapter({reserveAuthorizedIntent:async()=>claim,createPaymentPayload:async()=>assert.fail("signing forbidden"),persistOriginalAuthorization:async()=>assert.fail("persistence forbidden")});
    assert.deepEqual(await adapter(q),{approved:false});
  }
});
test("failed durable persistence does not return signed payment proof to executor",async()=>{
  const adapter=createWalletAdapter({reserveAuthorizedIntent:async()=>({approved:true,reserved:true,intent_id:q.intent_id,operation_id:"op"}),createPaymentPayload:async()=>({test:"fictional-payment"}),persistOriginalAuthorization:async()=>false});
  assert.deepEqual(await adapter(q),{approved:false});
});

function host(overrides={}){
  const log=[],released=[];
  const callbacks={
    reserveAuthorizedIntent:async r=>{log.push("reserve:"+r.intent_id);return {approved:true,reserved:true,intent_id:r.intent_id,operation_id:"op-"+r.intent_id};},
    createPaymentPayload:async()=>{log.push("sign");return {test:"fictional-payment"};},
    persistOriginalAuthorization:async()=>{log.push("persist");return true;},
    releaseUnusedReservation:async info=>{released.push(info);},
    ...overrides,
  };
  return {callbacks,log,released,signs:()=>log.filter(x=>x==="sign").length};
}
test("optional session spend cap blocks once reached across fresh intent ids, with no signing",async()=>{
  assert.equal(PRICE_MICRO_USD,10_000);
  const h=host();
  const adapter=createWalletAdapter({...h.callbacks,maxSessionMicroUsd:20_000});
  assert.equal((await adapter(fresh("i1"))).approved,true);
  assert.equal((await adapter(fresh("i2"))).approved,true);
  assert.deepEqual(await adapter(fresh("i3")),{approved:false});
  assert.deepEqual(await adapter(fresh("i4")),{approved:false});
  assert.equal(h.signs(),2);
  assert.deepEqual(h.released.map(r=>[r.intent_id,r.operation_id,r.reason,r.submitted]),[["i3","op-i3","session_spend_cap_reached",false],["i4","op-i4","session_spend_cap_reached",false]]);
  assert.deepEqual({...adapter.sessionUsage()},{spent_micro_usd:20_000,attempts:2,max_session_micro_usd:20_000,max_session_attempts:null});
});
test("optional session attempt cap and zero caps fail closed before signing",async()=>{
  const h=host();
  const adapter=createWalletAdapter({...h.callbacks,maxSessionAttempts:1});
  assert.equal((await adapter(fresh("a1"))).approved,true);
  assert.deepEqual(await adapter(fresh("a2")),{approved:false});
  assert.equal(h.signs(),1);
  const z=host();
  const zero=createWalletAdapter({...z.callbacks,maxSessionMicroUsd:0});
  assert.deepEqual(await zero(fresh("z1")),{approved:false});assert.equal(z.signs(),0);
  for(const bad of [{maxSessionMicroUsd:-1},{maxSessionAttempts:1.5},{maxSessionMicroUsd:"10000"},{releaseUnusedReservation:true}])
    assert.throws(()=>createWalletAdapter({...host().callbacks,...bad}));
});
test("concurrent adapter calls cannot exceed the session cap",async()=>{
  const h=host({reserveAuthorizedIntent:async r=>{await new Promise(res=>setTimeout(res,5));return {approved:true,reserved:true,intent_id:r.intent_id,operation_id:"op-"+r.intent_id};}});
  const adapter=createWalletAdapter({...h.callbacks,maxSessionAttempts:2});
  const results=await Promise.all(["c1","c2","c3","c4","c5"].map(id=>adapter(fresh(id))));
  assert.equal(results.filter(r=>r.approved===true).length,2);assert.equal(h.signs(),2);
});
test("releasing an unused reservation restores session budget once and never leaks secrets",async()=>{
  const h=host();
  const adapter=createWalletAdapter({...h.callbacks,maxSessionAttempts:1});
  assert.equal((await adapter(fresh("r1"))).approved,true);
  assert.deepEqual(await adapter(fresh("r2")),{approved:false});
  assert.deepEqual(await adapter.releaseUnusedReservation({intent_id:"r1",reason:"signed_terms_mismatch",payment_signature:"should-not-be-forwarded"}),{released:true});
  assert.deepEqual(await adapter.releaseUnusedReservation({intent_id:"r1",reason:"signed_terms_mismatch"}),{released:false});
  assert.equal(h.released.filter(r=>r.intent_id==="r1").length,1);
  assert.equal(JSON.stringify(h.released).includes("should-not-be-forwarded"),false);
  assert.equal((await adapter(fresh("r3"))).approved,true);
  assert.equal(h.signs(),2);
  // Unknown intents (never reserved by this adapter) are ignored.
  assert.deepEqual(await adapter.releaseUnusedReservation({intent_id:"unknown",reason:"x"}),{released:false});
});
test("signing or persistence failure releases the unused reservation and keeps the original error",async()=>{
  const h=host({createPaymentPayload:async()=>{throw Error("signer offline");}});
  const adapter=createWalletAdapter({...h.callbacks,maxSessionAttempts:1});
  await assert.rejects(adapter(fresh("s1")),/signer offline/);
  assert.deepEqual(h.released.map(r=>[r.intent_id,r.reason]),[["s1","wallet_authorization_failed_no_submission"]]);
  assert.equal(adapter.sessionUsage().attempts,0);
  const p=host({persistOriginalAuthorization:async()=>false});
  const adapter2=createWalletAdapter(p.callbacks);
  assert.deepEqual(await adapter2(fresh("p1")),{approved:false});
  assert.deepEqual(p.released.map(r=>[r.intent_id,r.reason]),[["p1","authorization_not_persisted"]]);
});
test("a throwing release callback never changes adapter results",async()=>{
  const h=host({releaseUnusedReservation:async()=>{throw Error("release store down");},persistOriginalAuthorization:async()=>false});
  const adapter=createWalletAdapter(h.callbacks);
  assert.deepEqual(await adapter(fresh("t1")),{approved:false});
  assert.deepEqual(await adapter.releaseUnusedReservation({intent_id:"t1"}),{released:false});
});
