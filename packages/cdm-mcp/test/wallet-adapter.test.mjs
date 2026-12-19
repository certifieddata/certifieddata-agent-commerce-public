import { test } from "node:test";
import assert from "node:assert/strict";
import { createWalletAdapter } from "../src/wallet-adapter.mjs";
const q={intent_id:"test-intent",url:"https://certifieddata.io/api/cdm/evidence",method:"POST",body:{kind:"research_report",sha256:"a".repeat(64),parent_record_sha256s:[]},required:{x402Version:2,accepts:[]},price_usd:"0.01"};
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
