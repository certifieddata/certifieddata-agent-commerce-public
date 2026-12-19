// NO FUNDS. Real x402 SDK signs with an ephemeral local account; every HTTP call is mocked.
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { x402Client } from "@x402/core/client";
import { registerExactEvmScheme } from "@x402/evm/exact/client";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { createCommerce, CATALOG, RAILS, ORIGIN, PRODUCT, NETWORK, ASSET, ATOMIC } from "../../../packages/cdm-mcp/src/commerce.mjs";
import { createWalletAdapter } from "../../../packages/cdm-mcp/src/wallet-adapter.mjs";

test("real pinned SDK exact EIP-3009 shape crosses CDMCP host boundary, never calls a real endpoint",async()=>{
  const pins={direct:"0x"+"1".repeat(40),stripe:"0x"+"2".repeat(40)};
  const issuer=generateKeyPairSync("ed25519");
  const keys={schema:"signing-keys.v1",issuer_url:ORIGIN,keys:[{key_id:"test-cdm-only",products:["portable_evidence"],public_key_pem:issuer.publicKey.export({type:"spki",format:"pem"})}],revoked:[],retired:[]};
  for(const rail of Object.keys(RAILS)){
    const client=new x402Client();
    registerExactEvmScheme(client,{signer:privateKeyToAccount(generatePrivateKey()),networks:[NETWORK],
      policies:[(_v,reqs)=>reqs.filter(r=>r.amount===ATOMIC&&r.payTo===pins[rail]&&r.network===NETWORK)]});
    client.setSpendControls({maxAmountPerPayment:"$0.01"});
    let saved,paid=0,signatures=0;
    const authorizeAndSign=createWalletAdapter({
      // Local test only: these are in-memory mocks, NOT a production budget store.
      reserveAuthorizedIntent:async q=>({approved:true,reserved:true,intent_id:q.intent_id,operation_id:"mock-"+rail}),
      createPaymentPayload:async r=>{signatures++;return client.createPaymentPayload(r);},
      persistOriginalAuthorization:async r=>{saved=r;return true;},
    });
    const mockFetch=async (url,init)=>{
      if(url===CATALOG)return Response.json({cdm:{payment:{protocol:"x402 v2",asset:"USDC",network:"Base",micro_payable:true,direct_payable:true,stripe_payable:true},
        consequential_evidence:{product_id:PRODUCT,method:"POST",direct_url:RAILS.direct,stripe_url:RAILS.stripe,direct_price_usd:"0.01",stripe_price_usd:"0.01",direct_payable:true,stripe_payable:true}}});
      assert.equal(url,RAILS[rail]);assert.equal(init.redirect,"error");
      const proof=init.headers["PAYMENT-SIGNATURE"];
      if(!proof){
        const required={x402Version:2,resource:{url},accepts:[{scheme:"exact",network:NETWORK,amount:ATOMIC,asset:ASSET,payTo:pins[rail],maxTimeoutSeconds:60,extra:{name:"USD Coin",version:"2"}}]};
        return Response.json({}, {status:402,headers:{"PAYMENT-REQUIRED":Buffer.from(JSON.stringify(required)).toString("base64")}});
      }
      paid++;assert(saved);assert.equal(proof,saved.payment_signature);assert.deepEqual(JSON.parse(init.body),saved.body);
      // No real facilitator/network settlement. Force ambiguous result to check no re-sign.
      return Response.json({}, {status:503});
    };
    const commerce=createCommerce({pins,keys,fetchImpl:mockFetch,authorizeAndSign});
    const intent=await commerce.prepare({rail,kind:"research_report",sha256:"a".repeat(64)});
    assert.equal(paid,0);assert.equal(signatures,0);
    const result=await commerce.execute(intent.intent_id);
    assert.equal(result.status,"delivery_unconfirmed");assert.equal(paid,1);assert.equal(signatures,1);
    await assert.rejects(commerce.execute(intent.intent_id),/consumed/);
    assert.equal(paid,1);assert.equal(signatures,1);assert(!JSON.stringify(result).includes(saved.payment_signature));
  }
});
