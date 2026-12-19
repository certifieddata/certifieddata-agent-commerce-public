// CDMCP v2 client-side boundary. No wallet, API key, payment processing or network-fetched code.
// An application-controlled wallet adapter is required to sign and durably reserve spending.
import { createHash, createPublicKey, randomBytes } from "node:crypto";
import { verifyPassport } from "./vendor/verify.mjs";
import { buildSharePack } from "./vendor/prepare.mjs";

export const ORIGIN = "https://certifieddata.io";
export const CATALOG = ORIGIN + "/api/machine/catalog";
export const SPEC = ORIGIN + "/spec/evidence/v1/";
export const GUIDE = ORIGIN + "/agents/workflows#portable-evidence";
export const KINDS = Object.freeze(["research_report","generated_dataset","prediction","purchased_artifact","executed_task","delivered_document","ai_decision"]);
export const PRICE = "0.01";
export const ATOMIC = "10000";
export const NETWORK = "eip155:8453";
export const ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const PRODUCT = "cdm_action_attestation_v1";
export const RAILS = Object.freeze({ direct: ORIGIN + "/api/cdm/evidence", stripe: ORIGIN + "/api/cdm/stripe/evidence" });
const address = x => typeof x === "string" && /^0x[0-9a-f]{40}$/i.test(x) && !/^0x0{40}$/i.test(x);
const hex = x => typeof x === "string" && /^[0-9a-f]{64}$/.test(x);
const sameAddress = (a,b) => address(a) && address(b) && a.toLowerCase() === b.toLowerCase();
const obj = x => x !== null && typeof x === "object" && !Array.isArray(x);
const exact = (x,keys) => obj(x) && Object.keys(x).length===keys.length && keys.every(k=>Object.hasOwn(x,k));
const fail = code => { throw new Error(code); };
const hash = x => createHash("sha256").update(x).digest("hex");
const stable = x => Array.isArray(x) ? "["+x.map(stable).join(",")+"]" : obj(x) ? "{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+stable(x[k])).join(",")+"}" : JSON.stringify(x);
const asString = x => typeof x === "string" && /^\d{1,16}$/.test(x);
const MAX_BODY = 262144;
const TTL_MS = 45_000;

function validateInput(input) {
  if (!obj(input) || Object.keys(input).some(k=>!["rail","kind","sha256","parent_record_sha256s"].includes(k)) ||
      !Object.hasOwn(RAILS,input.rail) || !KINDS.includes(input.kind) || !hex(input.sha256)) fail("invalid_evidence_descriptor");
  const parents=input.parent_record_sha256s ?? [];
  if (!Array.isArray(parents) || parents.length>4 || !parents.every(hex) || new Set(parents).size!==parents.length) fail("invalid_parent_digests");
  return { rail:input.rail, body:{kind:input.kind,sha256:input.sha256,parent_record_sha256s:[...parents].sort()} };
}
function decodeHeader(h) {
  if (typeof h!=="string" || h.length>32768 || !/^[A-Za-z0-9+/]+={0,2}$/.test(h)) fail("invalid_x402_header");
  try {
    const bytes=Buffer.from(h,"base64");
    if(bytes.toString("base64")!==h) fail("invalid_x402_header");
    return JSON.parse(bytes.toString("utf8"));
  } catch { fail("invalid_x402_header"); }
}
async function boundedJson(res) {
  if(!res.body) fail("missing_json");
  const reader=res.body.getReader(),chunks=[];
  let n=0;
  try {
    while(true){const {done,value}=await reader.read();if(done)break;n+=value.byteLength;if(n>MAX_BODY) {await reader.cancel();fail("response_too_large");}chunks.push(Buffer.from(value));}
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch { fail("invalid_or_oversize_json"); }
  finally { reader.releaseLock(); }
}
function configPins(pins) {
  const out={};
  for(const rail of Object.keys(RAILS)) {
    const pin=pins?.[rail];
    if(pin!==undefined && pin!=="" && !address(pin)) fail("invalid_configured_recipient");
    if(pin)out[rail]=pin;
  }
  return Object.freeze(out);
}
function validateCatalog(data, rail) {
  const c=data?.cdm, ce=c?.consequential_evidence;
  if(ce?.product_id!==PRODUCT || ce.method!=="POST" || c.payment?.protocol!=="x402 v2" ||
     c.payment.asset!=="USDC" || c.payment.network!=="Base") fail("invalid_catalog");
  const price=rail==="direct"?ce.direct_price_usd:ce.stripe_price_usd;
  const url=rail==="direct"?ce.direct_url:ce.stripe_url;
  const payable=rail==="direct"?ce.direct_payable:ce.stripe_payable;
  const railPayable=rail==="direct"?c.payment.direct_payable:c.payment.stripe_payable;
  return { rail, url:RAILS[rail], price_usd:PRICE, payable:payable===true&&railPayable===true&&c.payment.micro_payable===true&&price===PRICE&&url===RAILS[rail] };
}
function validateChallenge(data, rail, pin) {
  const a=data?.accepts?.[0];
  if(data?.x402Version!==2 || !Array.isArray(data.accepts) || data.accepts.length!==1 ||
    data.resource?.url!==RAILS[rail] || a?.scheme!=="exact" || a.network!==NETWORK || a.amount!==ATOMIC ||
    !sameAddress(a.asset,ASSET) || !sameAddress(a.payTo,pin) || !Number.isInteger(a.maxTimeoutSeconds) ||
    a.maxTimeoutSeconds<1 || a.maxTimeoutSeconds>60 || !exact(a.extra,["name","version"]) ||
    a.extra.name!=="USD Coin" || a.extra.version!=="2") fail("challenge_terms_mismatch");
  // Only the known CDM exact/EIP-3009 contract is passed to the wallet.
  return {x402Version:2, resource:{url:RAILS[rail],mimeType:"application/json"}, accepts:[{
    scheme:"exact",network:NETWORK,amount:ATOMIC,asset:ASSET,payTo:pin,maxTimeoutSeconds:a.maxTimeoutSeconds,
    extra:{name:"USD Coin",version:"2"}
  }]};
}
function validateSignedHeader(header, quote, now) {
  const p=decodeHeader(header);
  if(!obj(p) || Object.keys(p).some(k=>!["x402Version","resource","accepted","payload","extensions"].includes(k)) ||
     (p.extensions!==undefined && (!obj(p.extensions) || Object.keys(p.extensions).length!==0)) ||
     !exact(p.payload,["authorization","signature"]) ||
     !exact(p.accepted,["scheme","network","amount","asset","payTo","maxTimeoutSeconds","extra"]) ||
     // resource is optional in the x402 v2 payload schema; when present allow only standard ResourceInfo keys.
     (p.resource!==undefined && (!obj(p.resource) || !Object.hasOwn(p.resource,"url") ||
       Object.keys(p.resource).some(k=>!["url","description","mimeType","serviceName","tags","iconUrl"].includes(k))))) fail("unsupported_signed_payment_shape");
  const accepted=validateChallenge({x402Version:p?.x402Version,resource:p?.resource,accepts:[p?.accepted]},quote.rail,quote.required.accepts[0].payTo).accepts[0];
  if(stable(accepted)!==stable(quote.required.accepts[0])) fail("signed_terms_mismatch");
  const auth=p?.payload?.authorization;
  const seconds=Math.floor(now/1000);
  if(!exact(auth,["from","to","value","validAfter","validBefore","nonce"]) ||
    !address(auth.from) || !sameAddress(auth.to,accepted.payTo) || auth.value!==ATOMIC ||
    !asString(auth.validAfter) || !asString(auth.validBefore) || Number(auth.validAfter)>seconds ||
    Number(auth.validBefore)<=seconds || Number(auth.validBefore)>seconds+accepted.maxTimeoutSeconds+5 ||
    !/^0x[0-9a-f]{64}$/i.test(String(auth.nonce)) || !/^0x[0-9a-f]{130}$/i.test(String(p?.payload?.signature))) fail("signed_authorization_mismatch");
  // EIP-3009 signature cryptography and settlement are verified by the existing facilitator.
}
function trustedSnapshot(keys) {
  if(keys?.schema!=="signing-keys.v1" || keys.issuer_url!==ORIGIN || !Array.isArray(keys.keys) ||
     !Array.isArray(keys.revoked) || !Array.isArray(keys.retired)) fail("trusted_production_key_snapshot_required");
  const keyId=k=>typeof k==="string"?k:k?.key_id;
  if([...keys.revoked,...keys.retired].some(k=>typeof keyId(k)!=="string"))fail("trusted_production_key_snapshot_required");
  const inactive=new Set([...keys.revoked,...keys.retired].map(keyId));
  const fingerprint=k=>{try{
    const publicKey=createPublicKey(String(k?.public_key_pem).replaceAll("\\n","\n"));
    return publicKey.asymmetricKeyType==="ed25519"?hash(publicKey.export({type:"spki",format:"der"})):null;
  }catch{return null;}};
  const revokedFingerprints=new Set(keys.revoked.map(fingerprint).filter(Boolean));
  const active=keys.keys.some(k=>{
    if(typeof k?.key_id!=="string" || inactive.has(k.key_id) ||
       !(k.key_id.toLowerCase().startsWith("cdm-evidence-") || (Array.isArray(k.products)&&k.products.includes("portable_evidence"))))return false;
    const fp=fingerprint(k);
    return fp!==null&&!revokedFingerprints.has(fp);
  });
  if(!active)fail("trusted_production_key_snapshot_required");
}
function verifyDelivery(json,quote,keys) {
  const p=json?.payment, e=json?.evidence;
  if(json?.ok!==true || json.product!==PRODUCT || p?.amount_usd!==PRICE || p.network!==NETWORK || p.destination!==quote.rail ||
     !/^0x[0-9a-f]{64}$/i.test(String(p.transaction))) fail("delivery_unconfirmed");
  const result=verifyPassport(e,keys,quote.body.sha256);
  if(result.issuer_origin!==ORIGIN || result.kind!==quote.body.kind || result.assertion!=="submitted_digest" ||
    stable(e.payload.parent_record_sha256s)!==stable(quote.body.parent_record_sha256s)) fail("delivered_evidence_mismatch");
  // Return only the portable object, never the private receipt, transaction ID or payment credential.
  return {status:"verified_delivery",issuer_signature_verified:true,artifact_digest_matched:true,evidence:e,
    share:buildSharePack(e),price_usd:PRICE,rail:quote.rail,replayed:p.replayed===true,
    parent_references_verified:result.parent_references_verified};
}

/**
 * The optional trusted wallet adapter must decide authorization outside model output,
 * enforce durable shared budgets and operation identity/idempotency, and privately
 * persist the exact signed header and request before returning it.
 * It receives an immutable quote snapshot and returns only to this trusted runtime;
 * no MCP input/return value carries a payment signature.
 * No adapter is loaded by the stock stdio CLI. No automatic signed retries.
 */
export function createCommerce({pins={},fetchImpl=fetch,now=Date.now,keys,authorizeAndSign,releaseUnusedReservation}={}) {
  const configuredPins=configPins(pins);
  const snapshot=keys===undefined?undefined:structuredClone(keys);
  const pending=new Map();
  const payer=typeof authorizeAndSign==="function";
  if(releaseUnusedReservation!==undefined && typeof releaseUnusedReservation!=="function") fail("invalid_release_unused_reservation_callback");
  // Optional host callback, or the one exposed by createWalletAdapter(). Used only before submission.
  const releaseUnused=typeof releaseUnusedReservation==="function"?releaseUnusedReservation:
    typeof authorizeAndSign?.releaseUnusedReservation==="function"?info=>authorizeAndSign.releaseUnusedReservation(info):undefined;
  const verifyingSnapshot=()=>{trustedSnapshot(snapshot);return snapshot;};
  async function request(url,method="GET",body,header) {
    try{
      return await fetchImpl(url,{method,redirect:"error",cache:"no-store",signal:AbortSignal.timeout(30_000),
        headers:{accept:"application/json",...(body?{"content-type":"application/json"}:{}),...(header?{"PAYMENT-SIGNATURE":header}:{})},
        ...(body?{body:JSON.stringify(body)}:{})});
    }catch{fail("request_failed");}
  }
  async function catalog() {
    const r=await request(CATALOG);
    if(r.status!==200)fail("catalog_unavailable");
    return await boundedJson(r);
  }
  async function discover() {
    const data=await catalog();
    return {product_id:PRODUCT,price_usd:PRICE,additional_certifieddata_fees_usd:"0.00",
      rails:Object.keys(RAILS).map(rail=>({...validateCatalog(data,rail),recipient_pin_configured:!!configuredPins[rail]})),
      kinds:[...KINDS],catalog:CATALOG,spec:SPEC+"README.md",workflow_guide:GUIDE,
      adoption_graph:SPEC+"adoption-graph.json",offline_examples:SPEC+"workflow-examples.json",
      verification_price_usd:"0.00",custody_price_usd:"0.00",wallet_execution_configured:payer};
  }
  async function prepare(input) {
    const {rail,body}=validateInput(input);
    if(!configuredPins[rail])fail("recipient_pin_required");
    if(!validateCatalog(await catalog(),rail).payable)fail("rail_not_payable_at_approved_price");
    const r=await request(RAILS[rail],"POST",body);
    // No secret was submitted. Paused/503, redirects, changed prices, alternate assets all fail closed.
    if(r.status!==402)fail("payment_challenge_unavailable");
    const required=validateChallenge(decodeHeader(r.headers.get("payment-required")),rail,configuredPins[rail]);
    await r.body?.cancel();
    const created=now();
    for(const [id,q] of pending)if(q.expires_at<=created)pending.delete(id);
    if(pending.size>=32)fail("too_many_pending_intents");
    const quote={intent_id:randomBytes(16).toString("hex"),rail,method:"POST",url:RAILS[rail],body,required,
      price_usd:PRICE,expires_at:created+Math.min(TTL_MS,required.accepts[0].maxTimeoutSeconds*1000)};
    pending.set(quote.intent_id,structuredClone(quote));
    return {...structuredClone(quote),status:"unsigned_intent",wallet_execution_configured:payer,
      request_sha256:hash(stable({method:quote.method,url:quote.url,body:quote.body})),
      authorization:"An independent wallet must approve this exact request; no payment has been made."};
  }
  async function execute(intentId) {
    if(!payer)fail("trusted_wallet_adapter_required");
    verifyingSnapshot();
    const quote=pending.get(intentId);
    if(!quote || quote.expires_at<=now())fail("intent_missing_expired_or_consumed");
    // Consume before awaits: one attempt in this process. Durable cross-process
    // authorization / budget reservations and exact replay are the adapter's responsibility.
    pending.delete(intentId);
    if(!validateCatalog(await catalog(),quote.rail).payable)fail("rail_not_payable_at_approved_price");
    if(quote.expires_at<=now())fail("intent_expired");
    // From the wallet call until the paid request is sent, an abort can leave a durable reservation that
    // was never submitted. Notify the host so it can release it. Best effort: never throws, never includes
    // the payment signature, and never replaces the original fail-closed error.
    const releaseBeforeSend=async reason=>{
      if(!releaseUnused)return;
      try{await releaseUnused(Object.freeze({intent_id:intentId,rail:quote.rail,reason,submitted:false}));}catch{}
    };
    let authorization;
    try{authorization=await authorizeAndSign(structuredClone(quote));}
    catch{await releaseBeforeSend("wallet_authorization_failed_no_submission");fail("wallet_authorization_failed_no_submission");}
    if(authorization?.approved!==true || authorization.intent_id!==intentId || authorization.persisted!==true ||
      typeof authorization.payment_signature!=="string"){
      // Only when the wallet says it persisted an authorization for this intent; a plain denial or a
      // session-cap refusal reserved nothing that this executor should release.
      if(authorization?.persisted===true && authorization.intent_id===intentId)await releaseBeforeSend("wallet_denied_or_not_durably_reserved");
      fail("wallet_denied_or_not_durably_reserved");
    }
    if(quote.expires_at<=now()){await releaseBeforeSend("intent_expired_no_submission");fail("intent_expired_no_submission");}
    try{validateSignedHeader(authorization.payment_signature,quote,now());}
    catch(error){await releaseBeforeSend(/^[a-z][a-z_]{2,80}$/.test(String(error?.message))?error.message:"signed_authorization_rejected");throw error;}
    // Exactly one network submission using the original deterministic body.
    // On ambiguous outcomes do not request another signature; recover externally
    // with the exact privately persisted original authorization and identical body.
    const recovery="Do not pay again. Recover privately with the exact original request and persisted payment authorization; verify delivered evidence before forwarding.";
    let response, json;
    try {
      response=await request(quote.url,quote.method,quote.body,authorization.payment_signature);
      if(response.status!==200){await response.body?.cancel?.();fail("delivery_unconfirmed");}
      json=await boundedJson(response);
    }catch{
      return {status:"delivery_unconfirmed",reason:"delivery_unconfirmed",intent_id:intentId,price_usd:PRICE,recovery};
    }
    // A delivered HTTP 200 whose evidence fails local verification is reported distinctly; it is still never re-paid.
    try {
      return verifyDelivery(json,quote,verifyingSnapshot());
    }catch{
      return {status:"delivery_unconfirmed",reason:"delivered_evidence_verification_failed",intent_id:intentId,price_usd:PRICE,recovery};
    }
  }
  return Object.freeze({discover,prepare,execute,walletExecutionConfigured:payer});
}
