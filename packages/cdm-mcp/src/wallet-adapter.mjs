// Reference adapter for a trusted local host, NOT an MCP tool.
// The callbacks live in the payer's trust boundary. They must enforce real durable
// authorization/reservation and secure credential storage; no model callbacks.
//
// Optional defense in depth (host-configured, off by default):
//   maxSessionMicroUsd / maxSessionAttempts  bound cumulative spend / signing attempts
//     for this process session, even when the caller mints a fresh intent_id per quote.
//   releaseUnusedReservation                told when a reservation this adapter made was
//     never submitted, so the host can release it. Never called once a payment was sent.
export const PRICE_MICRO_USD = 10_000; // one $0.01 payment = 10,000 micro-USD
const cap = (value, code) => {
  if (value === undefined) return undefined;
  if (!Number.isSafeInteger(value) || value < 0) throw Error(code);
  return value;
};
const safeReason = r => typeof r === "string" && /^[a-z][a-z_]{2,80}$/.test(r) ? r : "unused_reservation";

export function createWalletAdapter({reserveAuthorizedIntent,createPaymentPayload,persistOriginalAuthorization,
  releaseUnusedReservation,maxSessionMicroUsd,maxSessionAttempts}={}) {
  if([reserveAuthorizedIntent,createPaymentPayload,persistOriginalAuthorization].some(fn=>typeof fn!=="function"))throw Error("three_trusted_wallet_callbacks_required");
  if(releaseUnusedReservation!==undefined && typeof releaseUnusedReservation!=="function")throw Error("invalid_release_unused_reservation_callback");
  const microCap=cap(maxSessionMicroUsd,"invalid_max_session_micro_usd");
  const attemptCap=cap(maxSessionAttempts,"invalid_max_session_attempts");
  let spentMicroUsd=0, attempts=0;
  // intent_id -> {operation_id, counted, released}. Only reservations this adapter made are tracked.
  const reservations=new Map();

  // Best effort: never throws, never forwards host error text, never carries a payment signature.
  async function release(intentId, reason) {
    const rec=typeof intentId==="string"?reservations.get(intentId):undefined;
    if(!rec || rec.released)return {released:false};
    rec.released=true;
    if(rec.counted){rec.counted=false;attempts-=1;spentMicroUsd-=PRICE_MICRO_USD;}
    if(!releaseUnusedReservation)return {released:false};
    try{
      await releaseUnusedReservation(Object.freeze({intent_id:intentId,operation_id:rec.operation_id,reason:safeReason(reason),submitted:false}));
      return {released:true};
    }catch{return {released:false};}
  }

  const adapter=async quote=>{
    // This reservation must atomically bind a pre-authorized host operation to the
    // quote body, rail, asset, amount, recipient and deadline; reject duplicate
    // operation IDs across restarts, including when the model requests a new quote.
    const claim=await reserveAuthorizedIntent(structuredClone(quote));
    if(claim?.approved!==true || claim?.reserved!==true || claim?.intent_id!==quote.intent_id ||
      typeof claim.operation_id!=="string" || !claim.operation_id || claim.duplicate===true)return {approved:false};
    reservations.set(quote.intent_id,{operation_id:claim.operation_id,counted:false,released:false});
    // Session cap: checked and counted synchronously before any signing.
    if((microCap!==undefined && spentMicroUsd+PRICE_MICRO_USD>microCap) || (attemptCap!==undefined && attempts+1>attemptCap)){
      await release(quote.intent_id,"session_spend_cap_reached");
      return {approved:false};
    }
    attempts+=1;spentMicroUsd+=PRICE_MICRO_USD;reservations.get(quote.intent_id).counted=true;
    let payload, persisted;
    try{
      // Compatible with a caller-controlled x402Client.createPaymentPayload(required).
      // The external signer owns its private keys; this package does not configure one.
      payload=await createPaymentPayload(structuredClone(quote.required));
      const payment_signature=Buffer.from(JSON.stringify(payload),"utf8").toString("base64");
      // Persist before transmission. Ambiguous failure retains the reservation and
      // exact authorization for recovery — never generate a replacement here.
      persisted=await persistOriginalAuthorization({
        operation_id:claim.operation_id,intent_id:quote.intent_id,url:quote.url,method:quote.method,
        body:structuredClone(quote.body),payment_signature
      });
      if(persisted!==true){await release(quote.intent_id,"authorization_not_persisted");return {approved:false};}
      return {approved:true,intent_id:quote.intent_id,persisted:true,payment_signature};
    }catch(error){
      // Signing or persistence threw before anything was returned for submission.
      await release(quote.intent_id,"wallet_authorization_failed_no_submission");
      throw error;
    }
  };
  // Called by createCommerce() only for aborts before the paid HTTP request is sent.
  adapter.releaseUnusedReservation=async info=>release(info?.intent_id,info?.reason);
  adapter.sessionUsage=()=>Object.freeze({spent_micro_usd:spentMicroUsd,attempts,
    max_session_micro_usd:microCap??null,max_session_attempts:attemptCap??null});
  return adapter;
}
