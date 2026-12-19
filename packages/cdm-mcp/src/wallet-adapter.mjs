// Reference adapter for a trusted local host, NOT an MCP tool.
// The callbacks live in the payer's trust boundary. They must enforce real durable
// authorization/reservation and secure credential storage; no model callbacks.
export function createWalletAdapter({reserveAuthorizedIntent,createPaymentPayload,persistOriginalAuthorization}) {
  if([reserveAuthorizedIntent,createPaymentPayload,persistOriginalAuthorization].some(fn=>typeof fn!=="function"))throw Error("three_trusted_wallet_callbacks_required");
  return async quote=>{
    // This reservation must atomically bind a pre-authorized host operation to the
    // quote body, rail, asset, amount, recipient and deadline; reject duplicate
    // operation IDs across restarts, including when the model requests a new quote.
    const claim=await reserveAuthorizedIntent(structuredClone(quote));
    if(claim?.approved!==true || claim?.reserved!==true || claim?.intent_id!==quote.intent_id ||
      typeof claim.operation_id!=="string" || !claim.operation_id || claim.duplicate===true)return {approved:false};
    // Compatible with a caller-controlled x402Client.createPaymentPayload(required).
    // The external signer owns its private keys; this package does not configure one.
    const payload=await createPaymentPayload(structuredClone(quote.required));
    const payment_signature=Buffer.from(JSON.stringify(payload),"utf8").toString("base64");
    // Persist before transmission. Ambiguous failure retains the reservation and
    // exact authorization for recovery — never generate a replacement here.
    const persisted=await persistOriginalAuthorization({
      operation_id:claim.operation_id,intent_id:quote.intent_id,url:quote.url,method:quote.method,
      body:structuredClone(quote.body),payment_signature
    });
    if(persisted!==true)return {approved:false};
    return {approved:true,intent_id:quote.intent_id,persisted:true,payment_signature};
  };
}
