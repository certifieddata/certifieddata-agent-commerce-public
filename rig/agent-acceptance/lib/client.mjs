import { x402Client } from "@x402/core/client";
import { encodePaymentSignatureHeader } from "@x402/core/http";
import { registerExactEvmScheme } from "@x402/evm/exact/client";
import { EXPECT, MAX_PER_PAYMENT, MAX_AUTHORIZATIONS_PER_RUN, sameAddress } from "./config.mjs";

/**
 * Only terms the rig is willing to sign: Base mainnet, native USDC, exactly 50000 atomic, to the
 * configured merchant address. Anything else is filtered out before a signature is made.
 */
export function rigPolicy(expectedPayTo) {
  return (_version, reqs) => reqs.filter((r) =>
    r.scheme === EXPECT.scheme &&
    r.network === EXPECT.network &&
    String(r.amount) === EXPECT.amountAtomic &&
    sameAddress(r.asset, EXPECT.asset) &&
    sameAddress(r.payTo, expectedPayTo));
}

/**
 * An x402 client with the rig's limits: $0.05 cap per payment, recipient restriction, one
 * authorization per run. signer is a viem account (or any ClientEvmSigner).
 */
export function makeRigClient(signer, expectedPayTo) {
  if (!expectedPayTo) throw new Error("refusing to build a paying client without RIG_EXPECTED_PAYTO");
  let created = 0;
  const client = new x402Client();
  registerExactEvmScheme(client, { signer, networks: [EXPECT.network], policies: [rigPolicy(expectedPayTo)] });
  client.setSpendControls({ maxAmountPerPayment: MAX_PER_PAYMENT });
  client.onBeforePaymentCreation(async () => {
    if (created >= MAX_AUTHORIZATIONS_PER_RUN) return { abort: true, reason: "one authorization per run" };
    created += 1;
  });
  return { client, authorizationsCreated: () => created };
}

export async function signHeader(client, paymentRequired) {
  const payload = await client.createPaymentPayload(paymentRequired);
  return { payload, header: encodePaymentSignatureHeader(payload) };
}
