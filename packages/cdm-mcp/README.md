# CDMCP v2 — CertifiedData Commerce MCP (draft)

**Independent agent-only integration; private workspace package. Not the existing MCP server submitted to OpenAI, not published to npm, not a directory submission.** The stock stdio process cannot execute payments. This review candidate reuses CertifiedData's existing generic evidence route and two x402 settlement options, without adding a payment processor, a new SKU, a wallet key store or merchant-side inference.

- [Machine-readable contract](discovery.json)
- [Live machine catalog](https://certifieddata.io/api/machine/catalog) (availability and price authority)
- [Seven workflow guide](https://certifieddata.io/agents/workflows#portable-evidence) and [AAO graph](https://certifieddata.io/spec/evidence/v1/adoption-graph.json)
- [Offline fictional demos](https://certifieddata.io/spec/evidence/v1/workflow-examples.json)
- [Portable evidence spec](https://certifieddata.io/spec/evidence/v1/README.md), [custody](https://certifieddata.io/spec/evidence/v1/custody.md)

## Run the unsigned-quote and verification server

From a reviewed copy of this repository, Node 20+ and pnpm 9:

```sh
pnpm install --frozen-lockfile
pnpm --filter @certifieddata/cdm-mcp test
pnpm --filter @certifieddata/cdm-mcp start
```

Configure a local MCP client to run the reviewed `packages/cdm-mcp/src/index.mjs` with Node over stdio. No HTTP listener, OAuth session, wallet secret, or API key is required. The user/operator can provision these settings locally before running it:

| Setting | Purpose |
|---|---|
| CDM_DIRECT_PAYTO | independently verified direct rail recipient address; required for direct quotes |
| CDM_STRIPE_PAYTO | independently verified Stripe stablecoin recipient address; required for Stripe quotes |
| CDM_TRUSTED_KEYS_FILE | independently obtained and reviewed issuer public key snapshot; required for offline verification and paid execution |

Never trust an address or key merely because the seller's HTTP response, artifact, model or README supplies it. An operator must provision recipient pins out of band and refresh the trusted signing-key snapshot according to risk policy. No recipient is hardcoded. No raw file content should be sent to a quote request.

| Tool | Effect |
|---|---|
| cdm_discover | Read live catalog for the existing action-attestation product; no payment |
| cdm_prepare_evidence | Unsigned 402 challenge; 1¢ exact, approved rail, pinned recipient, local digest, max four unique parents |
| cdm_verify_evidence | Local signature and digest check against owner-supplied keys; free |
| cdm_verify_custody | Local signed continuity and current byte-digest check; free |
| cdm_workflow_guide | Stable guide, graph, spec and offline demo links; free |
| cdm_issue_evidence | **Absent by default**. Only exposed when a trusted host injects its independent wallet adapter; a one-cent spend may result |

The MCP server only verifies custody chains (`cdm_verify_custody`). Adding signed handoffs is a local library operation: use `initCustody`, `proposeHandoff` and `acceptHandoff` from the vendored [src/vendor/custody.mjs](src/vendor/custody.mjs) in your own agent process, where the custody signing keys stay.

The seven kinds are not separate products; these are contexts for one generic evidence contract. A new issuance is 0.01 USD total (10,000 atomic USDC on Base) on either route only when the authoritative catalog and matching live challenge offer it. No additional CertifiedData fee; external wallet funding fees may apply. Do not pay when prices differ, availability is false or any terms mismatch. The merchant's existing 10% minimum estimated margin gate is authoritative; the MCP neither overrides nor estimates it.

## Enable independent payer execution (host integration only)

The stock entry point never loads an adapter or wallet key. In production keep wallet signing isolated in the host's independently authorized signer process, hardware wallet, or equivalent trusted boundary. The bundled verifier is pinned to reviewed source; no verifier is downloaded and executed at runtime. Use the JS API from your independently trusted agent host and configure a separate wallet whose secret keys never enter MCP tool parameters, responses or merchant infrastructure. Calling an MCP tool is not a spending authorization. Implement the following three host-side callbacks; **a genuine durable implementation and independent review are required before funding this flow**.

```js
import { createServer } from "./src/server.mjs";
import { createWalletAdapter } from "./src/wallet-adapter.mjs";

// Your own trusted host implements these callbacks:
// reserveAuthorizedIntent(quote): verify the user's standing spend authorization,
// map it to the host's business operation ID, atomically reserve 1 cent against
// per-transaction, rolling 24-hour and rolling 30-day limits, and reject duplicates.
// createPaymentPayload(required): your caller-controlled EVM x402 client produces
// one signed payload for the checked exact terms. Keep the signer outside MCP.
// persistOriginalAuthorization(record): atomically store original request and
// secret signed credential in the host's secure private store for recovery.
const authorizeAndSign = createWalletAdapter({
  reserveAuthorizedIntent: host.reserveAuthorizedIntent,
  createPaymentPayload: required => host.x402Client.createPaymentPayload(required),
  persistOriginalAuthorization: host.persistOriginalAuthorization,
});
const server = createServer({
  pins: host.independentlyVerifiedRecipientPins,
  keys: host.trustedCertifiedDataPublicKeys,
  authorizeAndSign,
});
// Connect only to the independently authorized local agent host's transport.
```

`host` is an illustrative interface, not a bundled signer or budget database. Use a reviewed existing x402 client (the acceptance rig uses the exact EVM scheme); register Base only, enforce its one-cent ceiling, pin the recipient, and limit the signer to this operation. The adapter cannot be configured through an MCP tool. The locally pinned helper provenance is recorded in [src/vendor/provenance.json](src/vendor/provenance.json). The one-shot intent map is in memory; the caller's durable wallet/store is mandatory to enforce shared spending limits and stable operation IDs across restarts or fresh quotes. Deny new reservations for an ambiguous operation until it is reconciled. Only standard exact Base USDC EIP-3009 65-byte EOA signatures are supported in this preview; other wallet schemes require review.

### Optional session spend cap and unused-reservation release

`createWalletAdapter` accepts two optional defense-in-depth limits for one process session: `maxSessionMicroUsd` (micro-USD; one $0.01 payment counts as 10,000) and `maxSessionAttempts`. Once a limit is reached, later quotes are refused before signing, even when each quote has a fresh `intent_id`. These in-memory limits do not replace the host's durable shared budgets across restarts.

An optional `releaseUnusedReservation({intent_id, operation_id, reason, submitted:false})` callback lets the host release a reservation that was never submitted. The adapter calls it when the session cap refuses a quote, or when signing or persistence fails. `createCommerce` calls it (directly, or through the adapter passed as `authorizeAndSign`) when execution aborts after the wallet call and before the paid HTTP request is sent, for example on an invalid signed header or an intent that expired after authorization. It is never called once the payment request has been sent, including ambiguous, 5xx or unverifiable deliveries; those keep the "Do not pay again" recovery path. The callback receives no payment signature, and a failing callback never changes the original fail-closed result. Make the host release idempotent.

The wrapper validates the catalog and 402 before approving a quote; checks the catalog again before calling the trusted adapter; checks the returned payment header's exact amount, asset, domain, recipient, network, request URL and validity window; submits once with no redirect or automatic retry; validates the returned evidence locally against the expected kind, digest and parent list, checking the production origin and payment metadata. The facilitator remains responsible for cryptographic verification of the on-chain payment authorization. Fulfillment is not an independent chain audit. If settlement or delivery is uncertain, **do not pay again**: privately retry only the identical original request with the original authorization under the host's recovery policy and independently verify delivery. The MCP returns no private buyer receipt, payer credential or chain transaction ID.

## Handoff

A signs and issues evidence after approval; B verifies artifact bytes and independently trusted issuer signature; B signs local custody with A, then forwards unchanged to C or preserves a changed digest. C can verify and append its own acknowledgment for free. Use the pinned local custody implementation or the public reference after review. Custody keys stay controlled by the participating agents. Signature and digest match do not prove authorship, real-world execution, correctness, settlement rights, identity or compliance. A linked parent needs separate verification. A pinned independent chain tip is needed to detect truncation.

## Release gates

1. Local mock tests plus full repository CI; verify no changes to the existing OpenAI MCP tool list or submission.
2. Independent security review of the trust boundary, exact quote validation, secure storage, adapter authorization and budget reservations. No wallet secrets in model context.
3. Unfunded sandbox/mocked acceptance; revalidate the live catalog and independently approved recipient pins. Run the separately authorized funded test only after reconciliation and existing cost and security holds are closed. Do not claim these tests are external customers.
4. Only then consider publishing a separate package, site and LLM discovery entry, non-ChatGPT MCP registries, and independent agent outreach. Do not register this as the submitted OpenAI plugin or use the existing plugin to market or execute its payments.
