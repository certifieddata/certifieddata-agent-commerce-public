# CDMCP v2 — CertifiedData Commerce MCP

**Published on npm as `@certifieddata/cdm-mcp`.** It is a separate, agent-only local MCP server, distinct from `@certifieddata/mcp-server`, the API-key MCP server submitted to OpenAI. Run it with `npx -y @certifieddata/cdm-mcp` on Node.js 20 or newer. By default it offers five tools (`cdm_discover`, `cdm_prepare_evidence`, `cdm_verify_evidence`, `cdm_verify_custody` and `cdm_workflow_guide`) that need no API keys and spend nothing. Payment execution is off by default: `cdm_issue_evidence` stays unregistered unless the operator sets `CDM_ENABLE_EXTERNAL_SIGNER=1` with the buyer's own local external signer, or a trusted host injects its own wallet adapter. The server reuses CertifiedData's existing generic evidence route and two x402 settlement options, without adding a payment processor, a new SKU, a wallet key store or merchant-side inference.

- [Machine-readable contract](discovery.json)
- [Live machine catalog](https://certifieddata.io/api/machine/catalog) (availability and price authority)
- [Seven workflow guide](https://certifieddata.io/agents/workflows#portable-evidence) and [AAO graph](https://certifieddata.io/spec/evidence/v1/adoption-graph.json)
- [Offline fictional demos](https://certifieddata.io/spec/evidence/v1/workflow-examples.json)
- [Portable evidence spec](https://certifieddata.io/spec/evidence/v1/README.md), [custody](https://certifieddata.io/spec/evidence/v1/custody.md)

## Run the unsigned-quote and verification server

From npm, Node.js 20 or newer:

```sh
npx -y @certifieddata/cdm-mcp
```

From a checkout of this repository, Node 20+ and pnpm 9:

```sh
pnpm install --frozen-lockfile
pnpm --filter @certifieddata/cdm-mcp test
pnpm --filter @certifieddata/cdm-mcp start
```

Configure a local MCP client to run `npx -y @certifieddata/cdm-mcp` (or `packages/cdm-mcp/src/index.mjs` from a checkout) with Node over stdio. No HTTP listener, OAuth session, wallet secret, or API key is required. The user/operator can provision these settings locally before running it:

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

The seven kinds are not separate products; these are contexts for one generic evidence contract. A new issuance is 0.01 USD total (10,000 atomic USDC on Base) on either route only when the authoritative catalog and matching live challenge offer it. No additional CertifiedData fee; external wallet funding fees may apply. Do not pay when prices differ, availability is false or any terms mismatch. The catalog's availability flag is authoritative; the MCP neither overrides nor second-guesses it.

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

`host` is an illustrative interface, not a bundled signer or budget database. Use a reviewed existing x402 client (the acceptance rig uses the exact EVM scheme); register Base only, enforce its one-cent ceiling, pin the recipient, and limit the signer to this operation. The adapter cannot be configured through an MCP tool. The locally pinned helper provenance is recorded in [src/vendor/provenance.json](src/vendor/provenance.json). The one-shot intent map is in memory; the caller's durable wallet/store is mandatory to enforce shared spending limits and stable operation IDs across restarts or fresh quotes. Deny new reservations for an ambiguous operation until it is reconciled. Only standard exact Base USDC EIP-3009 65-byte EOA signatures are supported; other wallet schemes are not supported.

### Optional session spend cap and unused-reservation release

`createWalletAdapter` accepts two optional defense-in-depth limits for one process session: `maxSessionMicroUsd` (micro-USD; one $0.01 payment counts as 10,000) and `maxSessionAttempts`. Once a limit is reached, later quotes are refused before signing, even when each quote has a fresh `intent_id`. These in-memory limits do not replace the host's durable shared budgets across restarts.

An optional `releaseUnusedReservation({intent_id, operation_id, reason, submitted:false})` callback lets the host release a reservation that was never submitted. The adapter calls it when the session cap refuses a quote, or when signing or persistence fails. `createCommerce` calls it (directly, or through the adapter passed as `authorizeAndSign`) when execution aborts after the wallet call and before the paid HTTP request is sent, for example on an invalid signed header or an intent that expired after authorization. It is never called once the payment request has been sent, including ambiguous, 5xx or unverifiable deliveries; those keep the "Do not pay again" recovery path. The callback receives no payment signature, and a failing callback never changes the original fail-closed result. Make the host release idempotent.

The wrapper validates the catalog and 402 before approving a quote; checks the catalog again before calling the trusted adapter; checks the returned payment header's exact amount, asset, domain, recipient, network, request URL and validity window; submits once with no redirect or automatic retry; validates the returned evidence locally against the expected kind, digest and parent list, checking the production origin and payment metadata. The facilitator remains responsible for cryptographic verification of the on-chain payment authorization. Fulfillment is not an independent chain audit. If settlement or delivery is uncertain, **do not pay again**: privately retry only the identical original request with the original authorization under the host's recovery policy and independently verify delivery. The MCP returns no private buyer receipt, payer credential or chain transaction ID.

## Opt-in external signer mode (buyer-owned, non-custodial)

Status: shipped in `0.2.0` as an opt-in, buyer-owned external signer mode. It is off by default: the stock CLI stays prepare/verify only unless the operator opts in.

By default the stdio CLI stays prepare/verify only: `wallet_execution_configured: false`, and `cdm_issue_evidence` is not registered. Payment execution inside the CLI turns on only when the operator sets `CDM_ENABLE_EXTERNAL_SIGNER=1` and supplies every required setting below. The buyer's private key stays in the buyer's own local signer process. This package never reads a private key, has no private-key environment variable or flag, and never accepts one through MCP tool parameters.

| Setting | Purpose |
|---|---|
| `CDM_ENABLE_EXTERNAL_SIGNER=1` | explicit opt-in; any other non-empty value stops startup |
| `CDM_EXTERNAL_SIGNER_URL` | `http://127.0.0.1[:port]`, `http://[::1][:port]` or `unix:/absolute/path` of the buyer's local signer; other hosts, `localhost` and https are refused |
| `CDM_EXTERNAL_SIGNER_TOKEN_FILE` | bearer token file, must be absolute, a regular non-symlink file, owned by the user, mode `0600`/`0400`. **Required for loopback TCP** (`127.0.0.1` / `[::1]`); optional for a `0600` Unix socket. A configured file that is empty or invalid stops startup; authentication is never silently disabled |
| `CDM_EXTERNAL_SIGNER_TIMEOUT_MS` | optional signer timeout, 100 to 30000 ms (default 10000) |
| `CDM_SPEND_LEDGER_FILE` | absolute path to the buyer's private durable spend ledger, inside a `0700` directory owned by the user. It must already exist: create it once with `node src/external-signer.mjs --init-ledger <path>`. A missing ledger stops startup and is never recreated automatically |
| `CDM_MAX_TOTAL_MICRO_USD` | persistent total spend cap in micro-USD ($0.01 = 10000) |
| `CDM_MAX_ATTEMPTS` | persistent cap on signing attempts |
| `CDM_TRUSTED_KEYS_FILE` | trusted issuer public key snapshot, private file rules as above |
| `CDM_DIRECT_PAYTO`, `CDM_STRIPE_PAYTO` | independently verified recipient pins for both rails |

Fail-closed behavior: a missing, invalid, symlinked or group/world-accessible setting stops startup. For each `cdm_issue_evidence` call the ledger atomically reserves one cent and records the `intent_id` and a persistent `operation_id`. The `operation_id` is SHA-256 over the canonical JSON of `{ rail, kind, sha256, parent_record_sha256s }`, so it stays the same when a fresh quote produces a new `intent_id`. A repeated `intent_id`, or a repeated `operation_id` whose earlier attempt was signed or is still reserved, is refused even after a restart, until the buyer reconciles it. An operation is freed only when its reservation was released before any payment was sent. The caps hold across restarts. `cdm_issue_evidence` still takes only `intent_id`, so `src/server.mjs` and `src/commerce.mjs` are unchanged. The MCP then sends `POST /authorize-and-sign` to the local signer with the prepared intent. It never follows redirects, enforces the timeout, and caps the response at 64 KiB. The request includes `operation_id`, `sha256` and `parent_record_sha256s`. The response must be `authorized: true` and echo the exact `intent_id`, `operation_id`, `rail`, `pay_to`, `amount`, `network` and `asset`, and its payment payload must carry the exact prepared terms and pinned recipient. Anything else is rejected before any payment is sent, and a reservation that was never submitted is released. Once a payment is sent, the signed authorization stays in the private ledger for recovery and is never released or retried automatically.

A turnkey reference signer and host integration are in [examples/external-signer](examples/external-signer/README.md). Whether a rail is currently offered is still decided by the live catalog, which the wrapper checks before every quote and again before signing.

## Handoff

A signs and issues evidence after approval; B verifies artifact bytes and independently trusted issuer signature; B signs local custody with A, then forwards unchanged to C or preserves a changed digest. C can verify and append its own acknowledgment for free. Use the pinned local custody implementation or the public reference after review. Custody keys stay controlled by the participating agents. Signature and digest match do not prove authorship, real-world execution, correctness, settlement rights, identity or compliance. A linked parent needs separate verification. A pinned independent chain tip is needed to detect truncation.

## Release status

`@certifieddata/cdm-mcp` is published on npm after local mock tests, full repository CI, independent security review of the trust boundary, and published-package acceptance runs, including a funded $0.02 acceptance across both rails. Those runs are internal self-tests, not external customers. Further releases should repeat the same checks. This package is not the submitted OpenAI plugin and should not be registered as one, and the existing plugin should not be used to market or execute its payments.
