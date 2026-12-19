# Turnkey non-custodial external signer reference

A complete, buyer-owned payment setup for `@certifieddata/cdm-mcp` covering both **direct x402** (`rail: "direct"`) and **Stripe stablecoin** (`rail: "stripe"`) at $0.01 in Base USDC.

The buyer controls the wallet and keys. CertifiedData never receives, holds, or accesses the buyer's keys or funds.

> Status: included in this repository for review. It is not part of the published `0.1.0` package. The opt-in CLI mode needs an independent security review and a version decision before any release.

## Trust boundary

1. **Buyer's local signer (`reference-signer.mjs`)**: a separate process. It reads the buyer's EVM key from a private file (mode `0600`), listens only on loopback (`127.0.0.1`) or a private Unix domain socket, checks the exact one-cent Base USDC terms and the pinned payee for the requested rail, signs one EIP-3009 `TransferWithAuthorization`, and replies over that local channel.
2. **MCP server (opt-in external signer mode)**: holds no private key and accepts none through environment variables, flags or tool schemas. It enforces the buyer's persistent spend ledger (`CDM_SPEND_LEDGER_FILE`) across restarts, checks every field of the signer response against the prepared quote, submits once with no automatic retry, and verifies the delivered evidence against `CDM_TRUSTED_KEYS_FILE`.
3. **Model / MCP client**: calls `cdm_prepare_evidence`, then `cdm_issue_evidence` with only the opaque `intent_id`. It never sees private keys, bearer tokens or signed payment headers.

## One-time buyer setup

```sh
mkdir -m 0700 -p "$HOME/.cdm-buyer"
# Independently obtained, reviewed issuer public key snapshot:
cp signing-keys.json "$HOME/.cdm-buyer/signing-keys.json" && chmod 0600 "$HOME/.cdm-buyer/signing-keys.json"
# Buyer EVM private key (32-byte hex) for a dedicated low-balance Base USDC wallet:
#   write it to $HOME/.cdm-buyer/buyer.key yourself, then:
chmod 0600 "$HOME/.cdm-buyer/buyer.key"
# Shared local bearer token between the signer and the MCP process:
openssl rand -hex 32 > "$HOME/.cdm-buyer/signer.token"
chmod 0600 "$HOME/.cdm-buyer/signer.token"
```

Set the recipient pins `CDM_DIRECT_PAYTO` and `CDM_STRIPE_PAYTO` from an independently verified source, not from a seller response.

## Step 1: start the buyer's local signer

```sh
SIGNER_KEY_FILE="$HOME/.cdm-buyer/buyer.key" \
SIGNER_TOKEN_FILE="$HOME/.cdm-buyer/signer.token" \
SIGNER_DIRECT_PAYTO="0x<verified-direct-payto>" \
SIGNER_STRIPE_PAYTO="0x<verified-stripe-payto>" \
SIGNER_PORT=8402 \
node packages/cdm-mcp/examples/external-signer/reference-signer.mjs
```

For a Unix domain socket instead of loopback TCP, set `SIGNER_SOCKET_PATH="$HOME/.cdm-buyer/signer.sock"` and use `CDM_EXTERNAL_SIGNER_URL="unix:$HOME/.cdm-buyer/signer.sock"`.

## Step 2: run the MCP with opt-in external signer mode

```sh
CDM_ENABLE_EXTERNAL_SIGNER=1 \
CDM_EXTERNAL_SIGNER_URL="http://127.0.0.1:8402" \
CDM_EXTERNAL_SIGNER_TOKEN_FILE="$HOME/.cdm-buyer/signer.token" \
CDM_SPEND_LEDGER_FILE="$HOME/.cdm-buyer/spend-ledger.json" \
CDM_MAX_TOTAL_MICRO_USD=20000 \
CDM_MAX_ATTEMPTS=2 \
CDM_TRUSTED_KEYS_FILE="$HOME/.cdm-buyer/signing-keys.json" \
CDM_DIRECT_PAYTO="0x<verified-direct-payto>" \
CDM_STRIPE_PAYTO="0x<verified-stripe-payto>" \
node packages/cdm-mcp/src/index.mjs
```

`host-integration.mjs` shows the same wiring through the library API (`configureExternalSignerFromEnv` plus `createServer`).

The ledger file is created on first start inside its `0700` directory with mode `0600`. $0.01 counts as 10,000 micro-USD, so `20000` allows two purchases in total. The cap and every used `intent_id` survive restarts. If the process is killed while holding the ledger lock, a `spend-ledger.json.lock` directory can remain; remove it only after confirming no MCP process is running.

## Signer protocol: `POST /authorize-and-sign`

Request sent by the MCP:

```json
{
  "intent_id": "<32 hex chars>",
  "rail": "direct",
  "kind": "research_report",
  "amount_micro_usd": 10000,
  "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "network": "eip155:8453",
  "pay_to": "0x<pinned payee>",
  "resource": "https://certifieddata.io/api/cdm/evidence",
  "expires_at": 1797634845000,
  "required": { "x402Version": 2, "resource": { "url": "https://certifieddata.io/api/cdm/evidence", "mimeType": "application/json" }, "accepts": ["..."] }
}
```

Required response (`HTTP 200`, `Content-Type: application/json`, at most 64 KiB, no redirects):

```json
{
  "authorized": true,
  "intent_id": "<same 32 hex chars>",
  "rail": "direct",
  "pay_to": "0x<same pinned payee>",
  "amount": "10000",
  "network": "eip155:8453",
  "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "payment_payload": { "x402Version": 2, "resource": {}, "accepted": {}, "payload": { "signature": "0x...", "authorization": {} } }
}
```

If a bearer token file is configured, the request carries `Authorization: Bearer <token>`. Any non-200 status, redirect, timeout, oversized body, extra key, denial or field mismatch fails closed, and no payment is submitted. A reservation that was never submitted is released in the ledger.

## Production note

`reference-signer.mjs` is a small, dependency-free reference. A buyer can replace it with a hardware wallet, KMS/HSM signer, or an audited x402 EVM client, as long as it speaks the same local `/authorize-and-sign` contract and applies its own policy.
