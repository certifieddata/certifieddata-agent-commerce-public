# @certifieddata/payments

TypeScript SDK and `cdac` CLI for [CertifiedData Agent Commerce](https://certifieddata.io/agents/sdk): policy-governed payments for AI agents, where each captured transaction returns an Ed25519-signed receipt that anyone can verify.

Works from ESM (`import`) and CommonJS (`require`). Node 18+.

## Install

```bash
npm install @certifieddata/payments
```

## Quick start

```ts
import { CertifiedDataAgentCommerceClient } from "@certifieddata/payments";
// CommonJS: const { CertifiedDataAgentCommerceClient } = require("@certifieddata/payments");

// Reads CDAC_API_KEY (cdp_test_... sandbox, cdp_live_... live) and CDAC_BASE_URL if omitted.
const client = new CertifiedDataAgentCommerceClient({ apiKey: process.env.CDAC_API_KEY });

// 1. Agent declares intent (policy is evaluated server-side)
const tx = await client.transactions.create(
  { amount: 2500, currency: "usd", rail: "stripe", purpose: "dataset_purchase" },
  { idempotencyKey: "order-001" },
);

// 2. Bind provenance before capture (immutable afterwards)
await client.transactions.attachLinks(tx.id, { decision_record_id: "dec_abc123" });

// 3. Capture: settle and receive the signed receipt inline
const captured = await client.transactions.capture(tx.id);
console.log(captured.receipt?.id, captured.receipt?.hash);
```

Other resources on the client: `payees`, `paymentIntents`, `settlements`, `refunds`, `events`, `webhooks`, `capabilities`. Also exported: `verifyWebhookSignature`, `listAll`, and the `CDACError` family.

## CLI

```bash
npx -p @certifieddata/payments cdac verify <receipt_id>   # public receipt verification
npx -p @certifieddata/payments cdac capabilities
npx -p @certifieddata/payments cdac health
```

## Related

- MCP server: [`@certifieddata/mcp-server`](https://www.npmjs.com/package/@certifieddata/mcp-server)
- Offline certificate verifier: [`@certifieddata/verify`](https://www.npmjs.com/package/@certifieddata/verify)
- Python: `pip install certifieddata-agent-commerce`

MIT licensed.
