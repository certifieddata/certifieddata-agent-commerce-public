# Published @certifieddata/cdm-mcp acceptance harness

Runs the acceptance test for the **published** npm package @certifieddata/cdm-mcp@0.1.0, driven only by
.github/workflows/cdm-mcp-published-acceptance.yml (workflow_dispatch, default dry_run).
Internal self-test by CertifiedData with its own test wallet. Not independent adoption and not Transaction Zero.

## Files

- run-published-cdm-mcp-acceptance.mjs: harness. Loads the published package from CDM_MCP_PUBLISHED_DIR
  (a clean install outside the repo) and drives it through an in-memory MCP client.
- isolated-signer.mjs: buyer signer child process. The only process that holds RIG_PAYER_PRIVATE_KEY.
  Listens on a 0600 Unix socket, requires a random per-run bearer token, and independently enforces
  the $0.02 / 2-signature cap, one purchase per rail, duplicate intent_id and duplicate business
  operation rejection, exact one-cent Base USDC terms and the pinned recipient of each rail.
- sanitize.mjs: redacts keys, full wallet addresses, bearer tokens and payment authorizations from the summary.
- tests/acceptance.test.mjs: local unit tests (no payments).

## Modes

- dry_run (default): discovery and unsigned quotes on direct and stripe, payment tool absent, nothing signed.
- pay: one $0.01 purchase on direct and one $0.01 purchase on stripe through the published
  cdm_issue_evidence, with no automatic retries. Then: on-chain settlement per rail, offline
  cdm_verify_evidence, replay of each paid intent_id (must be rejected with no signer call),
  a third purchase attempt (must be blocked by the $0.02 cap before signing), and an offline
  Agent A -> B -> C custody chain on a newly issued record.

## Key isolation

1. The workflow downloads, SHA-1/SHA-512 checks and installs the published tarball before any secret is exposed.
2. The harness copies RIG_PAYER_PRIVATE_KEY, starts isolated-signer.mjs with the key only in the child's
   environment, deletes the key from its own environment, and only then imports @certifieddata/cdm-mcp.
3. The host wallet adapter passed as authorizeAndSign to the published createServer(...) is
   createWalletAdapter(...) with maxSessionMicroUsd: 20000 and maxSessionAttempts: 2; it asks the
   isolated signer over the socket. The key never enters the MCP process, tool parameters or results.

Only cdm-mcp-published-acceptance-summary.json is uploaded, after sanitization and a leak assertion.
