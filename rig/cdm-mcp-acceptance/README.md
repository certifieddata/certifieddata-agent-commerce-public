# Published @certifieddata/cdm-mcp acceptance harness

Runs the acceptance test for the published npm package @certifieddata/cdm-mcp@0.1.0, driven only by
.github/workflows/cdm-mcp-published-acceptance.yml (workflow_dispatch, default dry_run).
Internal self-test by CertifiedData with its own test wallet. Not independent adoption and not Transaction Zero.

## Files

- launch-acceptance.mjs: the entry point the workflows call. Zero dependencies (Node built-ins plus the local
  sanitizer). Starts isolated-signer.mjs, passing RIG_PAYER_PRIVATE_KEY only to that signer in pay mode, then
  starts the harness with an explicit clean environment that never contains the key. In dry_run it refuses to
  run if the key is set. It masks the per-run bearer token in GitHub Actions, forwards sanitized output,
  and stops the signer and removes the 0700 temp socket dir on exit or signal.
- run-published-cdm-mcp-acceptance.mjs: harness. Attaches to the launcher's signer over the Unix socket,
  loads the published package from CDM_ACCEPTANCE_INSTALL_DIR, and drives it through an in-memory MCP client.
  It checks that RIG_PAYER_PRIVATE_KEY is absent from its own process.env and /proc/self/environ, and refuses
  to continue if it is present. Every console line is passed through redactString.
- isolated-signer.mjs: buyer signer child process. The only process that holds the payer key. Listens on a
  0600 Unix socket, requires the per-run bearer token, and independently enforces the $0.02 / 2-signature cap,
  one purchase per rail, duplicate intent_id and duplicate business operation rejection, exact one-cent Base
  USDC terms and the pinned recipient of each rail. It only replaces a stale socket, never a regular file or symlink.
- sanitize.mjs: redacts keys (including 0X-prefixed, base64 32-byte and whitespace-split forms), full wallet
  addresses, bearer tokens and payment authorizations.
- tests/acceptance.test.mjs: local unit tests (no payments), including a /proc check of the real harness process.

## Modes

- dry_run (default): discovery and unsigned quotes on direct and stripe, payment tool absent, nothing signed.
- pay: one $0.01 purchase on direct and one $0.01 purchase on stripe through the published cdm_issue_evidence,
  with no automatic retries. Then settlement checks per rail, offline evidence verification, replay of each paid
  intent_id, a third purchase attempt against the $0.02 cap, and offline unchanged and modified Agent A -> B -> C custody chains.

The modified path hashes actual local artifact and patch bytes, verifies original and modified digests and a pinned chain tip,
rejects the old issuer evidence against the new digest, rejects wrong sender/recipient keys and substituted bytes,
and verifies the signed patch commitment (not independent verification of patch semantics or contents). It confirms no
additional signer, payment, or merchant requests. The no-secret CI suite also exercises the same checks against the
integrity-pinned published package using an ephemeral synthetic issuer and a network-denying fetch implementation.

This harness remains pinned to 0.1.0 until the 0.2.0 tarball is published and its SHA-1/SHA-512 pins can be independently verified.
Then update both workflows, the harness version/integrity constants, and the version assertions before running acceptance for 0.2.0.
