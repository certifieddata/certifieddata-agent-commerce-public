# Agent acceptance rig

An internal self-test that CertifiedData runs against its own live x402 endpoint. Once a night (and
whenever someone presses "Run workflow") it buys the $0.05 dataset demo with a CertifiedData test
wallet, checks every step, and publishes what happened, pass or fail.

**What this is not:** independent adoption, a customer purchase, or a Transaction Zero / Standard Zero
milestone. The buyer and the seller are both CertifiedData. It shows the machinery works end to end
and gives other agents a concrete, checkable example.

Results are shown at https://aiseonode.com/agent-acceptance-rig and
https://v8predicts.com/agent-acceptance-rig (V8 Predicts is CertifiedData's internal evidence test bed).

## What one run checks

| # | Check | How |
|---|---|---|
| 1 | The unpaid request gets the right mainnet 402 | x402 v2, one option: exact, eip155:8453, 50000 atomic native USDC, USD Coin v2 domain, payTo equal to the merchant address held in a secret, both extensions present |
| – | The advertised record verifies offline | cdr-verify --record-only --offline on the record the 402 names |
| 2 | Coinbase CDP verifies and settles | 200 with live mode and a mainnet transaction in PAYMENT-RESPONSE |
| 3 | Exactly $0.05 moved | the transaction receipt from a Base RPC holds one USDC Transfer of 50000, payer to merchant |
| 4 | BaseScan link resolves | BaseScan, with Blockscout as a second witness when BaseScan challenges automated clients |
| 5 | The delivered dataset verifies OFFLINE | cdr-verify --strict --offline with the issuer's keys fetched beforehand, plus the Ed25519 receipt signature and its binding to the advertised record |
| 6 | One settled ledger row | the public read-only status endpoint; skipped (never passed) until it is deployed |
| 7 | Replay is free | the identical PAYMENT-SIGNATURE again: same transaction, replayed: true, same files, and the payer's balance went down by exactly 50000 in total |
| – | Security probes | underpaying, wrong recipient, testnet proof, forged signature, unfunded wallet, and a proof (including the real one) sent to a different priced route must all be refused |
| – | Conformance | the 25-case CDR v1 suite shipped in @certifieddata/verify |
| – | Sample data | three synthetic CSVs regenerate byte-for-byte from their seed |

The probes sign with a throwaway key made for that run, which holds nothing.

The receipt on the dataset demo is signed with CertifiedData's published demo key and says so in its
own signed payload (real_funds: true plus a notice). The dataset is a published CDR test vector.

## Spending limits

- The x402 client has a $0.05 per-payment cap, a policy that only signs exact terms to the merchant
  address in RIG_EXPECTED_PAYTO, and a hook that refuses a second authorization in the same run.
- Nothing is signed unless the challenge passed every check. The payer must not be the merchant wallet.
- Cost: $0.05 USDC per paid run (about $1.55 a month nightly). Coinbase's facilitator pays gas, so the
  payer wallet needs USDC on Base only, no ETH.

## Secrets (repository, or the agent-acceptance-rig environment)

| Secret | What |
|---|---|
| RIG_PAYER_PRIVATE_KEY | private key of a dedicated payer wallet on Base. Not the merchant wallet. Without it the rig runs dry. |
| RIG_EXPECTED_PAYTO | the merchant receiving address the 402 must name. Compared, never printed or committed. |

## Outputs (branch rig-results, folder agent-acceptance-rig/)

- log.json: every run, newest first, each entry hash-chained to the one before it. log.csv: the same as a table.
- latest.json: the newest entry.
- runs/RUN_ID/result.json: the full result, signed with a GitHub artifact attestation (Sigstore).
  Check it with: gh attestation verify result.json --repo certifieddata/certifieddata-agent-commerce-public
- runs/RUN_ID/receipt.json: the delivery receipt and signed record (paid runs).
- runs/RUN_ID/run.mp4 and run.gif: a recording of the run report. terminal.cast: the terminal output
  (asciinema v2). Videos are kept for the newest 30 runs; the JSON is kept for good.
- datasets/: the three synthetic sample CSVs and their hashes. Made by our own code from a fixed seed,
  free to use, not certified and not for sale.

Re-check the whole log yourself: node verify-log.mjs

## Run it locally

    npm ci
    npm run rig:dry                      # nothing is signed
    RIG_EXPECTED_PAYTO=0x... RIG_PAYER_PRIVATE_KEY=0x... npm run rig   # one real $0.05 purchase
