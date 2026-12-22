# Agent acceptance rig

An internal self-test that CertifiedData runs against its own live x402 and Stripe MPP endpoints.
**Scheduled nightly runs execute in permanent unfunded `dry_run` mode ($0.00 spent)** with no payer
private keys mounted: they verify discovery, 402 pricing/terms, production signing keys, offline
verification of advertised records, security probes (including `#685` redelivery anti-enumeration),
conformance, and deterministic datasets, and publish results to `rig-results`. Funded runs ($0.05
preview or CDM) require explicit manual authorization via `workflow_dispatch`
(`authorize_funded_run=true` plus `mode=pay` or `cdm=pay`), and funded vs unfunded runs are
reported separately in workflow summaries and `log.json` / `log.csv`.

## What it buys

Three catalog datasets take turns, one per night (by UTC day; RIG_PRODUCT or the workflow's product
input picks one):

| Product | Preview route |
|---|---|
| [Synthetic Inbound Call Leads (50k rows)](https://certifieddata.io/artifacts/synthetic-call-leads-dataset-v1) | GET /api/agent-commerce/x402-sample/synthetic-call-leads-dataset-v1 |
| [Synthetic Sports Predictions and Outcomes (100k rows)](https://certifieddata.io/artifacts/synthetic-sports-predictions-dataset-v1) | GET /api/agent-commerce/x402-sample/synthetic-sports-predictions-dataset-v1 |
| [Synthetic Login Risk Events (100k rows)](https://certifieddata.io/artifacts/synthetic-login-risk-dataset-v1) | GET /api/agent-commerce/x402-sample/synthetic-login-risk-dataset-v1 |

A preview is the dataset's free 1,000-row sample delivered with a Certified Dataset Record (CDR v1) and
a receipt, both signed with CertifiedData's production key (https://certifieddata.io/.well-known/signing-keys.json).
The same rows are free on each product page; the $0.05 pays for the machine-payable path and the signed
evidence. The full datasets are sold on the product pages. Runs before Dec 13, 2026 bought the dataset
demo instead (a CDR test vector with a demo-signed receipt).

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
| 6 | One settled ledger row (#685) | unauthenticated lookup returns uniform 403 `no-store`; authenticated lookup with `X-CDM-Redelivery-Token` confirms the settled row |
| 7 | Authenticated redelivery (#685) | unauthorized replay (missing or invalid token) is rejected with 403 `redelivery_authorization_required` (`no-store`, no payload); authorized replay with `X-CDM-Redelivery-Token` redelivers the same files with `replayed: true` and zero second charge |
| – | Security probes | underpaying, wrong recipient, testnet proof, forged signature, unfunded wallet, and a proof (including the real one) sent to a different priced route or to another product's preview must all be refused |
| – | Conformance | the 25-case CDR v1 suite shipped in @certifieddata/verify |
| – | Sample data | three synthetic CSVs regenerate byte-for-byte from their seed |

The probes sign with a throwaway key made for that run, which holds nothing.

The rig also fails the run if the advertised record does not name the production keys, or if the
delivery is not tonight's product.

## Spending limits

- The x402 client has a $0.05 per-payment cap, a policy that only signs exact terms to the merchant
  address in RIG_EXPECTED_PAYTO, and a hook that refuses a second authorization in the same run.
- Nothing is signed unless the challenge passed every check. The payer must not be the merchant wallet.
- Cost: $0.05 USDC per paid run (about $1.55 a month nightly). Coinbase's facilitator pays gas, so the
  payer wallet needs USDC on Base only, no ETH.

## Stripe leg (MPP, cards through Stripe)

CertifiedData accepts two ways to pay: x402 (USDC on Base, through Coinbase's facilitator) and Stripe's
Machine Payments Protocol (MPP, a card through a Stripe Shared Payment Token). After the x402 run,
stripe-run.mjs checks the Stripe path for the same night's dataset and publishes its own log row with
rail stripe_mpp. The x402 rows carry rail x402_base (older rows have no rail field and were all x402).

The $0.05 previews stay x402 only: Stripe's card minimum is 0.50 USD. Over Stripe an agent buys the full
dataset at the listing price with POST /api/machine/datasets/SLUG/purchase.

| # | Check | How |
|---|---|---|
| 1 | Discovery | /api/machine/catalog names Stripe and the purchase route; /openapi.json has x-payment-info on it; the listing price is 0.50 USD or more |
| 2 | Challenge | the unpaid purchase gets 402 with WWW-Authenticate: Payment (method stripe, intent charge) for the listing price in USD |
| 3 | Payment | Stripe test mode only: a test Shared Payment Token for Stripe's test card; the server answers 200, sandbox: true, with a Payment-Receipt header |
| 4 | Signed receipt | live purchases only (a test charge delivers nothing and carries no receipt, by design), so it is a skip here |
| 5 | Replay protection | the same credential again returns the stored response with X-CD-Order-Replayed: true; order recovery returns the order; the credential is refused for another dataset |
| 6 | Log row | the run's own hash-chained row, rail stripe_mpp |
| 11 | Buyer receipt fields | Stripe test mode only: the sandbox response is marked (buyer_receipt.sandbox true, stored false) and carries no public receipt or badge. A live Stripe purchase gets a signed receipt and badge (rail stripe_mpp, Paid with: Stripe); the rig never pays live, so the live fields are covered by the platform's tests. Skipped while Stripe is off |

It never spends money. It pays only when the server is in its Stripe sandbox and RIG_STRIPE_TEST_SECRET_KEY
is set. If the server is in live mode the rig checks the challenge and stops there, unpaid. While Stripe
machine payments are switched off on the server, the challenge and payment steps are skips with that reason.

## Secrets (repository, or the agent-acceptance-rig environment)

| Secret | What |
|---|---|
| RIG_PAYER_PRIVATE_KEY | private key of a dedicated payer wallet on Base. Not the merchant wallet. Without it the rig runs dry. |
| RIG_EXPECTED_PAYTO | the merchant receiving address the 402 must name. Compared, never printed or committed. |
| RIG_STRIPE_TEST_SECRET_KEY | optional. An sk_test_ key from the same Stripe sandbox the server's STRIPE_PROFILE_ID belongs to. Lets the Stripe leg make a test-mode payment. A live key is refused. |

## Outputs (branch rig-results, folder agent-acceptance-rig/)

- log.json: every run, newest first, each entry hash-chained to the one before it. log.csv: the same as a table.
- latest.json: the newest entry.
- runs/RUN_ID/result.json: the full result, signed with a GitHub artifact attestation (Sigstore).
  Check it with: gh attestation verify result.json --repo certifieddata/certifieddata-agent-commerce-public
- runs/RUN_ID/receipt.json: the delivery receipt and signed record (paid runs).
- runs/RUN_ID/run.mp4 and run.gif: a recording of the run report. terminal.cast: the terminal output
  (asciinema v2). Videos are kept for the newest 30 runs; the JSON is kept for good.
- datasets/: the three synthetic sample CSVs and their hashes. Made by our own code from a fixed seed,
  free to use, not certified and not for sale. (The certified, for-sale versions are the products above.)

Re-check the whole log yourself: node verify-log.mjs

## Run it locally

    npm ci
    npm run rig:dry                      # nothing is signed
    RIG_EXPECTED_PAYTO=0x... RIG_PAYER_PRIVATE_KEY=0x... npm run rig   # one real $0.05 purchase

## CDM legs (one-cent micro notarization)

`node cdm-run.mjs` checks the three $0.01 direct x402 micro products: Signed Micro Notarization, Signed Action Attestation, and Micro Certified Dataset. `node cdm-run.mjs --stripe` runs the same three products on the Stripe stablecoin rail as a separate check. The Stripe price expected by the rig defaults to $0.01 (`RIG_CDM_STRIPE_PRICE_CENTS=1`, workflow input `cdm_stripe_price_cents=1`). Use `--product=notarize`, `--product=attest` or `--product=dataset` to run one product. Each product publishes its own result row.

For the dataset, the rig rebuilds the deterministic synthetic CSV locally and checks that the delivered bytes and the evidence subject match it. For the attestation, the evidence must be about the submitted digest and carry kind `executed_task`.

Each leg reads the machine catalog, sends an unpaid request with a digest hashed locally, and checks the 402 terms: x402 v2, Base mainnet, native USDC, exactly 10000 atomic (direct) or 20000 atomic (Stripe), and the expected recipient. After a paid delivery it checks settlement, the onchain USDC transfer, that the delivery is the notarization of the submitted digest, offline verification of the evidence with the public `verify.mjs` and the published signing keys, replay of the identical payment with no second charge, and that the payer balance fell by exactly the price.

It signs nothing while CDM is paused (HTTP 503), in `RIG_MODE=dry_run`, or when the payer key or expected recipient secret is missing. Direct uses `RIG_EXPECTED_PAYTO`; the Stripe stablecoin leg uses `RIG_CDM_STRIPE_EXPECTED_PAYTO`, because that rail pays a different deposit address.

In GitHub Actions the legs run only on demand, with the `cdm` input set to `dry_run` or `pay`. They add rows to the same hash-chained log, labeled `cdm_direct_x402` and `cdm_stripe_stablecoin`, with the same internal self-test framing. aiseonode.com and v8predicts.com both render that one log, so one CDM run is one payment shown on both pages, not two payments.
