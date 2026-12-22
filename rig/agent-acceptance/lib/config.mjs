// Fixed terms the rig expects. These are constants on purpose: the rig exists to
// notice when the live endpoint drifts from them, so they are not read from the
// endpoint itself.
export const ORIGIN = process.env.RIG_ORIGIN || "https://api.certifieddata.io";
// Before Dec 13, 2026 the rig bought the dataset demo (a CDR test vector). It now buys the $0.05
// x402 preview of one of three real CertifiedData catalog datasets, a different one each night.
export const DATASET_PATH = "/api/agent-commerce/x402-dataset-demo";
export const PREVIEW_PATH_PREFIX = "/api/agent-commerce/x402-sample/";
export const PRODUCTS = Object.freeze([
  { slug: "synthetic-call-leads-dataset-v1", title: "Synthetic Inbound Call Leads (50k rows)" },
  { slug: "synthetic-sports-predictions-dataset-v1", title: "Synthetic Sports Predictions and Outcomes (100k rows)" },
  { slug: "synthetic-login-risk-dataset-v1", title: "Synthetic Login Risk Events (100k rows)" },
].map((p) => Object.freeze({ ...p, path: PREVIEW_PATH_PREFIX + p.slug, url: "https://certifieddata.io/artifacts/" + p.slug })));

/** RIG_PRODUCT picks one by slug; otherwise rotate by UTC day, so each product is bought every third night. */
export function selectProduct(env = process.env, now = new Date()) {
  const forced = PRODUCTS.find((p) => p.slug === env.RIG_PRODUCT);
  if (forced) return forced;
  const day = Math.floor(now.getTime() / 86400000);
  return PRODUCTS[day % PRODUCTS.length];
}
/** Production signing keys: where a preview's record and receipt keys must come from. */
export const PRODUCTION_KEYS_URL = "https://certifieddata.io/.well-known/signing-keys.json";
// A different priced route. A proof made for the dataset route must never buy anything here.
export const OTHER_PATH = "/api/agent-commerce/x402-demo";
export const LEDGER_STATUS_PATH = "/api/agent-commerce/x402-payments/"; // + sha256:<hex>
export const RECEIPT_STATUS_PATH = "/api/agent-commerce/x402-receipts/"; // + sha256:<hex>
export const REDELIVERY_TOKEN_HEADER = "X-CDM-Redelivery-Token";
export const REDELIVERY_TOKEN_RE = /^cdm_rdl_[0-9a-f]{64}$/i;

export const EXPECT = Object.freeze({
  x402Version: 2,
  scheme: "exact",
  network: "eip155:8453", // Base mainnet
  amountAtomic: "50000", // $0.05 in USDC (6 decimals)
  amountUsd: "0.05",
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", // native USDC on Base
  eip712: { name: "USD Coin", version: "2" },
  extensions: ["certified-dataset-record", "bazaar"],
});

// Spend limits handed to the x402 client. One authorization per run, never more than $0.05.
export const MAX_PER_PAYMENT = "$0.05";
export const MAX_AUTHORIZATIONS_PER_RUN = 1;

export const BASE_RPC_URL = process.env.BASE_RPC_URL || "https://mainnet.base.org";
export const BASESCAN_TX = "https://basescan.org/tx/";
export const BLOCKSCOUT_TX_API = "https://base.blockscout.com/api/v2/transactions/";
// keccak256("Transfer(address,address,uint256)")
export const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

export const PUBLIC_REPO = "certifieddata/certifieddata-agent-commerce-public";
export const RESULTS_BRANCH = "rig-results";
export const RESULTS_BASE_URL = "https://raw.githubusercontent.com/" + PUBLIC_REPO + "/" + RESULTS_BRANCH + "/agent-acceptance-rig/";

export const FRAMING =
  "Internal self-test run by CertifiedData against its own live endpoint, with its own test wallet. " +
  "It is not independent adoption, not a customer purchase, and not a Transaction Zero or Standard Zero milestone.";

export const isAddress = (s) => typeof s === "string" && /^0x[0-9a-fA-F]{40}$/.test(s);
export const sameAddress = (a, b) => isAddress(a) && isAddress(b) && a.toLowerCase() === b.toLowerCase();
