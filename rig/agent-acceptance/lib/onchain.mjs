import { BASE_RPC_URL, BASESCAN_TX, BLOCKSCOUT_TX_API, EXPECT, TRANSFER_TOPIC, sameAddress } from "./config.mjs";
import { check, fetchWithTimeout } from "./util.mjs";

async function rpc(method, params) {
  const res = await fetchWithTimeout(BASE_RPC_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const j = await res.json();
  if (j.error) throw new Error(method + ": " + (j.error.message ?? "rpc error"));
  return j.result;
}

const topicAddr = (t) => "0x" + t.slice(-40);

/** USDC balance (atomic, BigInt) of an address. */
export async function usdcBalance(address) {
  const data = "0x70a08231" + address.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  return BigInt(await rpc("eth_call", [{ to: EXPECT.asset, data }, "latest"]));
}

export async function waitForReceipt(txHash, { tries = 20, delayMs = 3000 } = {}) {
  for (let i = 0; i < tries; i++) {
    const r = await rpc("eth_getTransactionReceipt", [txHash]);
    if (r) return r;
    await new Promise((ok) => setTimeout(ok, delayMs));
  }
  return null;
}

/** USDC Transfer logs in a receipt, decoded. */
export function usdcTransfers(receipt) {
  return (receipt?.logs ?? [])
    .filter((l) => sameAddress(l.address, EXPECT.asset) && l.topics?.[0] === TRANSFER_TOPIC && l.topics.length === 3)
    .map((l) => ({ from: topicAddr(l.topics[1]), to: topicAddr(l.topics[2]), value: BigInt(l.data) }));
}

/** Check 3. Exactly one transfer of exactly 50000 atomic USDC, payer to merchant, in a successful tx. */
export function checkTransfer(receipt, payer, merchant) {
  if (!receipt) return check("onchain.transfer", "Exactly $0.05 USDC moved onchain, payer to merchant", "fail", "no receipt for the transaction");
  if (receipt.status !== "0x1") return check("onchain.transfer", "Exactly $0.05 USDC moved onchain, payer to merchant", "fail", "transaction reverted");
  const t = usdcTransfers(receipt);
  const match = t.filter((x) => sameAddress(x.from, payer) && sameAddress(x.to, merchant));
  const ok = t.length === 1 && match.length === 1 && match[0].value === BigInt(EXPECT.amountAtomic);
  return check("onchain.transfer", "Exactly $0.05 USDC moved onchain, payer to merchant", ok ? "pass" : "fail",
    ok ? "1 USDC transfer of 50000 atomic in block " + BigInt(receipt.blockNumber) : t.length + " USDC transfer(s); matching " + match.length);
}

/** Check 4. The BaseScan link resolves. BaseScan sometimes challenges automated clients; Blockscout is the fallback witness. */
export async function checkExplorer(txHash) {
  const url = BASESCAN_TX + txHash;
  let basescan = "unreached";
  try {
    const res = await fetchWithTimeout(url, { headers: { "user-agent": "CertifiedData-acceptance-rig/1 (+https://aiseonode.com/agent-acceptance-rig)" }, redirect: "follow" });
    const body = await res.text();
    basescan = res.status === 200 && body.toLowerCase().includes(txHash.toLowerCase()) ? "ok" : "HTTP " + res.status;
  } catch (e) { basescan = "error " + e.message; }
  if (basescan === "ok") return check("explorer.basescan", "BaseScan transaction page resolves", "pass", url);
  try {
    const res = await fetchWithTimeout(BLOCKSCOUT_TX_API + txHash, { redirect: "follow" });
    const j = await res.json();
    const ok = res.status === 200 && (j.hash ?? "").toLowerCase() === txHash.toLowerCase() && j.status === "ok";
    return check("explorer.basescan", "BaseScan transaction page resolves", ok ? "pass" : "fail",
      "BaseScan " + basescan + "; Blockscout " + (ok ? "confirms the transaction" : "HTTP " + res.status));
  } catch (e) {
    return check("explorer.basescan", "BaseScan transaction page resolves", "fail", "BaseScan " + basescan + "; Blockscout error " + e.message);
  }
}
